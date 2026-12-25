#!/usr/bin/env bash
# Tries every path between the pods of a scenario and compares the outcome with a
# file that lists the open ones. Source after assert.sh and kubectl.sh.
#
# A check passes only when it has seen what it claims:
# - Every path must report a result. A path that wasn't tried is wrong, not closed.
# - "Closed" counts only for a pod that somebody else did reach in the same round,
#   and only from a pod that did reach something. A dead pod looks closed too.
# - On a machine that is too busy an open path can time out and look closed. All the
#   paths that must be open are tried at the same moment, twice, and one miss is enough
#   to fail. So a run that passes was on a machine that doesn't miss them. That holds only
#   while every path gets the same time to answer: after a miss all of them get more.
#
# Expected-result file, one line per set of open paths; what no line names must be closed:
#   FROM_NAMESPACE/POD  TO_NAMESPACE/POD  PROTOCOL/PORT      (* matches anything)
# A line starting with KNOWN is a hole that CHECKLIST.md already lists. It is printed
# and makes the run exit with 3 instead of 0. Once closed, the line has to go.
#
# Every namespace gets the pods "api" and "db", which answer on TCP and UDP 8080 and
# 9090. The API server is a destination as well: cluster/apiserver tcp/443.

TRAFFIC_IMAGE="${SCENARIO_PROBE_IMAGE:-busybox:1.36}"
TRAFFIC_TIMEOUT="${SCENARIO_PROBE_TIMEOUT:-20}"
TRAFFIC_WAIT=2       # Seconds that every path gets to answer, and after a round that missed
TRAFFIC_WAIT_LONG=10 # an open one. On 4 cores the slowest took 2.6 s at a load of 100, 21 s at 200.
TRAFFIC_DIR="$(mktemp -d)"
TRAFFIC_HELD_PIDS=()

# traffic_require_cluster <namespace...>: this scenario can run and nothing here is somebody else's
traffic_require_cluster() {
  if ! kctl get daemonset -n kube-system cilium >/dev/null; then
    echo "[FAIL] Cannot run: no Cilium in this cluster, or no access to it" >&2
    return 1
  fi
  local ns
  for ns in "$@"; do
    if [[ "$(kctl get namespace "$ns" --ignore-not-found -o jsonpath='{.status.phase}')" == Terminating ]]; then
      wait_for_namespace_gone "$ns" 60
    fi
    if namespace_exists "$ns"; then
      echo "[FAIL] Cannot run: namespace ${ns} exists. Left over from an earlier run? Look, then delete it" >&2
      return 1
    fi
  done
}

# traffic_pods <namespace...>: start the pods and wait until they answer. TRAFFIC_LABELS adds
# labels, written as ", key: value"
traffic_pods() {
  local ns pod
  for ns in "$@"; do
    wait_for_namespace "$ns"
    for pod in api db; do
      cat <<Y
---
apiVersion: v1
kind: Pod
metadata: {name: ${pod}, namespace: ${ns}, labels: {app: ${pod}${TRAFFIC_LABELS:-}}}
spec:
  automountServiceAccountToken: false
  terminationGracePeriodSeconds: 0
  securityContext: {runAsNonRoot: true, runAsUser: 1000, seccompProfile: {type: RuntimeDefault}}
  containers:
  - name: probe
    image: ${TRAFFIC_IMAGE}
    imagePullPolicy: IfNotPresent
    securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
    startupProbe: {periodSeconds: 1, exec: {command: [wget, -q, -O-, "http://127.0.0.1:9090/"]}}
    command:
    - sh
    - -c
    - |
      mkdir -p /tmp/www/cgi-bin; echo ok > /tmp/www/index.html
      # Sends a line every 0.2 s and writes down every line that arrives
      cat > /tmp/www/cgi-bin/hold <<'C'
      #!/bin/sh
      printf 'Content-Type: text/plain\r\n\r\n'
      while echo tick; do sleep 0.2; done &
      while read -r line; do echo "\$line" >> "/tmp/arrived.\$QUERY_STRING"; done
      C
      chmod +x /tmp/www/cgi-bin/hold
      for port in 8080 9090; do
        udpsvd -E 0.0.0.0 \$port dd bs=64 count=1 2>/dev/null &
        httpd -p \$port -h /tmp/www
      done
      wait
Y
    done
  done > "${TRAFFIC_DIR}/pods.yaml"
  chorister_kctl create -f "${TRAFFIC_DIR}/pods.yaml" >/dev/null
  for ns in "$@"; do
    kctl wait pod -n "$ns" --all --for=condition=Ready --timeout=90s >/dev/null
  done
}

# Runs inside a pod: <own name> <seconds to wait> <name=address...>. One line per path tried.
# shellcheck disable=SC2016
TRAFFIC_PROBE='
me=$1 wait=$2; shift 2
say() { echo $me "$@"; }
for target; do
  name=${target%%=*} ip=${target#*=}
  [ "$name" = "$me" ] && continue
  for port in 8080 9090; do
    ( out=$(wget -q -T $wait -O- "http://$ip:$port/" 2>&1)
      case $out in
        ok) say $name tcp/$port open ;;
        *"timed out"*) say $name tcp/$port closed ;;
        *) say $name tcp/$port "answered:" $out ;;
      esac ) &
    ( r=closed # One lost datagram must not look like a closed path
      for try in 1 2 3; do [ "$(echo ok | nc -u -w $(((wait + 1) / 3)) $ip $port 2>/dev/null)" = ok ] && r=open && break; done
      say $name udp/$port $r ) &
  done
done
( nc -z -w $wait $KUBERNETES_SERVICE_HOST 443 2>/dev/null && say cluster/apiserver tcp/443 open || say cluster/apiserver tcp/443 closed ) &
wait'

traffic_ip() {
  kctl get pod -n "${1%/*}" "${1#*/}" -o jsonpath='{.status.podIP}'
}

# traffic_probe <namespace...>: try everything at once, print the results
traffic_probe() {
  local ns pod targets pids=()
  targets="$(for ns in "$@"; do
    kctl get pod -n "$ns" -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}={.status.podIP}{"\n"}{end}' 2>>"${TRAFFIC_DIR}/errors"
  done)" || true
  for ns in "$@"; do
    for pod in api db; do
      # shellcheck disable=SC2086 # one argument per target
      operator_kctl exec -n "$ns" "$pod" -- sh -c "$TRAFFIC_PROBE" probe "${ns}/${pod}" "$TRAFFIC_WAIT" $targets 2>>"${TRAFFIC_DIR}/errors" &
      pids+=($!)
    done
  done
  wait "${pids[@]}" || true
}

# traffic_judge <expected file> <results file> <namespace...>
# Prints what is not as expected. Returns 0 (all as expected), 3 (only KNOWN holes) or 1.
traffic_judge() {
  local expected="$1" results="$2"
  shift 2
  awk -v namespaces="$*" -v expected="$expected" '
    function regex(glob) { gsub(/[.]/, "[.]", glob); gsub(/[*]/, ".*", glob); return "^" glob "$" }
    function wrong(text) { print "  WRONG  " text; bad++ }
    FILENAME == expected {
      sub(/#.*/, ""); known = ($1 == "KNOWN"); if (known) { $1 = ""; $0 = $0 }
      if (NF == 0 && !known) next
      if (NF != 3) { wrong("cannot read line " FNR " of the expected results"); next }
      lines++; line[lines] = FNR; text[lines] = $1 " -> " $2 " " $3; isknown[lines] = known
      from[lines] = regex($1); to[lines] = regex($2); port[lines] = regex($3)
      next
    }
    { path = $1 " -> " $2 " " $3; $1 = $2 = $3 = ""; sub(/^ +/, ""); got[path] = $0 }
    function check(s, d, p,   i, want, known, path, result) {
      path = s " -> " d " " p; result = (path in got) ? got[path] : "not tried"
      want = "closed"; known = 0
      for (i = 1; i <= lines; i++)
        if (s ~ from[i] && d ~ to[i] && p ~ port[i]) { used[i] = 1; want = "open"; if (isknown[i]) known = i }
      if (result == "open") { opened++; sent[s] = 1; reached[d " " p] = 1 }
      paths++
      if (result != want) wrong(path ": " result ", expected " want)
      else if (known) { hole[known]++; holes++ }
    }
    END {
      n = split(namespaces, ns, " "); split("api db", pods, " "); np = split("tcp/8080 tcp/9090 udp/8080 udp/9090", ports, " ")
      for (i = 1; i <= n; i++) for (j = 1; j <= 2; j++) {
        s = ns[i] "/" pods[j]
        for (k = 1; k <= n; k++) for (l = 1; l <= 2; l++) {
          d = ns[k] "/" pods[l]
          if (s != d) for (m = 1; m <= np; m++) check(s, d, ports[m])
        }
        check(s, "cluster/apiserver", "tcp/443")
      }
      for (i = 1; i <= n; i++) for (j = 1; j <= 2; j++) {
        d = ns[i] "/" pods[j]
        if (!(d in sent)) wrong(d " reached nothing, so its closed paths prove nothing")
        for (m = 1; m <= np; m++) if (!((d " " ports[m]) in reached)) wrong("nobody reached " d " " ports[m] ", so closed proves nothing")
      }
      if (!(("cluster/apiserver tcp/443") in reached)) wrong("nobody reached cluster/apiserver tcp/443, so closed proves nothing")
      for (i in hole) print "  KNOWN  " text[i] ": " hole[i] " undeclared paths open, see CHECKLIST.md"
      for (i = 1; i <= lines; i++) if (!used[i]) wrong("line " line[i] " of the expected results matches no path")
      printf "  %d paths, %d open, %d of them known holes, %d wrong\n", paths, opened, holes, bad
      exit bad ? 1 : holes ? 3 : 0
    }' "$expected" "$results"
}

# traffic_expect <opening|closing> <description> <expected file> <namespace...>
# Two rounds in a row must be as expected. Until then it tries again: after "opening" only
# while a declared path isn't open yet, an undeclared one that is open fails at once.
# After "closing" a path gets the time limit to close.
traffic_expect() {
  local change="$1" desc="$2" expected="$3"
  shift 3
  local start=$SECONDS good=0 rounds=0 began rc out undeclared missed TRAFFIC_WAIT="$TRAFFIC_WAIT"
  : > "${TRAFFIC_DIR}/errors"
  while true; do
    began=$SECONDS # A round can take longer than the timeout. One that began before says nothing yet.
    traffic_probe "$@" > "${TRAFFIC_DIR}/results"
    rounds=$((rounds + 1))
    rc=0
    out="$(traffic_judge "$expected" "${TRAFFIC_DIR}/results" "$@")" || rc=$?
    if [[ "$rc" -eq 0 || "$rc" -eq 3 ]]; then
      good=$((good + 1))
      if [[ "$good" -eq 2 ]]; then break; fi
      continue
    fi
    good=0
    undeclared=no missed=no
    if grep -qE ': (open|answered.*), expected closed$' <<<"$out"; then undeclared=yes; fi
    if grep -qE ': closed, expected open$' <<<"$out"; then missed=yes; fi
    if [[ "$change" == opening && "$undeclared" == yes ]]; then break; fi
    # A miss counts only when the long wait didn't help either
    if [[ "$missed" == yes && "$undeclared" == no && "$TRAFFIC_WAIT" != "$TRAFFIC_WAIT_LONG" ]]; then began=$start; fi
    if [[ $((began - start)) -ge "$TRAFFIC_TIMEOUT" ]]; then break; fi
    if [[ "$missed" == yes && "$TRAFFIC_WAIT" != "$TRAFFIC_WAIT_LONG" ]]; then
      TRAFFIC_WAIT="$TRAFFIC_WAIT_LONG"
      echo "  round ${rounds}, load $(cut -d' ' -f1 /proc/loadavg 2>/dev/null): no answer in time, so every path gets ${TRAFFIC_WAIT} s from now on"
      grep -E ': closed, expected open$' <<<"$out" | sed 's/WRONG/MISSED/' | head -n 5 || true
    fi
  done
  # Undeclared paths that are open come first, the rest often follows from one cause
  { grep 'open, expected closed$' <<<"$out"; grep WRONG <<<"$out" | grep -v 'open, expected closed$'; } | head -n 20 || true
  grep -v WRONG <<<"$out"
  desc="${desc} (${rounds} rounds, $((SECONDS - start)) s, ${TRAFFIC_WAIT} s for each path to answer)"
  case "$rc" in
    0) _assert_pass "$desc" ;;
    3) _assert_known "$desc" ;;
    *) _assert_fail "$desc" "$(tail -n 3 "${TRAFFIC_DIR}/errors")" ;;
  esac
}

# traffic_raw <from> <to>: who refuses something that isn't HTTP on port 8080, "pod" or "proxy"
traffic_raw() {
  local out
  out="$(operator_kctl exec -n "${1%/*}" "${1#*/}" -- sh -c \
    "(printf 'this is not http\r\n\r\n'; sleep 1) | nc -w 2 $(traffic_ip "$2") 8080" 2>&1 | tr -d '\r')" || true
  case "$out" in
    HTTP/1.1*"server: envoy"*) echo proxy ;;
    HTTP/1.1*) echo pod ;;
    *) echo "no answer: ${out}" ;;
  esac
}

# ── A connection that stays open ─────────────────────────────────────────────

# traffic_hold <name> <from> <to>: one HTTP request that never ends, a line every 0.2 s both ways
traffic_hold() {
  local name="$1" from="$2" ip
  ip="$(traffic_ip "$3")"
  echo "$3" > "${TRAFFIC_DIR}/held.${name}.to"
  operator_kctl exec -n "${from%/*}" "${from#*/}" -- sh -c "
    ( printf 'POST /cgi-bin/hold?${name} HTTP/1.1\r\nHost: a\r\nContent-Length: 100000000\r\n\r\n'
      while echo line; do sleep 0.2; done ) | nc ${ip} 8080" > "${TRAFFIC_DIR}/held.${name}" 2>/dev/null &
  TRAFFIC_HELD_PIDS+=($!)
  echo $! > "${TRAFFIC_DIR}/held.${name}.pid"
}

# traffic_held <name>: lines so far, "<received by the client> <received by the server>"
traffic_held() {
  local to
  to="$(cat "${TRAFFIC_DIR}/held.${1}.to")"
  echo "$(grep -c tick "${TRAFFIC_DIR}/held.${1}" || true) $(operator_kctl exec -n "${to%/*}" "${to#*/}" -- sh -c "wc -l < /tmp/arrived.${1}" 2>/dev/null || echo 0)"
}

# traffic_wait_held <name...>: all of them carry traffic both ways
traffic_wait_held() {
  local name in out start=$SECONDS
  for name in "$@"; do
    while read -r in out < <(traffic_held "$name"); [[ "$in" -lt 5 || "$out" -lt 5 ]]; do
      if [[ $((SECONDS - start)) -ge 15 ]]; then
        _assert_fail "connection '${name}' carries traffic before the change" "received ${in} lines, sent ${out}"
        break
      fi
      sleep 0.5
    done
    traffic_held "$name" > "${TRAFFIC_DIR}/held.${name}.before"
  done
}

# traffic_expect_cut <control> <name...>: no line gets through any more in either direction,
# while the control connection, whose path is still declared, goes on
traffic_expect_cut() {
  local name before now later took
  local control="$1"
  shift
  for name in "$control" "$@"; do traffic_held "$name" > "${TRAFFIC_DIR}/held.${name}.now"; done
  sleep 3
  for name in "$control" "$@"; do
    read -r -a before < "${TRAFFIC_DIR}/held.${name}.before"
    read -r -a now < "${TRAFFIC_DIR}/held.${name}.now"
    read -r -a later < <(traffic_held "$name")
    took=$(((later[0] - before[0] + 4) / 5)) # 5 lines a second, rounded up
    if [[ "$name" == "$control" ]]; then
      if [[ "${later[0]}" -gt "${now[0]}" && "${later[1]}" -gt "${now[1]}" ]]; then
        _assert_pass "open connection '${name}' goes on, its path is still declared"
      else
        _assert_fail "open connection '${name}' goes on, its path is still declared" "lines before ${now[*]}, 3 s later ${later[*]}"
      fi
    elif ! kill -0 "$(cat "${TRAFFIC_DIR}/held.${name}.pid")" 2>/dev/null; then
      _assert_fail "open connection '${name}' is cut when its path closes" "the client ended, so there is nothing to conclude"
    elif [[ "${later[*]}" == "${now[*]}" && "${now[0]}" -ge "${before[0]}" && "${now[1]}" -ge "${before[1]}" && "${before[0]}" -gt 0 ]]; then
      _assert_pass "open connection '${name}' is cut when its path closes (after the change ${took} s of traffic)"
    else
      _assert_fail "open connection '${name}' is cut when its path closes" "lines in/out at the change ${before[*]}, then ${now[*]}, 3 s later ${later[*]}"
    fi
  done
}

# traffic_cleanup <namespace...>
# Deletes the namespaces of this run; traffic_require_cluster saw that none of them existed.
traffic_cleanup() {
  local pid ns
  for pid in "${TRAFFIC_HELD_PIDS[@]:-}"; do
    if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true; fi
  done
  rm -rf "$TRAFFIC_DIR"
  # The controller has to see these go before their namespaces do
  for ns in "$@"; do
    kctl delete chosandbox,choapplication -n "$ns" --all --timeout=60s >/dev/null || true
  done
  chorister_kctl delete namespace "$@" --ignore-not-found --timeout=60s >/dev/null ||
    echo "[WARN] Could not delete everything. Look at the namespaces: $*" >&2
}
