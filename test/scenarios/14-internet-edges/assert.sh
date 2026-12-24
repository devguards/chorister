#!/usr/bin/env bash
# Scenario 14: The Ways In and Out of the Cluster — assert.sh
# Requires: Cilium with its Gateway API, and python3 on this machine
#
# A server on this machine stands in for a partner on the internet. SCENARIO_OUTSIDE_IP is the
# address at which pods reach this machine; the default fits Kind on Linux.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../lib"
source "${LIB_DIR}/assert.sh"
source "${LIB_DIR}/kubectl.sh"
source "${LIB_DIR}/traffic.sh"

HOME_NS=scen14
APP=scen14-shop
WEB="${APP}-web"
NAMESPACES=("$WEB" "${APP}-calm" "${WEB}-sandbox-alice" scen14-outside)
SERVERS=()

echo "--- Scenario 14: The Ways In and Out of the Cluster ---"
traffic_require_cluster "$HOME_NS" "${NAMESPACES[@]}"
if ! kctl get gatewayclass cilium >/dev/null; then
  echo "[FAIL] Cannot run: Cilium's Gateway API is off in this cluster" >&2
  exit 1
fi
stop() {
  for pid in "${SERVERS[@]:-}"; do if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true; fi; done
  traffic_cleanup "$HOME_NS" "${NAMESPACES[@]}"
}
trap stop EXIT

OUTSIDE_IP="${SCENARIO_OUTSIDE_IP:-$(kctl exec -n kube-system ds/cilium -c cilium-agent -- ip route show default 2>/dev/null | awk '{print $3; exit}')}"
mkdir "${TRAFFIC_DIR}/www"
echo ok > "${TRAFFIC_DIR}/www/index.html"
for port in 18443 18444; do
  python3 -m http.server "$port" --bind "$OUTSIDE_IP" --directory "${TRAFFIC_DIR}/www" >/dev/null 2>&1 &
  SERVERS+=($!)
done

kctl create -f "${SCRIPT_DIR}/fixtures/application.yaml"
kctl create -f - <<Y
apiVersion: discovery.k8s.io/v1
kind: EndpointSlice
metadata: {name: partner, namespace: scen14-outside, labels: {kubernetes.io/service-name: partner}}
addressType: IPv4
ports: [{port: 18443}]
endpoints: [{addresses: ["${OUTSIDE_IP}"]}]
Y
# The labels every workload of chorister has. Here also where they open nothing.
TRAFFIC_LABELS=", chorister.dev/application: ${APP}, chorister.dev/domain: web"
traffic_pods "${NAMESPACES[@]}"
operator_kctl exec -n "$WEB" api -- sh -c 'echo ok > /tmp/www/healthz; echo ok > /tmp/www/private'
# Something that answers on port 53 and isn't the DNS server of the cluster
operator_kctl exec -n scen14-outside api -- httpd -p 53 -h /tmp/www
chorister_kctl create -f "${SCRIPT_DIR}/fixtures/network.yaml"
for _ in $(seq 30); do
  if kctl get service -n "$WEB" cilium-gateway-chorister-internet-gateway >/dev/null 2>&1; then break; fi
  sleep 1
done
GATEWAY="$(kctl get service -n "$WEB" cilium-gateway-chorister-internet-gateway -o jsonpath='{.spec.clusterIP}')"

# look: try every way in and out at once. One line per attempt: <from> <what> <result>
look() {
  local ns pids=()
  local dns53 host="Host: ${APP}-web.chorister.internal"
  dns53="$(traffic_ip scen14-outside/api)"
  for ns in "${NAMESPACES[@]}"; do
    # shellcheck disable=SC2016 # expands in the pod
    operator_kctl exec -n "$ns" db -- sh -c '
      get() { n=$1; shift; out=$(wget -q -T 2 -O- "$@" 2>&1)
        case $out in ok) r=open ;; *"timed out"*) r=closed ;; *"404 Not Found"*) r=404 ;; *"403 Forbidden"*) r=403 ;; *) r="answered:$out" ;; esac
        echo $me $n $r; }
      # "answered" also when the server has no answer, as in a cluster without internet
      ask() { case "$1 $(nslookup -type=a $1 2>&1)" in *REFUSED*) r=refused ;; kubernetes*Name:*) r=answered ;; kubernetes*) r=failed ;; *) r=answered ;; esac
        echo $me dns:$1 $r; }
      me=$1
      if [ $me = scen14-outside ]; then
        get gateway/healthz --header "$3" http://$2/healthz & get gateway/private --header "$3" http://$2/private &
      fi
      get partner:18443 http://partner.scen14-outside.svc.cluster.local:18443/ &
      get partner:18444 http://partner.scen14-outside.svc.cluster.local:18444/ &
      get anybody:53 http://$4:53/ &
      ask kubernetes.default.svc.cluster.local & ask approved.example.com & ask secret.example.com &
      wait' look "$ns" "$GATEWAY" "$host" "$dns53" 2>>"${TRAFFIC_DIR}/errors" &
    pids+=($!)
  done
  wait "${pids[@]}" || true
}

# expect_edges <description> <gateway/healthz> <partner:18443 from web>: twice in a row as
# expected, within the time limit. The unmanaged namespace is the control: it gets through
# everywhere, so "closed" from a domain isn't a server that is down.
expect_edges() {
  local start=$SECONDS good=0 want got ns
  want="$({
    echo "scen14-outside gateway/healthz $2"
    echo "scen14-outside gateway/private 404"
    for ns in "${NAMESPACES[@]}"; do
      local partner=closed other=closed approved=refused secret=refused
      if [[ "$ns" == "$WEB" ]]; then partner="$3"; if [[ "$3" == open ]]; then approved=answered; fi; fi
      if [[ "$ns" == scen14-outside ]]; then partner=open other=open approved=answered secret=answered; fi
      echo "$ns partner:18443 $partner"
      echo "$ns partner:18444 $other"
      echo "$ns anybody:53 $other"
      echo "$ns dns:kubernetes.default.svc.cluster.local answered"
      echo "$ns dns:approved.example.com $approved"
      echo "$ns dns:secret.example.com $secret"
    done
  } | sort)"
  while [[ "$good" -lt 2 && $((SECONDS - start)) -lt "$TRAFFIC_TIMEOUT" ]]; do
    got="$(look | sort)"
    if [[ "$got" == "$want" ]]; then good=$((good + 1)); else good=0; fi
  done
  if [[ "$good" -eq 2 ]]; then
    _assert_pass "$1 ($((SECONDS - start)) s)"
  else
    _assert_fail "$1" "$(diff <(echo "$want") <(echo "$got") | sed 's/^</expected/; s/^>/got     /' | grep -E '^(expected|got)' || true)"
  fi
}

network() { chorister_kctl patch chonetwork api -n "$WEB" --type=json -p "$1" >/dev/null; }

expect_edges "in: only the public path, through the gateway. Out: only the approved host, port and names" open open
traffic_expect opening "past the gateway nobody gets in" "${SCRIPT_DIR}/expected-pairs.txt" "${NAMESPACES[@]}"
assert_eq False "$(kctl get chonetwork api -n "$WEB" -o jsonpath='{.status.conditions[?(@.type=="JWTEnforced")].status}')" \
  "the status says that nobody checks the login"

ingress="$(kctl get chonetwork api -n "$WEB" -o jsonpath='{.spec.ingress}')"
network '[{"op": "remove", "path": "/spec/ingress"}]'
expect_edges "removing ingress closes the way in and nothing else" 404 open

network "[{\"op\": \"add\", \"path\": \"/spec/ingress\", \"value\": ${ingress}}]"
kctl patch choapplication "$APP" -n "$HOME_NS" --type=json \
  -p '[{"op": "remove", "path": "/spec/policy/network/egress"}]' >/dev/null
expect_edges "a host the application no longer approves is closed, the way in stays" open closed

kctl patch choapplication "$APP" -n "$HOME_NS" --type=json \
  -p '[{"op": "replace", "path": "/spec/policy/network/ingress/allowAnonymousRoutes", "value": false}]' >/dev/null
expect_edges "a path without a login closes when the application no longer allows those" 404 closed

kctl delete chonetwork api -n "$WEB" >/dev/null
expect_edges "deleting the ChoNetwork closes both" 404 closed

print_summary
