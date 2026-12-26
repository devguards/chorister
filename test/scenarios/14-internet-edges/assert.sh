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
source "${LIB_DIR}/chorister.sh"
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
open_ways "$HOME_NS" "$APP"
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
chorister_kctl create -f - <<Y
apiVersion: v1
kind: Service
metadata: {name: api, namespace: ${WEB}}
spec: {selector: {app: api}, ports: [{port: 8080}]}
Y
export PROMOTED=copied # A way in that asks for a login is never ready.
# network [sed script]: production gets the ChoNetwork of the fixture, changed by the script
network() { sed "${1:-}" "${SCRIPT_DIR}/fixtures/network.yaml" | into_production "$HOME_NS" "$APP" web; }
network
# find_gateway: chorister makes the gateway, Cilium its Service. A new one has a new address.
find_gateway() {
  for _ in $(seq 30); do
    if GATEWAY="$(kctl get service -n "$WEB" cilium-gateway-chorister-internet-gateway -o jsonpath='{.spec.clusterIP}' 2>/dev/null)"; then return 0; fi
    sleep 1
  done
  echo "[FAIL] Cilium made no Service for a gateway in $WEB. $(kctl get gateway -n "$WEB" 2>&1)" >&2
  exit 1
}
find_gateway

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
  local start=$SECONDS good=0 want got ns private=404
  if [[ "$2" == closed ]]; then private=closed; fi # There is no gateway any more that says so.
  want="$({
    echo "scen14-outside gateway/healthz $2"
    echo "scen14-outside gateway/private $private"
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
    # Then its address belongs to nobody. The request leaves the cluster, and a proxy out there
    # may answer. Only the gateway says 404.
    if [[ "$2" == closed ]]; then got="$(sed -E 's#(gateway/[a-z]+) 403$#\1 closed#' <<<"$got")"; fi
    if [[ "$got" == "$want" ]]; then good=$((good + 1)); else good=0; fi
  done
  if [[ "$good" -eq 2 ]]; then
    _assert_pass "$1 ($((SECONDS - start)) s)"
  else
    _assert_fail "$1" "$(diff <(echo "$want") <(echo "$got") | sed 's/^</expected/; s/^>/got     /' | grep -E '^(expected|got)' || true)"
  fi
}

expect_edges "in: only the public path, through the gateway. Out: only the approved host, port and names" open open
traffic_expect opening "past the gateway nobody gets in" "${SCRIPT_DIR}/expected-pairs.txt" "${NAMESPACES[@]}"
assert_eq False "$(kctl get chonetwork api -n "$WEB" -o jsonpath='{.status.conditions[?(@.type=="JWTEnforced")].status}')" \
  "the status says that nobody checks the login"
refusal="$(kctl delete gateway chorister-internet-gateway -n "$WEB" 2>&1 || true)"
assert_contains "$refusal" "only chorister changes network policies" "nobody else changes the gateway"
gateway_uid() { kctl get gateway chorister-internet-gateway -n "$WEB" -o jsonpath='{.metadata.uid}' 2>/dev/null || true; }
before="$(gateway_uid)"
chorister_kctl delete gateway chorister-internet-gateway -n "$WEB" >/dev/null
for _ in $(seq 10); do after="$(gateway_uid)"; if [[ -n "$after" && "$after" != "$before" ]]; then break; fi; sleep 1; done
assert_eq yes "$(if [[ -n "$after" && "$after" != "$before" ]]; then echo yes; fi)" "a gateway that is gone comes back"

network '/^  ingress:/,/^  egress:/{/^  egress:/!d}'
assert_eq "" "$(kctl get chonetwork api -n "$WEB" -o jsonpath='{.spec.ingress}')" "a promotion takes ingress out of production"
expect_edges "removing ingress closes the way in and nothing else" closed open
assert_eq "" "$(kctl get gateway -n "$WEB" -o name)" "the gateway goes with the last ingress"

network
find_gateway
kctl patch choapplication "$APP" -n "$HOME_NS" --type=json \
  -p '[{"op": "remove", "path": "/spec/policy/network/egress"}]' >/dev/null
expect_edges "a host the application no longer approves is closed, the way in stays" open closed

kctl patch choapplication "$APP" -n "$HOME_NS" --type=json \
  -p '[{"op": "replace", "path": "/spec/policy/network/ingress/allowAnonymousRoutes", "value": false}]' >/dev/null
expect_edges "a path without a login closes when the application no longer allows those" 404 closed

# With "foreground" Kubernetes deletes the rules itself, with "orphan" it takes their owner off
# and leaves them. The admission rules have to let it, and chorister has to close them anyway.
kctl patch choapplication "$APP" -n "$HOME_NS" --type=json -p '[
  {"op": "replace", "path": "/spec/policy/network/ingress/allowAnonymousRoutes", "value": true},
  {"op": "add", "path": "/spec/policy/network/egress", "value": {"allowlist": [{"host": "partner.scen14-outside.svc.cluster.local", "port": 18443}, {"host": "approved.example.com", "port": 443}]}}]' >/dev/null
open_ways "$HOME_NS" "$APP" # What was taken back needs an approval again.
for cascade in background foreground orphan; do
  if [[ "$cascade" != background ]]; then
    network
    find_gateway
  fi
  expect_edges "both ways are open before the ChoNetwork goes (${cascade})" open open
  chorister_kctl delete chonetwork api -n "$WEB" --cascade="$cascade" --timeout=60s >/dev/null
  expect_edges "deleting the ChoNetwork closes both (${cascade})" closed closed
  assert_eq "" "$(kctl get ciliumnetworkpolicy,httproute -n "$WEB" -o name | grep /api- || true)" "and leaves no rule of it (${cascade})"
done

print_summary
