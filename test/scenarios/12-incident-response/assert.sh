#!/usr/bin/env bash
# Scenario 12: Incident Response — Isolate and Recover — assert.sh
# Requires: Cilium with its Gateway API, a ChoCluster whose monitoring stack is up, the chorister CLI
# and python3 on this machine
#
# SCENARIO_OUTSIDE_IP is the address at which pods reach this machine; the default fits Kind
# on Linux. A server here stands in for a partner on the internet.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../lib"
source "${LIB_DIR}/assert.sh"
source "${LIB_DIR}/kubectl.sh"
source "${LIB_DIR}/chorister.sh"
source "${LIB_DIR}/traffic.sh"

APP=scen12-shop
PAY="${APP}-payments"
NAMESPACES=("$PAY" "${APP}-web" scen12-bank-office scen12-outside)
SERVER="" LOKI="" START=$SECONDS

echo "--- Scenario 12: Incident Response — Isolate and Recover ---"
traffic_require_cluster "${NAMESPACES[@]}"
stop() {
  local pid
  for pid in $SERVER $LOKI; do kill "$pid" 2>/dev/null || true; done
  # The CLI finds applications only in cho-system, which isn't this scenario's to delete
  kctl delete choapplication -n cho-system "$APP" scen12-bank --ignore-not-found --timeout=60s >/dev/null || true
  kctl get chopromotionrequest -n cho-system -o name | { grep "/${PAY}-" || true; } |
    xargs -r -n 1 kubectl ${KUBECTL_CONTEXT:+--context "$KUBECTL_CONTEXT"} delete -n cho-system >/dev/null || true
  traffic_cleanup "${NAMESPACES[@]}"
}
trap stop EXIT
cli() { cho "$@" 2>&1; }

OUTSIDE_IP="${SCENARIO_OUTSIDE_IP:-$(kctl exec -n kube-system ds/cilium -c cilium-agent -- ip route show default 2>/dev/null | awk '{print $3; exit}')}"
mkdir "${TRAFFIC_DIR}/www"
echo ok > "${TRAFFIC_DIR}/www/index.html"
python3 -m http.server 18445 --bind "$OUTSIDE_IP" --directory "${TRAFFIC_DIR}/www" >/dev/null 2>&1 &
SERVER=$!

kctl get namespace cho-system >/dev/null 2>&1 || kctl create namespace cho-system
kctl create -f "${SCRIPT_DIR}/fixtures/applications.yaml"
open_ways cho-system "$APP"
open_ways cho-system scen12-bank
kctl create -f - <<Y2
apiVersion: discovery.k8s.io/v1
kind: EndpointSlice
metadata: {name: partner, namespace: scen12-outside, labels: {kubernetes.io/service-name: partner}}
addressType: IPv4
ports: [{port: 18445}]
endpoints: [{addresses: ["${OUTSIDE_IP}"]}]
Y2
# Egress is for pods with the labels every workload of chorister has
TRAFFIC_LABELS=", chorister.dev/application: ${APP}, chorister.dev/domain: payments"
traffic_pods "${NAMESPACES[@]}"
operator_kctl exec -n "$PAY" api -- sh -c 'echo ok > /tmp/www/healthz'
chorister_kctl create -f - <<Y2
apiVersion: v1
kind: Service
metadata: {name: api, namespace: ${PAY}}
spec: {selector: {app: api}, ports: [{port: 8080}]}
Y2
# A way in that asks for a login is never ready, so the promotion is never completed
PROMOTED=copied into_production cho-system "$APP" payments < "${SCRIPT_DIR}/fixtures/network.yaml"
for _ in $(seq 30); do
  if kctl get service -n "$PAY" cilium-gateway-chorister-internet-gateway >/dev/null 2>&1; then break; fi
  sleep 1
done
GATEWAY="$(kctl get service -n "$PAY" cilium-gateway-chorister-internet-gateway -o jsonpath='{.spec.clusterIP}')"

# Without DNS a name is looked for until the time is up, so there is a limit.
# look: the ways between payments and the world. Prints "<way in> <way out> <DNS>"
look() {
  # shellcheck disable=SC2016 # expands in the pod
  {
    operator_kctl exec -n scen12-outside db -- sh -c '
      [ "$(wget -q -T 2 -O- --header "Host: '"$PAY"'.chorister.internal" "http://$0/healthz" 2>&1)" = ok ] && echo 1:open || echo 1:closed' "$GATEWAY" &
    operator_kctl exec -n "$PAY" db -- sh -c '
      ( [ "$(wget -q -T 2 -O- http://$0:18445/ 2>&1)" = ok ] && echo 3:open-by-address || echo 3:closed ) &
      ( [ "$(timeout 4 wget -q -T 2 -O- http://partner.scen12-outside.svc.cluster.local:18445/ 2>&1)" = ok ] && echo 2:open || echo 2:closed ) &
      ( timeout 4 nslookup -type=a kubernetes.default.svc.cluster.local 2>&1 | grep -q Name: && echo 4:open || echo 4:closed ) &
      wait' "$OUTSIDE_IP" &
    wait
  } 2>>"${TRAFFIC_DIR}/errors" | sort | cut -d: -f2 | tr '\n' ' '
}

# expect_ways <description> <in> <out by name> <out by address> <DNS>: twice in a row, within the time limit
expect_ways() {
  local start=$SECONDS good=0 got
  while [[ "$good" -lt 2 && $((SECONDS - start)) -lt "$TRAFFIC_TIMEOUT" ]]; do
    got="$(look)"
    if [[ "$got" == "$2 $3 $4 $5 " ]]; then good=$((good + 1)); else good=0; fi
  done
  if [[ "$good" -eq 2 ]]; then _assert_pass "$1 ($((SECONDS - start)) s)"; else _assert_fail "$1" "gateway, partner by name, by address, DNS: ${got}"; fi
}

health() {
  kctl get choapplication "$APP" -n cho-system -o jsonpath="{.status.conditions[?(@.type==\"DomainHealthy-payments\")].status}"
}

traffic_expect opening "before the incident every declared path is open, and nothing else" "${SCRIPT_DIR}/expected-declared.txt" "${NAMESPACES[@]}"
expect_ways "and the ways to and from the internet" open open open-by-address open
traffic_hold in "${APP}-web/api" "${PAY}/api"
traffic_hold out "${PAY}/db" scen12-bank-office/api
traffic_hold control "${PAY}/db" "${PAY}/api"
traffic_wait_held in out control

# Something in payments goes wrong: a pod that runs and never gets ready
chorister_kctl create -f - >/dev/null <<Y2
apiVersion: v1
kind: Pod
metadata: {name: broken, namespace: ${PAY}}
spec:
  terminationGracePeriodSeconds: 0
  securityContext: {runAsNonRoot: true, runAsUser: 1000, seccompProfile: {type: RuntimeDefault}}
  containers:
  - name: broken
    image: ${TRAFFIC_IMAGE}
    imagePullPolicy: IfNotPresent
    command: [sleep, "3600"]
    readinessProbe: {exec: {command: ["false"]}}
    securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
Y2
kctl wait pod broken -n "$PAY" --for=condition=Ready=false --timeout=30s >/dev/null

rc=0
out="$(cli admin isolate --app "$APP" --domain payments)" || rc=$?
assert_eq "0 1" "$rc $(grep -c 'payments in application scen12-shop is isolated' <<<"$out")" "admin isolate says that the domain is isolated"
traffic_expect closing "isolated: nothing gets in or out, and its own pods still talk" "${SCRIPT_DIR}/expected-isolated.txt" "${NAMESPACES[@]}"
traffic_expect_cut control in out
expect_ways "no way to or from the internet, no DNS" closed closed closed closed
assert_eq False "$(health)" "the status says that the domain is not healthy"
rc=0
out="$(cli promote --app "$APP" --domain payments --sandbox promoter)" || rc=$?
assert_eq "1 1" "$rc $(grep -c 'is isolated' <<<"$out")" "a promotion to it is refused"

kctl delete pod broken -n "$PAY" >/dev/null
rc=0
cli admin unisolate --app "$APP" --domain payments || rc=$?
assert_eq 0 "$rc" "admin unisolate works"
traffic_expect opening "afterwards the declared paths are open again, and nothing else" "${SCRIPT_DIR}/expected-declared.txt" "${NAMESPACES[@]}"
expect_ways "and the ways to and from the internet" open open open-by-address open
assert_eq True "$(health)" "the domain is healthy again"
rc=0
cli promote --app "$APP" --domain payments --sandbox promoter || rc=$?
assert_eq 0 "$rc" "promotions can be requested again"

# ── No false alarm ───────────────────────────────────────────────────────────

# Everything above was done by chorister, so it may not report a rule as somebody else's. It looks
# after each change, so an alarm that came and went is in the log only.
# Not kctl: a function in the background is a shell of its own, and killing that leaves kubectl running
MON="$(kctl get chocluster -o jsonpath='{.items[0].spec.observability.monitoringNamespace}')"
kubectl ${KUBECTL_CONTEXT:+--context "$KUBECTL_CONTEXT"} port-forward -n "${MON:-cho-monitoring}" svc/loki 13112:3100 >/dev/null 2>&1 &
LOKI=$!
for _ in $(seq 20); do
  rc=0
  log="$(cho admin audit --loki-url http://localhost:13112 --since "$((SECONDS - START))s" --limit 1000 -o json 2>/dev/null)" || rc=$?
  if [[ "$rc" == 0 && "$log" == *DomainRestored*"$APP"* ]]; then break; fi
  sleep 1
done
assert_eq "yes 0" "$(grep -q "$APP" <<<"$log" && echo yes || echo no) $(grep -c ForeignNetworkPolicyFound <<<"$log" || true)" \
  "the audit log has what happened, and no network rule of somebody else in it"
assert_eq "True True" "$(kctl get choapplication "$APP" -n cho-system -o jsonpath='{.status.conditions[?(@.type=="NetworkIsolated")].status}') $(
  kctl get chosandbox "${PAY}-promoter" -n cho-system -o jsonpath='{.status.conditions[?(@.type=="NetworkIsolated")].status}')" \
  "NetworkIsolated is True for production and for the sandbox"

print_summary
