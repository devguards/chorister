#!/usr/bin/env bash
# Scenario 15: Who Reaches the Audit Log — assert.sh
# Requires: Cilium, the controller running in the cluster, a ChoCluster whose monitoring stack is up,
# and the chorister CLI
#
# Loki, Mimir, Tempo and Alloy have no login, and Grafana could show others what it reads. This tries them from a pod outside, from a
# pod next to them and from the pod of Grafana, and checks that the controller and the CLI still get in.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../lib"
source "${LIB_DIR}/assert.sh"
source "${LIB_DIR}/kubectl.sh"
source "${LIB_DIR}/chorister.sh"
source "${LIB_DIR}/traffic.sh"

OUT=scen15-outside
STRANGER=scen15-stranger
FORWARD=""

echo "--- Scenario 15: Who Reaches the Audit Log ---"
traffic_require_cluster "$OUT"
MON="$(kctl get chocluster -o jsonpath='{.items[0].spec.observability.monitoringNamespace}')"
MON="${MON:-cho-monitoring}"
stop() {
  if [[ -n "$FORWARD" ]]; then kill "$FORWARD" 2>/dev/null || true; fi
  kctl delete pod -n "$MON" "$STRANGER" --ignore-not-found --wait=false >/dev/null || true
  traffic_cleanup "$OUT"
}
trap stop EXIT
kctl config view --minify --flatten > "${TRAFFIC_DIR}/kubeconfig"

for part in loki mimir tempo alloy grafana; do
  kctl rollout status deployment "$part" -n "$MON" --timeout=60s >/dev/null
done
kctl create namespace "$OUT" >/dev/null
traffic_pods "$OUT"
# A pod in the namespace of the monitoring stack that isn't part of it
kctl create -n "$MON" -f - >/dev/null <<Y
apiVersion: v1
kind: Pod
metadata: {name: ${STRANGER}, labels: {app: ${STRANGER}}}
spec:
  terminationGracePeriodSeconds: 0
  containers: [{name: probe, image: "${TRAFFIC_IMAGE}", imagePullPolicy: IfNotPresent, command: [sleep, "3600"]}]
Y
kctl wait pod "$STRANGER" -n "$MON" --for=condition=Ready --timeout=60s >/dev/null

TARGETS="$(for part in loki:3100 mimir:9009 tempo:3200 alloy:12345 grafana:3000; do
  name="${part%:*}" port="${part#*:}"
  echo "${name}=$(kctl get pod -n "$MON" -l "app=${name}" -o jsonpath='{.items[0].status.podIP}'):${port}"
done)"

# knock <namespace> <pod>: the parts of the stack that take a connection from it, by address, plus
# whether it can add a line to the audit log and read it by the name of the service
# shellcheck disable=SC2016 # expands in the pod
knock() {
  # shellcheck disable=SC2086 # one argument per target
  operator_kctl exec -n "$1" "$2" -- sh -c '
    loki=http://loki.$0.svc.cluster.local:3100
    for t; do
      a=${t#*=}
      ( nc -z -w 2 ${a%:*} ${a#*:} 2>/dev/null && echo ${t%%=*} ) &
    done
    ( timeout 6 wget -q -T 2 -O- "$loki/loki/api/v1/labels" 2>/dev/null | grep -q success && echo read ) &
    ( wget -q -T 2 -O- --header "Content-Type: application/json" --post-data "{\"streams\":[]}" "$loki/loki/api/v1/push" 2>&1 |
        grep -q "HTTP/1.1 [24]" && echo write ) &
    wait' "$MON" $TARGETS 2>/dev/null | sort | tr '\n' ' '
}

assert_eq ok "$(operator_kctl exec -n "$OUT" api -- wget -q -T 2 -O- "http://$(traffic_ip "${OUT}/db"):8080/")" "the pod outside does reach its neighbour, so its network works"
# Twice: the first answer could be a lost packet
for _ in 1 2; do
  assert_eq "" "$(knock "$OUT" api)" "a pod outside reaches no part of the monitoring stack and can't read or write the audit log"
  assert_eq "alloy grafana mimir tempo " "$(knock "$MON" "$STRANGER")" "a pod next to the stack reaches all of it but the audit log"
done
grafana="$(kctl get pod -n "$MON" -l app=grafana -o jsonpath='{.items[0].metadata.name}')"
assert_eq "alloy grafana mimir tempo " "$(knock "$MON" "$grafana")" "Grafana can't read or write the audit log"
# shellcheck disable=SC2016 # expands in the pod
refusal="$(operator_kctl exec -n "$MON" "$STRANGER" -- sh -c 'wget -q -T 5 -O- --header "Authorization: Basic $(printf admin:admin | base64)" "http://$0:3000/api/user" 2>&1 || true' \
  "$(kctl get pod -n "$MON" "$grafana" -o jsonpath='{.status.podIP}')")"
assert_contains "$refusal" "401" "Grafana refuses the login that its image comes with"

# The controller writes a line every minute and keeps the time of the last one Loki took
checked() { kctl get configmap -n cho-system chorister-audit-head -o jsonpath='{.data.head}' | sed 's/.*"checked":"\([^"]*\)".*/\1/'; }
before="$(checked)" after="$before"
for _ in $(seq 75); do
  after="$(checked)"
  if [[ "$after" != "$before" ]]; then break; fi
  sleep 1
done
assert_ne "$before" "$after" "the controller still writes to the audit log"

# People read it through kubectl port-forward, which enters through the node
kctl port-forward -n "$MON" svc/loki 13115:3100 >/dev/null 2>&1 &
FORWARD=$!
sleep 2
rc=0
out="$(CHORISTER_LOKI_URL=http://localhost:13115 cho --kubeconfig "${TRAFFIC_DIR}/kubeconfig" admin audit verify --since 1h 2>&1)" || rc=$?
assert_eq 0 "$rc" "admin audit verify works through kubectl port-forward: $(tail -n 1 <<<"$out")"

# Somebody opens the log: the controller closes it again
kctl patch networkpolicy loki -n "$MON" --type=json -p '[{"op": "replace", "path": "/spec/ingress", "value": [{}]}]' >/dev/null
start=$SECONDS
until [[ "$(kctl get networkpolicy loki -n "$MON" -o jsonpath='{.spec.ingress[0].ports[0].port}')" == 3100 || $((SECONDS - start)) -ge 20 ]]; do sleep 1; done
sleep 1
assert_eq "" "$(knock "$OUT" api)" "a policy that was changed to let everybody in is closed again"

print_summary
