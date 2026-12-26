#!/usr/bin/env bash
# Scenario 04: Network Isolation and Cross-Domain Traffic — assert.sh
# Requires: Cilium, the chorister CLI
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../lib"
source "${LIB_DIR}/assert.sh"
source "${LIB_DIR}/kubectl.sh"
source "${LIB_DIR}/chorister.sh"
source "${LIB_DIR}/traffic.sh"

HOME_NS=scen04
APP=scen04-shop
SANDBOX_NS="${APP}-payments-sandbox-alice"
NAMESPACES=("${APP}-payments" "${APP}-auth" "${APP}-vault" "${APP}-web" "$SANDBOX_NS" scen04-outside)

echo "--- Scenario 04: Network Isolation and Cross-Domain Traffic ---"
traffic_require_cluster "$HOME_NS" "${NAMESPACES[@]}"
trap 'traffic_cleanup "$HOME_NS" "${NAMESPACES[@]}"' EXIT

kctl create -f "${SCRIPT_DIR}/fixtures/applications.yaml"
open_ways "$HOME_NS" "$APP"
traffic_pods "${NAMESPACES[@]}"
assert_contains "$(kctl create -f "${SCRIPT_DIR}/fixtures/sandbox-egress.yaml" 2>&1 || true)" \
  "only chorister changes network policies" "nobody can add a policy to a sandbox, not even a cluster administrator"

traffic_expect opening "only the declared paths are open" "${SCRIPT_DIR}/expected-declared.txt" "${NAMESPACES[@]}"

assert_eq proxy "$(traffic_raw "${APP}-payments/api" "${APP}-vault/api")" \
  "payments cannot send anything but HTTP to the restricted domain"
assert_eq pod "$(traffic_raw "${APP}-vault/db" "${APP}-vault/api")" \
  "within the restricted domain the same bytes do arrive"

traffic_hold plain "${APP}-payments/api" "${APP}-auth/api"
traffic_hold through-proxy "${APP}-payments/api" "${APP}-vault/api"
traffic_hold control "${APP}-auth/db" "${APP}-auth/api"
traffic_wait_held plain through-proxy control

kctl patch choapplication "$APP" -n "$HOME_NS" --type=json \
  -p '[{"op": "remove", "path": "/spec/domains/0/consumes"}]'
traffic_expect closing "removing a declaration closes its paths" "${SCRIPT_DIR}/expected-removed.txt" "${NAMESPACES[@]}"
traffic_expect_cut control plain through-proxy

print_summary
