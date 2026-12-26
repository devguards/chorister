#!/usr/bin/env bash
# Scenario 09: Cross-Application Link — assert.sh
# Requires: Cilium, the chorister CLI
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../lib"
source "${LIB_DIR}/assert.sh"
source "${LIB_DIR}/kubectl.sh"
source "${LIB_DIR}/chorister.sh"
source "${LIB_DIR}/traffic.sh"

HOME_NS=scen09
NAMESPACES=(scen09-retail-payments scen09-retail-web scen09-capital-pricing scen09-capital-evil scen09-outside)

consent() {
  kctl patch choapplication scen09-capital -n "$HOME_NS" --type=json \
    -p "[{\"op\": \"add\", \"path\": \"/spec/domains/0/supplies/consumers\", \"value\": $1}]"
}

echo "--- Scenario 09: Cross-Application Link ---"
traffic_require_cluster "$HOME_NS" scen09-team "${NAMESPACES[@]}"
trap 'traffic_cleanup "$HOME_NS" scen09-team "${NAMESPACES[@]}"' EXIT

kctl create -f "${SCRIPT_DIR}/fixtures/applications.yaml"
wait_for_namespace scen09-capital-pricing
pricing_uid="$(kctl get namespace scen09-capital-pricing -o jsonpath='{.metadata.uid}')"
kctl create -f "${SCRIPT_DIR}/fixtures/impostor.yaml"
refusal="$(kctl patch choapplication scen09-capital -n scen09-team --type=merge -p '{"spec": {"domains": [
  {"name": "evil", "consumes": [{"domain": "pricing", "services": ["api"], "port": 8080}]},
  {"name": "pricing", "supplies": {"services": ["api"], "port": 8080}}]}}' 2>&1 || true)"
assert_contains "$refusal" "already belongs to ChoApplication/scen09/scen09-capital" \
  "an application of the same name in another namespace can't take the domain"
traffic_pods "${NAMESPACES[@]}"

# Somebody approves both, so only the consent of the other application is missing
open_ways "$HOME_NS" scen09-retail
open_ways "$HOME_NS" scen09-capital
traffic_expect opening "a link stays closed until the other application agrees" "${SCRIPT_DIR}/expected-no-consent.txt" "${NAMESPACES[@]}"

consent '[{"application": "scen09-retail", "domain": "payments"}]'
# Now both declare it. The same pods get through further down, so closed means that chorister closes it.
opening_waits "$HOME_NS" scen09-capital >/dev/null
traffic_expect opening "a link that both declare stays closed until somebody else approves it" "${SCRIPT_DIR}/expected-no-consent.txt" "${NAMESPACES[@]}"
open_ways "$HOME_NS" scen09-capital
traffic_expect opening "with consent and approval the link is open, and nothing else" "${SCRIPT_DIR}/expected-consent.txt" "${NAMESPACES[@]}"

traffic_hold link scen09-retail-payments/api scen09-capital-pricing/api
traffic_hold control scen09-capital-pricing/db scen09-capital-pricing/api
traffic_wait_held link control

consent '[]'
traffic_expect closing "withdrawing consent closes the link, and nobody has to approve that" "${SCRIPT_DIR}/expected-no-consent.txt" "${NAMESPACES[@]}"
traffic_expect_cut control link

kctl delete choapplication scen09-capital -n scen09-team --timeout=60s
assert_eq "${pricing_uid} Active" \
  "$(kctl get namespace scen09-capital-pricing -o jsonpath='{.metadata.uid} {.status.phase}')" \
  "deleting it leaves the namespace of the real one alone"

print_summary
