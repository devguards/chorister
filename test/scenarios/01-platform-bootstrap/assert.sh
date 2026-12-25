#!/usr/bin/env bash
# Scenario 01: Platform Bootstrap — assert.sh
# Requires: Cilium, and the controller running in the cluster (README.md, "Quick start")
#
# A platform admin runs setup again, takes away what setup made and gets it back, and creates the
# first application. Setup keeps the image that runs, unless SCENARIO_IMAGE names another one that
# the nodes can get. Whether the paths of an application are closed: scenario 04.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../lib"
source "${LIB_DIR}/assert.sh"
source "${LIB_DIR}/kubectl.sh"
source "${LIB_DIR}/chorister.sh"

APP="scen01-myapp"
CONTROLLER=(-n cho-system deployment/chorister-controller-manager)
image() { kctl get "${CONTROLLER[@]}" -o jsonpath='{.spec.template.spec.containers[0].image}'; }
IMAGE="${SCENARIO_IMAGE:-$(image)}"

cleanup() {
  cho admin app delete "$APP" --confirm >/dev/null 2>&1 || true
  wait_for_namespace_gone "${APP}-payments" 120 >/dev/null || true
  wait_for_namespace_gone "${APP}-auth" 120 >/dev/null || true
}
trap cleanup EXIT

echo "--- Scenario 01: Platform Bootstrap ---"

# ── Setup ────────────────────────────────────────────────────────────────────

rc=0
output="$(cho setup --image "$IMAGE" 2>&1)" || rc=$?
assert_exit_ok "$rc" "chorister setup"
[[ "$rc" == 0 ]] || echo "$output"
assert_eq "$IMAGE" "$(image)" "the controller runs the image that was asked for"

before="$(kctl get "${CONTROLLER[@]}" -o jsonpath='{.metadata.generation}')"
rc=0
output="$(cho setup 2>&1)" || rc=$?
assert_exit_ok "$rc" "a second setup without --image"
assert_contains "$output" "0 created, 0 updated" "it changes nothing"
assert_eq "$IMAGE/$before" "$(image)/$(kctl get "${CONTROLLER[@]}" -o jsonpath='{.metadata.generation}')" "the controller goes on as it was"

# Without this binding, everybody with the rights to do it could write network policies.
rule=validatingadmissionpolicybinding/chorister-network-policies
kctl delete "$rule" >/dev/null
rc=0
output="$(cho setup --dry-run 2>&1)" || rc=$?
assert_exit_ok "$rc" "chorister setup --dry-run"
assert_contains "$output" "1 created" "it says that an admission rule is missing"
assert_empty "$(kctl get "$rule" --ignore-not-found -o name)" "and leaves it at that"
rc=0
cho setup >/dev/null 2>&1 || rc=$?
assert_exit_ok "$rc" "setup after somebody deleted an admission rule"
assert_not_empty "$(kctl get "$rule" --ignore-not-found -o name)" "the rule is there again"

assert_eq "True True True True" "$(kctl get chocluster default \
  -o jsonpath='{.status.conditions[?(@.type=="Ready")].status} {.status.conditions[?(@.type=="SchemasInstalled")].status} {.status.conditions[?(@.type=="WebhooksInstalled")].status} {.status.conditions[?(@.type=="AdmissionRulesInstalled")].status}')" \
  "the ChoCluster says that chorister, its kinds, webhooks and rules are ready"

# ── The first application ────────────────────────────────────────────────────

rc=0
output="$(cho version 2>/dev/null)" || rc=$?
assert_exit_ok "$rc" "chorister version"
assert_contains "$output" "chorister" "it says what it is the version of"
rc=0
output="$(cho admin app list 2>/dev/null)" || rc=$?
assert_exit_ok "$rc" "chorister admin app list"
assert_not_contains "$output" "$APP" "the application isn't there yet"

rc=0
cho admin app create "$APP" --owners platform-admin@example.com --compliance essential --domains payments,auth >/dev/null || rc=$?
assert_exit_ok "$rc" "chorister admin app create"
rc=0
wait_for_condition cho-system choapplication "$APP" '{.status.conditions[?(@.type=="Ready")].status}' True 90 >/dev/null || rc=$?
assert_exit_ok "$rc" "the application is ready"
assert_contains "$(cho admin app list 2>/dev/null)" "$APP" "the list has it"
output="$(cho status --app "$APP" 2>/dev/null || true)"
for domain in payments auth; do
  assert_contains "$output" "$domain" "chorister status shows the domain ${domain}"
  assert_eq '{}Ingress,Egress' "$(kctl get networkpolicy default-deny -n "${APP}-${domain}" \
    -o jsonpath='{.spec.podSelector}{.spec.policyTypes[0]},{.spec.policyTypes[1]}{.spec.ingress}{.spec.egress}' 2>/dev/null || true)" \
    "a policy closes ${domain} in both directions, for every pod"
  # As the administrator who runs this, who has the rights. Only the rule is in the way.
  rc=0
  refusal="$(kctl delete networkpolicy default-deny -n "${APP}-${domain}" --dry-run=server 2>&1)" || rc=$?
  assert_exit_fail "$rc" "an administrator can't delete that policy in ${domain}"
  assert_contains "$refusal" "network-policies" "because of the admission rule"
done

print_summary
