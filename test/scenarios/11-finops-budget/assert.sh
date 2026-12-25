#!/usr/bin/env bash
# Scenario 11: Sandbox FinOps Budget Enforcement — assert.sh
# Requires: chorister CRDs + the controller running in the cluster, the chorister CLI and python3
#
# The sandboxes of a domain have a budget for the month. What costs too much gets no sandbox, and what
# runs already stays. The costs come from what the components ask for, so nothing here needs to start.
# The rates are in the ChoCluster "default", which isn't this scenario's. If it has one for a CPU, that
# counts. If not, it gets one while this runs, but only if no other application has a budget: there a
# rate could stop somebody's sandbox.
# The end of an idle sandbox isn't here: it needs a day of warning, and webhooks older than that.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../lib"
source "${LIB_DIR}/assert.sh"
source "${LIB_DIR}/kubectl.sh"
source "${LIB_DIR}/chorister.sh"

APP="scen11-myapp"
DOMAIN="payments"
OWNER="alice@scenario.test"
RATED=""

cleanup() {
  cho admin app delete "$APP" --confirm >/dev/null 2>&1 || true
  local name
  for name in "" -sandbox-cheap -sandbox-dear -sandbox-late; do
    wait_for_namespace_gone "${APP}-${DOMAIN}${name}" 120 || true
  done
  if [[ -n "$RATED" ]]; then # It had none before. Everything else in the ChoCluster stays.
    kctl patch chocluster default --type=merge -p "$RATED" >/dev/null
  fi
}

echo "--- Scenario 11: Sandbox FinOps Budget Enforcement ---"

if ! kctl get chocluster default >/dev/null; then
  echo "[FAIL] Cannot run: there is no ChoCluster named default" >&2
  exit 1
fi
trap cleanup EXIT
if [[ -z "$(kctl get chocluster default -o jsonpath='{.spec.finops.rates.cpuPerHour}')" ]]; then
  others="$(kctl get choapplication -A -o jsonpath='{range .items[?(@.spec.policy.sandbox.defaultBudgetPerDomain)]}{.metadata.namespace}/{.metadata.name} {end}')"
  if [[ -n "$others" ]]; then
    echo "[FAIL] Cannot run: the ChoCluster has no rate for a CPU, and with one from here these applications could go over their budget: ${others}" >&2
    exit 1
  fi
  RATED='{"spec":{"finops":{"rates":{"cpuPerHour":null}}}}'
  if [[ -z "$(kctl get chocluster default -o jsonpath='{.spec.finops}')" ]]; then RATED='{"spec":{"finops":null}}'; fi
  kctl patch chocluster default --type=merge --patch-file "${SCRIPT_DIR}/fixtures/cho-cluster.yaml" >/dev/null
fi

kctl create -f "${SCRIPT_DIR}/fixtures/cho-application.yaml" >/dev/null
wait_for_namespace "${APP}-${DOMAIN}" 60

# sandbox <name>: asks for one
sandbox() { cho sandbox create --app "$APP" --domain "$DOMAIN" --name "$1" --owner "$OWNER"; }
# sandbox_of <name> <jsonpath without braces>: what chorister says about it
sandbox_of() {
  kctl get chosandbox -n cho-system \
    -o jsonpath="{range .items[?(@.spec.application==\"${APP}\")]}{.spec.name}{\"=\"}{$2}{\"\\n\"}{end}" | sed -n "s/^$1=//p"
}
# expect_sandbox <name> <jsonpath> <value> <description>: within a minute
expect_sandbox() {
  local start=$SECONDS got
  until got="$(sandbox_of "$1" "$2")" && [[ "$got" == "$3" || $((SECONDS - start)) -ge 60 ]]; do sleep 1; done
  assert_eq "$3" "$got" "$4"
}
# look_at <name>: by itself chorister looks at a sandbox once an hour, not when the budget, the days or
# another sandbox change. Any change of the sandbox makes it look.
look_at() {
  local object
  object="$(kctl get chosandbox -n cho-system \
    -o jsonpath="{range .items[?(@.spec.application==\"${APP}\")]}{.spec.name}{\"=\"}{.metadata.name}{\"\\n\"}{end}" | sed -n "s/^$1=//p")"
  kctl annotate chosandbox "$object" -n cho-system --overwrite "scenario.test/look=${SECONDS}" >/dev/null
}
# calc <python expression of a, b, c> <a> [b] [c]
calc() {
  python3 -c 'import math, sys; a, b, c = [float(v or 0) for v in (sys.argv[2:] + [0, 0])[:3]]; print(eval(sys.argv[1]))' "$@"
}
# cost <sandbox> <beyond>: waits until it costs more than that, and prints how much
cost() {
  local start=$SECONDS got
  until got="$(sandbox_of "$1" .status.estimatedMonthlyCost)" && [[ "$(calc 'a > b' "$got" "$2")" == True || $((SECONDS - start)) -ge 60 ]]; do sleep 1; done
  echo "${got:-0}"
}

# ── What sandboxes cost ──────────────────────────────────────────────────────

for name in cheap dear; do
  rc=0
  sandbox "$name" >/dev/null || rc=$?
  assert_exit_ok "$rc" "chorister sandbox create, without a budget: ${name}"
  expect_sandbox "$name" .status.phase Active "it gets its namespace"
done
kctl create -n "${APP}-${DOMAIN}-sandbox-cheap" -f "${SCRIPT_DIR}/fixtures/cho-compute-small.yaml" >/dev/null
kctl create -n "${APP}-${DOMAIN}-sandbox-dear" -f "${SCRIPT_DIR}/fixtures/cho-database-medium.yaml" >/dev/null
cheap="$(cost cheap 0)"
dear="$(cost dear "$cheap")"
assert_eq "True True" "$(calc 'a > 0' "$cheap") $(calc 'b > 2 * a' "$cheap" "$dear")" \
  "a small program costs something, and a medium database a lot more: \$${cheap} and \$${dear} a month"
list="$(cho sandbox list --app "$APP" --domain "$DOMAIN" 2>/dev/null)"
assert_eq "1 1" "$(grep -c "^cheap .*\$${cheap}/mo" <<<"$list") $(grep -c "^dear .*\$${dear}/mo" <<<"$list")" "chorister sandbox list shows both costs"

# ── A budget that is enough for the cheap one ────────────────────────────────

budget="$(calc 'math.floor(a) + 1' "$cheap")"
if [[ "$(calc 'a + b > c' "$cheap" "$dear" "$budget")" != True ]]; then
  echo "[FAIL] Cannot run: the rates of this cluster are so low that both sandboxes together cost less than \$${budget}" >&2
  exit 1
fi
kctl patch choapplication "$APP" -n cho-system --type=merge \
  -p "{\"spec\":{\"policy\":{\"sandbox\":{\"defaultBudgetPerDomain\":${budget},\"budgetAlertThreshold\":80,\"maxIdleDays\":1}}}}" >/dev/null
said=""
for _ in $(seq 30); do
  said="$(kctl get choapplication "$APP" -n cho-system -o jsonpath='{.status.conditions[?(@.type=="SpecEnforced")].message}')"
  if [[ -n "$said" ]]; then break; fi
  sleep 1
done
assert_contains "$said" "nobody raises an alert" "whoever asks for an alert is told that there is none yet"

rc=0
sandbox late >/dev/null || rc=$?
assert_exit_ok "$rc" "somebody asks for a third sandbox"
expect_sandbox late '.status.conditions[?(@.type=="BudgetExceeded")].status' True "there is no money for it"
assert_contains "$(sandbox_of late '.status.conditions[?(@.type=="Ready")].message')" \
  "total \$$(calc '"%.2f" % (a + b)' "$cheap" "$dear") exceeds budget \$${budget}.00" "it says how much that is, and how much was allowed"
assert_empty "$(kctl get namespace "${APP}-${DOMAIN}-sandbox-late" -o name --ignore-not-found)" "it gets no namespace"
assert_not_empty "$(kctl get deployment web -n "${APP}-${DOMAIN}-sandbox-cheap" -o name --ignore-not-found)" "what ran before goes on"
assert_contains "$(cho admin finops budget --app "$APP" 2>/dev/null)" "\$${budget}" "chorister admin finops budget shows the budget"

rc=0
cho sandbox destroy --app "$APP" --domain "$DOMAIN" --name dear >/dev/null || rc=$?
assert_exit_ok "$rc" "the dear one is destroyed"
wait_for_namespace_gone "${APP}-${DOMAIN}-sandbox-dear" 120
look_at late
expect_sandbox late .status.phase Active "at the next look there is money for the third"

# ── A sandbox that nobody uses ───────────────────────────────────────────────

look_at cheap
expect_sandbox cheap '.status.conditions[?(@.type=="IdleWarning")].status' True "with a limit of one day, the owner is warned at the next look"
assert_contains "$(sandbox_of cheap '.status.conditions[?(@.type=="IdleWarning")].message')" \
  "removes this sandbox with everything in it after" "the warning says when it goes, and since when nobody used it"
assert_eq Active "$(sandbox_of cheap .status.phase)" "until then it stays"

print_summary
