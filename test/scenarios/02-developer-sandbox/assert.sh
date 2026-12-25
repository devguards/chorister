#!/usr/bin/env bash
# Scenario 02: Developer Sandbox Workflow — assert.sh
# Requires: chorister CRDs + the controller running in the cluster, and the chorister CLI
#
# A developer applies a program with a cache and a queue to a sandbox, changes it, and the sandbox goes.
# alice does what a developer may do as alice, with no rights but those of the membership.
# Databases are in scenario 06, because they need StackGres.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../lib"
source "${LIB_DIR}/assert.sh"
source "${LIB_DIR}/kubectl.sh"
source "${LIB_DIR}/chorister.sh"

APP="scen02-myapp"
DOMAIN="payments"
ALICE="alice@scenario.test"
SANDBOX="${APP}-${DOMAIN}-sandbox-alice"
IMAGE="${SCENARIO_PROBE_IMAGE:-busybox:1.36}"
FILE="$(mktemp)"

cleanup() {
  rm -f "$FILE"
  cho admin app delete "$APP" --confirm >/dev/null 2>&1 || true
  wait_for_namespace_gone "${APP}-${DOMAIN}" 120 >/dev/null || true
}
trap cleanup EXIT

# file <answer of the program> <host it may call>: what alice has on disk
file() {
  cat > "$FILE" <<Y
apiVersion: chorister.dev/v1alpha1
kind: ChoCompute
metadata: {name: web}
spec:
  application: ${APP}
  domain: ${DOMAIN}
  image: ${IMAGE}
  port: 8080
  runAsUser: 1000
  command: [sh, -c, "mkdir -p /tmp/www; echo $1 > /tmp/www/index.html; exec httpd -f -p 8080 -h /tmp/www"]
---
apiVersion: chorister.dev/v1alpha1
kind: ChoCache
metadata: {name: sessions}
spec: {application: ${APP}, domain: ${DOMAIN}, size: small}
---
apiVersion: chorister.dev/v1alpha1
kind: ChoQueue
metadata: {name: jobs}
spec: {application: ${APP}, domain: ${DOMAIN}, type: nats, size: small}
---
apiVersion: chorister.dev/v1alpha1
kind: ChoNetwork
metadata: {name: partner}
spec: {application: ${APP}, domain: ${DOMAIN}, egress: {allowlist: [$2]}}
Y
}
apply() { cho_as "$ALICE" apply --app "$APP" --domain "$DOMAIN" --sandbox alice --file "$FILE" 2>&1; }
answer() { kctl exec -n "$SANDBOX" deploy/web -- wget -q -T 2 -O- http://web:8080/ 2>/dev/null || true; }

echo "--- Scenario 02: Developer Sandbox Workflow ---"

cho admin app create "$APP" --owners platform-admin@example.com --compliance essential --domains "$DOMAIN" >/dev/null
cho admin member add --app "$APP" --domain "$DOMAIN" --identity "$ALICE" --role developer >/dev/null
wait_for_namespace "${APP}-${DOMAIN}" 60

# ── The sandbox ──────────────────────────────────────────────────────────────

rc=0
cho sandbox create --app "$APP" --domain "$DOMAIN" --name alice --owner "$ALICE" >/dev/null || rc=$?
assert_exit_ok "$rc" "chorister sandbox create"
wait_for_namespace "$SANDBOX" 60
wait_for_condition cho-system chosandbox "$(kctl get chosandbox -n cho-system \
  -o jsonpath="{.items[?(@.spec.application==\"$APP\")].metadata.name}")" '{.status.conditions[?(@.type=="Ready")].status}' True 60
assert_not_empty "$(kctl get networkpolicy default-deny -n "$SANDBOX" -o name 2>/dev/null || true)" "everything is closed there first"
assert_contains "$(cho sandbox list --app "$APP" --domain "$DOMAIN" 2>/dev/null)" "alice" "the list of sandboxes has it"

# ── What runs in it ──────────────────────────────────────────────────────────

file first partner.example.com
for _ in $(seq 30); do # Until the membership gives its rights
  rc=0
  output="$(apply)" || rc=$?
  if [[ "$rc" == 0 || "$output" != *forbidden* ]]; then break; fi
  sleep 1
done
assert_exit_ok "$rc" "alice applies a program, a cache, a queue and a way out"
assert_contains "$output" "created: 4" "all four are new"
for what in compute/web cache/sessions queue/jobs; do
  rc=0
  cho_as "$ALICE" wait --for Ready --type "${what%/*}" --name "${what#*/}" --namespace "$SANDBOX" --timeout 2m >/dev/null 2>&1 || rc=$?
  assert_exit_ok "$rc" "alice waits until the ${what%/*} is ready"
done
assert_eq first "$(answer)" "the program answers behind its Service"
for name in cache--sessions queue--jobs; do
  assert_not_empty "$(kctl get secret "${DOMAIN}--${name}-credentials" -n "$SANDBOX" -o jsonpath='{.data.uri}' 2>/dev/null || true)" \
    "a Secret says where the program finds the ${name%%--*}"
done
assert_contains "$(cho status "$DOMAIN" --app "$APP" 2>/dev/null)" alice "chorister status shows the sandbox of the domain"

file second other.example.com
rc=0
output="$(apply)" || rc=$?
assert_exit_ok "$rc" "alice changes the file and applies it again"
assert_contains "$output" "updated: 4" "nothing is made a second time"
start=$SECONDS
until [[ "$(answer)" == second || $((SECONDS - start)) -ge 60 ]]; do sleep 1; done
assert_eq second "$(answer)" "the new version of the program answers"

# ── The end ──────────────────────────────────────────────────────────────────

rc=0
cho sandbox destroy --app "$APP" --domain "$DOMAIN" --name alice >/dev/null || rc=$?
assert_exit_ok "$rc" "chorister sandbox destroy"
rc=0
wait_for_namespace_gone "$SANDBOX" 120 || rc=$?
assert_exit_ok "$rc" "its namespace goes with everything in it"
assert_not_contains "$(cho sandbox list --app "$APP" --domain "$DOMAIN" 2>/dev/null)" "alice" "the list of sandboxes doesn't have it any more"

print_summary
