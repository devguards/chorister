#!/usr/bin/env bash
# Scenario 07: Full Stack Stub App Health Check — assert.sh
# A program with a database, a queue and a cache, in a sandbox: it finds each by the Secret that
# chorister made, logs in with it, and what it writes comes back.
# Requires: StackGres, room for one database (it asks for 1 CPU), and the image of apps/echo-api on
# the nodes (SCENARIO_ECHO_IMAGE).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../lib"
source "${LIB_DIR}/assert.sh"
source "${LIB_DIR}/kubectl.sh"
source "${LIB_DIR}/chorister.sh"

APP="scen07-myapp"
DOMAIN="payments"
SANDBOX="${APP}-${DOMAIN}-sandbox-dev"
IMAGE="${SCENARIO_ECHO_IMAGE:-chorister-scenario/echo-api:dev}"
FILE="$(mktemp)"

echo "--- Scenario 07: Full Stack Stub App Health Check ---"
if ! kctl get crd sgclusters.stackgres.io >/dev/null 2>&1; then
  echo "[FAIL] Cannot run: this cluster has no StackGres, so there are no databases" >&2
  exit 1
fi

cleanup() {
  rm -f "$FILE"
  cho admin app delete "$APP" --confirm >/dev/null 2>&1 || true
  wait_for_namespace_gone "${APP}-${DOMAIN}" 180 >/dev/null || true
  wait_for_namespace_gone "$SANDBOX" 180 >/dev/null || true # goes last, with its pods
}
trap cleanup EXIT

cat > "$FILE" <<Y
apiVersion: chorister.dev/v1alpha1
kind: ChoDatabase
metadata: {name: main}
spec: {application: ${APP}, domain: ${DOMAIN}, engine: postgres, size: small}
---
apiVersion: chorister.dev/v1alpha1
kind: ChoQueue
metadata: {name: events}
spec: {application: ${APP}, domain: ${DOMAIN}, type: nats, size: small}
---
apiVersion: chorister.dev/v1alpha1
kind: ChoCache
metadata: {name: session}
spec: {application: ${APP}, domain: ${DOMAIN}, size: small}
---
apiVersion: chorister.dev/v1alpha1
kind: ChoCompute
metadata: {name: echo-api}
spec:
  application: ${APP}
  domain: ${DOMAIN}
  image: ${IMAGE}
  port: 8080
  runAsUser: 65532
  env:
  - {name: DATABASE_URL, valueFrom: {secretKeyRef: {name: ${DOMAIN}--database--main-credentials, key: uri}}}
  - {name: NATS_URL, valueFrom: {secretKeyRef: {name: ${DOMAIN}--queue--events-credentials, key: uri}}}
  - {name: REDIS_URL, valueFrom: {secretKeyRef: {name: ${DOMAIN}--cache--session-credentials, key: uri}}}
Y
# ask <path>: the answer of the program. The image has no shell, so the API server asks for us
ask() { kctl get --raw "/api/v1/namespaces/${SANDBOX}/services/echo-api:8080/proxy/$1" 2>&1 || true; }

cho admin app create "$APP" --owners platform-admin@example.com --compliance essential --domains "$DOMAIN" >/dev/null
wait_for_namespace "${APP}-${DOMAIN}" 60
cho sandbox create --app "$APP" --domain "$DOMAIN" --name dev --owner platform-admin@example.com >/dev/null
wait_for_namespace "$SANDBOX" 60
rc=0
output="$(cho apply --file "$FILE" --domain "$DOMAIN" --sandbox dev --app "$APP" 2>&1)" || rc=$?
assert_eq "0 1" "$rc $(grep -c 'created: 4' <<<"$output")" "chorister apply takes the program and its three stores"
for what in queue/events cache/session database/main compute/echo-api; do
  rc=0
  cho wait --for Ready --type "${what%/*}" --name "${what#*/}" --namespace "$SANDBOX" --timeout 10m >/dev/null 2>&1 || rc=$?
  assert_exit_ok "$rc" "the ${what%/*} is ready"
done

# ── The program with its stores ──────────────────────────────────────────────

for _ in $(seq 60); do
  answer="$(ask status)"
  if [[ "$answer" == '{"db":"ok","cache":"ok","queue":"ok"}' ]]; then break; fi
  sleep 2
done
assert_eq '{"db":"ok","cache":"ok","queue":"ok"}' "$answer" "the program is logged in to all three"
assert_eq ok "$(ask write-db)" "it writes to the database"
assert_eq "rows: 1" "$(ask read-db)" "and reads it back"
assert_eq ok "$(ask cache-set)" "it writes to the cache"
ask subscribe > "${FILE}.received" &
sleep 1
for _ in $(seq 3); do ask publish >/dev/null; done
wait
assert_contains "$(cat "${FILE}.received")" "received: hello from echo-api" "a message through the queue arrives"
rm -f "${FILE}.received"

# ── What the CLI says about it ───────────────────────────────────────────────

rc=0
output="$(cho status "$DOMAIN" --app "$APP" 2>&1)" || rc=$?
assert_exit_ok "$rc" "chorister status"
assert_contains "$output" dev "shows the sandbox"
rc=0
output="$(cho logs echo-api --domain "$DOMAIN" --sandbox dev --app "$APP" 2>&1)" || rc=$?
assert_exit_ok "$rc" "chorister logs"
assert_contains "$output" "Connected to the database" "shows what the program wrote"
assert_contains "$(cho sandbox list --domain "$DOMAIN" --app "$APP" 2>&1)" dev "chorister sandbox list shows the sandbox"

print_summary
