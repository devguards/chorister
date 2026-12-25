#!/usr/bin/env bash
# Scenario 06: Stateful Resource Archive Safety — assert.sh
# A promotion that leaves a database out doesn't delete it: production keeps it with its data. In a
# sandbox it goes at once. Needs StackGres, and room for one database (it asks for 1 CPU) at a time.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../lib"
# shellcheck source=../lib/assert.sh
source "${LIB_DIR}/assert.sh"
# shellcheck source=../lib/kubectl.sh
source "${LIB_DIR}/kubectl.sh"
# shellcheck source=../lib/chorister.sh
source "${LIB_DIR}/chorister.sh"

APP="scen06-myapp"
DOMAIN="payments"
PROD="${APP}-${DOMAIN}"
SANDBOX="${PROD}-sandbox-promoter"
IMAGE="${SCENARIO_PROBE_IMAGE:-busybox:1.36}"

echo "--- Scenario 06: Stateful Resource Archive Safety ---"
if ! kctl get crd sgclusters.stackgres.io >/dev/null 2>&1; then
  echo "[FAIL] Cannot run: this cluster has no StackGres, so there are no databases" >&2
  exit 1
fi

cleanup() {
  kctl annotate --overwrite choapplication "$APP" -n cho-system "chorister.dev/delete-without-backup=${DOMAIN}/ledger" >/dev/null 2>&1 || true
  cho admin app delete "$APP" --confirm >/dev/null 2>&1 || true
  wait_for_namespace_gone "$PROD" 300 >/dev/null || true
  wait_for_namespace_gone "$SANDBOX" 300 >/dev/null || true # goes last, with its pods
}
trap cleanup EXIT

# ledger: the database. program [uses it]: a program that has its login in an environment variable
ledger() {
  cat <<Y
apiVersion: chorister.dev/v1alpha1
kind: ChoDatabase
metadata: {name: ledger}
spec: {application: ${APP}, domain: ${DOMAIN}, engine: postgres, size: small}
---
Y
}
program() {
  cat <<Y
apiVersion: chorister.dev/v1alpha1
kind: ChoCompute
metadata: {name: api}
spec:
  application: ${APP}
  domain: ${DOMAIN}
  image: ${IMAGE}
  port: 8080
  runAsUser: 1000
  command: [sh, -c, "mkdir -p /tmp/www; exec httpd -f -p 8080 -h /tmp/www"]
Y
  if [[ "${1:-}" == uses ]]; then
    echo "  env: [{name: DB, valueFrom: {secretKeyRef: {name: ${DOMAIN}--database--ledger-credentials, key: uri}}}]"
  fi
}
field() { kctl get chodatabase ledger -n "$1" -o jsonpath="$2" 2>/dev/null || true; }
sql() { operator_kctl exec -n "$PROD" "$(kctl get pod -n "$PROD" -l app=StackGresCluster -o jsonpath='{.items[0].metadata.name}')" -c patroni -- psql -Atqc "$1" 2>&1; }

cho admin app create "$APP" --owners platform-admin@example.com --compliance essential --domains "$DOMAIN" >/dev/null
wait_for_namespace "$PROD" 60

# ── In production ────────────────────────────────────────────────────────────

{ ledger; program uses; } | PROMOTED=copied into_production cho-system "$APP" "$DOMAIN"

# The sandbox has a database of its own now
assert_ne "" "$(kctl get sgcluster -n "$SANDBOX" -o name)" "the sandbox has a database, too"
start=$SECONDS
kctl delete chodatabase ledger -n "$SANDBOX" --timeout=60s >/dev/null || true
for _ in $(seq 60); do # StackGres waits for its pods
  left="$(kctl get chodatabase,sgcluster,pvc -n "$SANDBOX" -o name)"
  if [[ -z "$left" ]]; then break; fi
  sleep 2
done
assert_eq "" "$left" "taken out of the sandbox it goes, with its data ($((SECONDS - start)) s)"

rc=0
wait_for_condition "$PROD" chodatabase ledger '{.status.ready}' true 600 || rc=$?
assert_exit_ok "$rc" "the database runs in production"
assert_eq Active "$(field "$PROD" '{.status.lifecycle}')" "it is Active"
assert_not_empty "$(kctl get secret "${DOMAIN}--database--ledger-credentials" -n "$PROD" -o jsonpath='{.data.uri}' 2>/dev/null || true)" "a Secret says where the program finds it"
assert_eq 42 "$(sql 'create table book(n int); insert into book values (42); select n from book')" "it takes data"

# ── Out of production ────────────────────────────────────────────────────────

rc=0
out="$(program uses | into_production cho-system "$APP" "$DOMAIN" 2>&1)" || rc=$?
assert_eq "1 1" "$rc $(grep -c 'ChoCompute api uses ChoDatabase ledger' <<<"$out")" "a promotion without the database, but with a program that uses it, is refused"
assert_eq Active "$(field "$PROD" '{.status.lifecycle}')" "and changes nothing"

rc=0
out="$(program | into_production cho-system "$APP" "$DOMAIN" 2>&1)" || rc=$?
assert_eq "0 " "$rc $out" "a promotion without the database and without a use of it goes through"
assert_eq Archived "$(field "$PROD" '{.status.lifecycle}')" "production keeps the database, as Archived"
until="$(field "$PROD" '{.status.deletableAfter}')"
assert_eq yes "$([[ -n "$until" && "$(date -d "$until" +%s)" -gt $(($(date +%s) + 29 * 86400)) ]] && echo yes || echo "no: ${until}")" "for 30 days at least"
assert_eq 42 "$(sql 'select n from book')" "with its data"

rc=0
out="$(program uses | into_production cho-system "$APP" "$DOMAIN" 2>&1)" || rc=$?
assert_eq "1 1" "$rc $(grep -c 'that is archived' <<<"$out")" "a program that uses the archived database can't be promoted"

# ── Nobody deletes it by mistake ─────────────────────────────────────────────

rc=0
out="$(cho admin resource delete --archived ledger --type database --namespace "$PROD" 2>&1)" || rc=$?
assert_exit_fail "$rc" "chorister doesn't delete it before its time"
rc=0
out="$(kctl delete chodatabase ledger -n "$PROD" --wait=false 2>&1)" || rc=$?
assert_exit_fail "$rc" "kubectl doesn't, either"
assert_eq "42 Archived" "$(sql 'select n from book') $(field "$PROD" '{.status.lifecycle}')" "after all that it is still there, with its data"

print_summary
