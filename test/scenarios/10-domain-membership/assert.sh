#!/usr/bin/env bash
# Scenario 10: Domain Membership, RBAC, and Expiry — assert.sh
# Requires: chorister CRDs + the controller running in the cluster, the chorister CLI, python3
#
# What somebody may do is asked from the Kubernetes API server, not read from objects.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../lib"
source "${LIB_DIR}/assert.sh"
source "${LIB_DIR}/kubectl.sh"
source "${LIB_DIR}/chorister.sh"

APP="scen10-myapp"
DOMAIN="payments"
PROD_NS="${APP}-${DOMAIN}"
ALICE="alice@chorister-test.dev"
BOB="bob@chorister-test.dev"
NEXT_YEAR="$(($(date -u +%Y) + 1))-12-31T00:00:00Z"

cleanup() {
  cho admin app delete "$APP" --confirm >/dev/null 2>&1 || true
  wait_for_namespace_gone "$PROD_NS" 120 >/dev/null || true
}
trap cleanup EXIT

# later <seconds>: the time then
later() {
  python3 -c 'import datetime, sys
print((datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=int(sys.argv[1]))).strftime("%Y-%m-%dT%H:%M:%SZ"))' "$1"
}
# may <identity> <verb> <resource>: yes or no, in production of the domain
may() { kctl auth can-i "$2" "$3" -n "$PROD_NS" --as "$1" 2>/dev/null || true; }
# until_may <seconds> <yes|no> <identity> <verb> <resource>: waits for that answer, and prints the last one
until_may() {
  local end=$((SECONDS + $1)) want="$2" got
  shift 2
  until got="$(may "$@")" && [[ "$got" == "$want" || $SECONDS -ge $end ]]; do sleep 1; done
  echo "$got"
}
# rights <identity>: the RoleBindings in production that name them
rights() {
  kctl get rolebindings -n "$PROD_NS" -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.subjects[*].name}{"\n"}{end}' |
    awk -v who="$1" '{for (i = 2; i <= NF; i++) if ($i == who) print $1}'
}
member() { cho admin member "$1" --app "$APP" --domain "$DOMAIN" "${@:2}" 2>&1; }

echo "--- Scenario 10: Domain Membership, RBAC, and Expiry ---"

cho admin app create "$APP" --owners test@chorister.dev --compliance essential --domains "$DOMAIN" >/dev/null
wait_for_namespace "$PROD_NS" 60
cho admin domain set-sensitivity "$DOMAIN" --app "$APP" --level restricted >/dev/null
assert_eq restricted "$(kctl get choapplication "$APP" -n cho-system -o jsonpath='{.spec.domains[0].sensitivity}')" "the domain is restricted"

# ── A membership of a restricted domain has to end ───────────────────────────

rc=0
output="$(member add --identity "$ALICE" --role developer)" || rc=$?
assert_exit_fail "$rc" "a membership without an end is refused in a restricted domain"
assert_contains "$output" "expires" "and the message says that the end is missing"
assert_eq "no" "$(may "$ALICE" get pods)" "alice may read nothing in production yet"

rc=0
member add --identity "$ALICE" --role developer --expires-at "$NEXT_YEAR" >/dev/null || rc=$?
assert_exit_ok "$rc" "one with an end is accepted"
assert_eq "yes" "$(until_may 30 yes "$ALICE" get pods)" "alice may read in production now"
assert_eq "no" "$(may "$ALICE" create deployments)" "but not make a Deployment there"
assert_eq "no" "$(may "$ALICE" get secrets)" "nor read Secrets"
assert_contains "$(member list)" "$ALICE" "the list of members has alice"

# ── It ends by itself ────────────────────────────────────────────────────────

member add --identity "$BOB" --role viewer --expires-at "$(later 20)" >/dev/null
assert_eq "yes" "$(until_may 15 yes "$BOB" get pods)" "bob may read for twenty seconds"
assert_not_empty "$(rights "$BOB")" "with a RoleBinding"
assert_eq "no" "$(until_may 60 no "$BOB" get pods)" "then bob may not read any more"
assert_empty "$(rights "$BOB")" "and the RoleBinding is gone"
assert_eq "yes" "$(may "$ALICE" get pods)" "alice still may"
assert_not_contains "$(member list)" "$BOB" "the list of members leaves bob out"
assert_contains "$(member list --include-expired)" "$BOB" "unless it is asked for those that expired"
assert_contains "$(cho admin member audit --app "$APP" 2>&1)" "$BOB" "the check of memberships names bob"

# ── Somebody ends it ─────────────────────────────────────────────────────────

rc=0
output="$(member remove --identity "$ALICE" --confirm)" || rc=$?
assert_exit_ok "$rc" "alice's membership is removed"
assert_eq "no" "$(until_may 30 no "$ALICE" get pods)" "alice may not read any more"
assert_empty "$(rights "$ALICE")" "and has no RoleBinding left"

print_summary
