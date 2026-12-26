#!/usr/bin/env bash
# Scenario 05: Internet Ingress with JWT Auth — assert.sh
# Requires: Cilium with its Gateway API
#
# Nothing can check a login yet. So this tests what has to hold until then: a path that asks for
# one is open to nobody, not to those with a token either, and the status says so.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../lib"
source "${LIB_DIR}/assert.sh"
source "${LIB_DIR}/kubectl.sh"
source "${LIB_DIR}/chorister.sh"
source "${LIB_DIR}/traffic.sh"

PAY=scen05-shop-payments

echo "--- Scenario 05: Internet Ingress with JWT Auth ---"
traffic_require_cluster scen05 scen05-outside "$PAY"
if ! kctl get gatewayclass cilium >/dev/null; then
  echo "[FAIL] Cannot run: Cilium's Gateway API is off in this cluster" >&2
  exit 1
fi
trap 'traffic_cleanup scen05 scen05-outside "$PAY"' EXIT

kctl create -f "${SCRIPT_DIR}/fixtures/application.yaml"
open_ways scen05 scen05-shop
wait_for_namespace "$PAY"
traffic_pods scen05-outside

# network <name> <auth>: a ChoNetwork with this in its ingress
network() {
  cat <<Y
apiVersion: chorister.dev/v1alpha1
kind: ChoNetwork
metadata: {name: $1}
spec:
  application: scen05-shop
  domain: payments
  ingress:
    from: internet
    port: 8080
    $2
    routes: [{path: /healthz, auth: none}, {path: /api/users}]
Y
}
# says <name> <auth>: what the webhook says to it
says() { network "$@" | chorister_kctl create -n "$PAY" -f - 2>&1 || true; }
assert_contains "$(says open "")" "requires an auth block" "a way in from the internet that names no login is refused"
assert_contains "$(says other 'auth: {jwt: {issuer: "https://evil.example.com", jwksUri: "https://evil.example.com/keys"}}')" \
  "https://evil.example.com" "so is one with an identity provider that the application doesn't allow"

# One with a login goes into production, with the component that it leads to
rc=0
PROMOTED=copied into_production scen05 scen05-shop payments <<Y || rc=$?
apiVersion: chorister.dev/v1alpha1
kind: ChoCompute
metadata: {name: api}
spec:
  application: scen05-shop
  domain: payments
  image: ${TRAFFIC_IMAGE}
  port: 8080
  runAsUser: 1000
  command: [sh, -c, "mkdir -p /tmp/www/api; echo ok | tee /tmp/www/healthz > /tmp/www/api/users; exec httpd -f -p 8080 -h /tmp/www"]
---
$(network api 'auth: {jwt: {issuer: "https://idp.example.com", jwksUri: "https://idp.example.com/keys"}}')
Y
assert_eq 0 "$rc" "one with a login is accepted, and promoted"

wait_for_pod_running "$PAY" app=api 60 >/dev/null
for _ in $(seq 30); do
  if GATEWAY="$(kctl get service -n "$PAY" cilium-gateway-chorister-internet-gateway -o jsonpath='{.spec.clusterIP}' 2>/dev/null)"; then break; fi
  sleep 1
done
if [[ -z "$GATEWAY" ]]; then echo "[FAIL] Cilium made no Service for a gateway in $PAY" >&2; exit 1; fi

# ask <path> [token]: what the internet gets for it from the gateway
ask() {
  # shellcheck disable=SC2016 # expands in the pod
  operator_kctl exec -n scen05-outside db -- sh -c '
    wget -q -T 2 -O- --header "Host: scen05-shop-payments.chorister.internal" ${2:+--header "Authorization: Bearer $2"} "http://$0$1" 2>&1' \
    "$GATEWAY" "$1" "${2:-}" || true
}
# {"alg":"HS256"} . {"iss":"https://idp.example.com","sub":"alice"} . no real signature
TOKEN="eyJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJodHRwczovL2lkcC5leGFtcGxlLmNvbSIsInN1YiI6ImFsaWNlIn0.c2lnbmF0dXJl"

start=$SECONDS
until [[ "$(ask /healthz)" == ok || $((SECONDS - start)) -ge "$TRAFFIC_TIMEOUT" ]]; do sleep 1; done
assert_eq ok "$(ask /healthz)" "the path without a login is open"
assert_contains "$(ask /api/users)" "404 Not Found" "the path that asks for a login isn't published"
assert_contains "$(ask /api/users "$TOKEN")" "404 Not Found" "not for somebody with a token either, because nobody checks it"
assert_eq ok "$(operator_kctl exec -n "$PAY" deploy/api -- wget -q -T 2 -O- http://localhost:8080/api/users 2>&1)" "though the component does serve it"
status() { kctl get chonetwork api -n "$PAY" -o jsonpath="{.status.conditions[?(@.type==\"$1\")].status}"; }
assert_eq "False False" "$(status JWTEnforced) $(status Ready)" "the status says that no login is checked, and isn't ready"

print_summary
