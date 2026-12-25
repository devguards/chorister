#!/usr/bin/env bash
# Scenario 08: Security Events and Vulnerability Reports — assert.sh
# Requires: Cilium, and a controller that reaches the registry of the images and that of trivy's database
# (mirror.gcr.io). The last two checks want Tetragon, on a kernel with kprobes (CONFIG_KPROBES).
#
# A regulated application. An image with a known critical vulnerability doesn't get into production,
# one without does. What runs there is scanned again when somebody asks, and Tetragon writes down which
# programs run in it.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../lib"
source "${LIB_DIR}/assert.sh"
source "${LIB_DIR}/kubectl.sh"
source "${LIB_DIR}/chorister.sh"

APP="scen08-myapp"
DOMAIN="payments"
PROD="${APP}-${DOMAIN}"
SANDBOX="${PROD}-sandbox-promoter"
CLEAN="${SCENARIO_PROBE_IMAGE:-busybox:1.36}"
# Its zlib has CVE-2022-37434, critical. 3.16.2 repaired that, and a published image doesn't change
BAD="alpine:3.16.1"
CVE="CVE-2022-37434"

echo "--- Scenario 08: Security Events and Vulnerability Reports ---"
cleanup() {
  cho admin app delete "$APP" --confirm >/dev/null 2>&1 || true
  wait_for_namespace_gone "$PROD" 180 >/dev/null || true
  wait_for_namespace_gone "$SANDBOX" 180 >/dev/null || true # goes last, with its pods
}
trap cleanup EXIT

# program <image>: opens the file with the users every two seconds, for Tetragon to see
program() {
  cat <<Y
apiVersion: chorister.dev/v1alpha1
kind: ChoCompute
metadata: {name: api}
spec:
  application: ${APP}
  domain: ${DOMAIN}
  image: $1
  port: 8080
  runAsUser: 1000
  command: [sh, -c, "mkdir -p /tmp/www; httpd -p 8080 -h /tmp/www; while sleep 2; do cat /etc/passwd > /dev/null; done"]
Y
}
condition() { kctl get choapplication "$APP" -n cho-system -o jsonpath="{.status.conditions[?(@.type==\"$1\")].status}" 2>/dev/null || true; }

kctl create -f - >/dev/null <<Y
apiVersion: chorister.dev/v1alpha1
kind: ChoApplication
metadata: {name: ${APP}, namespace: cho-system}
spec:
  owners: [platform-admin@example.com]
  policy:
    compliance: regulated
    promotion: {requiredApprovers: 1, allowedRoles: [org-admin]}
  domains: [{name: ${DOMAIN}, sensitivity: confidential}]
Y
wait_for_namespace "$PROD" 60

# ── Into production ──────────────────────────────────────────────────────────

rc=0
out="$(program "$CLEAN" | into_production cho-system "$APP" "$DOMAIN" 2>&1)" || rc=$?
assert_eq "0 " "$rc $out" "a program without known critical vulnerabilities is promoted"
before="$(kctl get chocompute api -n "$PROD" -o jsonpath='{.spec.image}' 2>/dev/null || true)"

rc=0
out="$(program "$BAD" | into_production cho-system "$APP" "$DOMAIN" 2>&1)" || rc=$?
assert_eq "1 1" "$rc $(grep -c 'critical' <<<"$out" || true)" "one with a critical vulnerability is refused, and the request says why"
assert_eq "$before" "$(kctl get chocompute api -n "$PROD" -o jsonpath='{.spec.image}' 2>/dev/null || true)" "production runs what it ran before"
assert_contains "$(kctl get chovulnerabilityreport -n cho-system -o jsonpath="{.items[?(@.spec.application==\"${APP}\")].status.findings[*].id}")" "$CVE" "the report names the vulnerability"

# ── What runs is scanned, too ────────────────────────────────────────────────

wait_for_condition cho-system choapplication "$APP" '{.status.conditions[?(@.type=="VulnerabilityScanningReady")].status}' True 180 || true
assert_eq "True True" "$(condition VulnerabilityScanningReady) $(condition NoCriticalVulnerabilities)" "what runs in production is scanned, without critical findings"
asked="$(date +%s)"
sleep 1
rc=0
cho admin scan --app "$APP" --domain "$DOMAIN" >/dev/null || rc=$?
assert_exit_ok "$rc" "chorister admin scan"
newest() { # the time of the last scan of what runs, in seconds
  local at
  at="$(kctl get chovulnerabilityreport -n cho-system -o jsonpath="{range .items[?(@.spec.application==\"${APP}\")]}{.status.scannedAt}{'\n'}{end}" | sort | tail -1)"
  date -d "${at:-1970-01-01}" +%s
}
for _ in $(seq 60); do
  if [[ "$(newest)" -gt "$asked" ]]; then break; fi
  sleep 3
done
assert_eq yes "$([[ "$(newest)" -gt "$asked" ]] && echo yes || echo no)" "scans again at once"
rc=0
out="$(cho admin vulnerabilities list --app "$APP" 2>&1)" || rc=$?
assert_eq "0 yes" "$rc $(grep -q "$DOMAIN" <<<"$out" && echo yes || echo "$out")" "chorister admin vulnerabilities list has the domain"

# ── What runs is watched ─────────────────────────────────────────────────────

pod="$(kctl get pod -n "$PROD" -l app=api -o jsonpath='{.items[0].metadata.name}')"
node="$(kctl get pod -n "$PROD" "$pod" -o jsonpath='{.spec.nodeName}')"
tetragon="$(kctl get pod -n kube-system -l app.kubernetes.io/name=tetragon --field-selector "spec.nodeName=${node}" \
  -o jsonpath='{range .items[*]}{.metadata.name} {.status.conditions[?(@.type=="Ready")].status}{"\n"}{end}' | awk '$2 == "True" {print $1; exit}')"
# seen <file or program>: whether chorister's policy made Tetragon write it down for that pod
seen() {
  kctl logs -n kube-system "$tetragon" -c export-stdout --since 60s 2>/dev/null | python3 -c '
import json, sys
for line in sys.stdin:
    try: call = json.loads(line).get("process_kprobe")
    except ValueError: continue
    if call and call.get("policy_name") == sys.argv[1] and call["process"]["pod"]["name"] == sys.argv[2] and sys.argv[3] in json.dumps(call.get("args")):
        print("yes"); break' "${DOMAIN}-runtime-tracing" "$pod" "$1"
}
if [[ -z "$(kctl get pod -n kube-system -l app.kubernetes.io/name=tetragon -o name)" ]]; then
  assert_contains "$(kctl get choapplication "$APP" -n cho-system -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}: {.status.conditions[?(@.type=="Ready")].message}')" \
    "False: TracingPolicyNamespaced" "without Tetragon the application isn't Ready, and says why"
fi
for what in "/bin/cat:which programs run" "/etc/passwd:who opens the file with the users"; do
  if [[ -z "$(kctl get pod -n kube-system -l app.kubernetes.io/name=tetragon -o name)" ]]; then
    not_checked "Tetragon writes down ${what#*:}" "this cluster has no Tetragon. It needs a kernel with kprobes (CONFIG_KPROBES)"
    continue
  fi
  got="Tetragon isn't ready on node ${node}"
  for _ in $(seq 30); do
    if [[ -z "$tetragon" ]]; then break; fi
    got="$(seen "${what%%:*}")"
    if [[ -n "$got" ]]; then break; fi
    sleep 2
  done
  assert_eq yes "$got" "Tetragon writes down ${what#*:}"
done

print_summary
