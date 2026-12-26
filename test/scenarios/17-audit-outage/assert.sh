#!/usr/bin/env bash
# Scenario 17: The Audit Log Is Down — assert.sh
# Requires: Cilium with its Gateway API, the controller running in the cluster, a ChoCluster whose
# monitoring stack is up, the chorister CLI and python3 on this machine
#
# The rule: closing never waits for the audit log, opening always does. This cuts the controller off
# from Loki, changes everything that can be changed, kills the controller in the middle, and looks at
# the traffic all the time. Then the log comes back, and has to have each change once, with its author.
#
# No other scenario may run at the same time: the outage is for the whole cluster.
# SCENARIO_OUTSIDE_IP is the address at which pods reach this machine; the default fits Kind on Linux.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../lib"
source "${LIB_DIR}/assert.sh"
source "${LIB_DIR}/kubectl.sh"
source "${LIB_DIR}/chorister.sh"
source "${LIB_DIR}/traffic.sh"

SHOP=scen17-shop BANK=scen17-bank GONE=scen17-gone OUT=scen17-outside
AL="${SHOP}-pay-sandbox-al"
PROBED=("${SHOP}-iso" "${SHOP}-held" "${SHOP}-web" "${SHOP}-pay" "$AL" "${BANK}-office" "${BANK}-vault" "${GONE}-shop" "$OUT")
OUTAGE=scen17-outage
PIDS=()

echo "--- Scenario 17: The Audit Log Is Down ---"
traffic_require_cluster "${PROBED[@]}" "${SHOP}-pay-sandbox-new"
MON="$(kctl get chocluster -o jsonpath='{.items[0].spec.observability.monitoringNamespace}')"
MON="${MON:-cho-monitoring}"
stop() {
  local pid
  # First of all, whatever happened: the log is the whole cluster's
  kctl delete ciliumnetworkpolicy "$OUTAGE" -n "$MON" --ignore-not-found >/dev/null || true
  for pid in "${PIDS[@]:-}"; do if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true; fi; done
  local kind name
  kctl get chosandbox,chopromotionrequest,chodomainmembership -n cho-system \
    -o jsonpath='{range .items[*]}{.kind}{" "}{.metadata.name}{" "}{.spec.application}{"\n"}{end}' |
    while read -r kind name app; do
      if [[ "$app" == scen17-* ]]; then kctl delete "$kind" "$name" -n cho-system --timeout=60s >/dev/null </dev/null || true; fi
    done
  kctl delete choapplication -n cho-system "$SHOP" "$BANK" "$GONE" --ignore-not-found --timeout=60s >/dev/null || true
  traffic_cleanup "$OUT"
}
trap stop EXIT

# as <name>: writes a kubeconfig of an administrator with that name, so that the log can tell them apart
as() {
  local file="${TRAFFIC_DIR}/as.$1"
  [[ -s "$file" ]] || kctl config view --raw --minify --flatten -o json | python3 -c '
import json, sys
config = json.load(sys.stdin)
config["users"][0]["user"].update({"as": sys.argv[1] + "@scen17.test", "as-groups": ["system:masters", "system:authenticated"]})
json.dump(config, sys.stdout)' "$1" >"$file"
  echo "$file"
}
# do_as <name> <kubectl args...>. While the controller starts, nobody answers its webhooks
do_as() {
  local file i out=""
  file="$(as "$1")"
  shift
  for i in $(seq 30); do
    if out="$(KUBECONFIG="$file" kubectl "$@" 2>&1)"; then return 0; fi
    if ! grep -qE 'failed calling webhook|Conflict|the object has been modified' <<<"$out"; then break; fi
    sleep 1
  done
  _assert_fail "kubectl $1 $2 $3 as someone" "$out"
}
patch_app() { # <name> <application> <JSON patch>
  do_as "$1" patch choapplication "$2" -n cho-system --type=json -p "$3"
}
member() { # <by> <identity> <role>
  sed "s/^/ /;s/^ //" <<Y > "${TRAFFIC_DIR}/member.$2"
apiVersion: chorister.dev/v1alpha1
kind: ChoDomainMembership
metadata: {name: scen17-$2, namespace: cho-system}
spec: {application: ${SHOP}, domain: pay, identity: $2@scen17.test, role: $3}
Y
  do_as "$1" create -f "${TRAFFIC_DIR}/member.$2"
}

# ── Set up ───────────────────────────────────────────────────────────────────

OUTSIDE_IP="${SCENARIO_OUTSIDE_IP:-$(kctl exec -n kube-system ds/cilium -c cilium-agent -- ip route show default 2>/dev/null | awk '{print $3; exit}')}"
mkdir "${TRAFFIC_DIR}/www"
echo ok > "${TRAFFIC_DIR}/www/index.html"
for port in 18455 18456; do
  python3 -m http.server "$port" --bind "$OUTSIDE_IP" --directory "${TRAFFIC_DIR}/www" >/dev/null 2>&1 &
  PIDS+=($!)
done
kctl create -f "${SCRIPT_DIR}/fixtures/applications.yaml" >/dev/null
for app in "$SHOP" "$BANK" "$GONE"; do open_ways cho-system "$app"; done
kctl create -f - >/dev/null <<Y
apiVersion: discovery.k8s.io/v1
kind: EndpointSlice
metadata: {name: partner, namespace: ${OUT}, labels: {kubernetes.io/service-name: partner}}
addressType: IPv4
ports: [{port: 18455}]
endpoints: [{addresses: ["${OUTSIDE_IP}"]}]
---
apiVersion: discovery.k8s.io/v1
kind: EndpointSlice
metadata: {name: partner2, namespace: ${OUT}, labels: {kubernetes.io/service-name: partner2}}
addressType: IPv4
ports: [{port: 18456}]
endpoints: [{addresses: ["${OUTSIDE_IP}"]}]
Y
pods() { # <application> <domain> <namespace...>
  (TRAFFIC_LABELS=", chorister.dev/application: $1, chorister.dev/domain: $2" TRAFFIC_DIR="$(mktemp -d -p "$TRAFFIC_DIR")"
    shift 2
    traffic_pods "$@") &
  STARTING+=($!)
}
STARTING=()
pods "$SHOP" iso "${SHOP}-iso"
pods "$SHOP" held "${SHOP}-held"
pods "$SHOP" web "${SHOP}-web"
pods "$SHOP" pay "${SHOP}-pay" "$AL"
pods "$GONE" shop "${GONE}-shop"
pods "$BANK" any "${BANK}-office" "${BANK}-vault" "$OUT"
for pid in "${STARTING[@]}"; do wait "$pid"; done
wait_for_namespace "${SHOP}-pay-sandbox-new"
operator_kctl exec -n "${GONE}-shop" api -- sh -c 'echo ok > /tmp/www/healthz'
kctl create -f "${SCRIPT_DIR}/fixtures/networks.yaml" >/dev/null
chorister_kctl create -f - >/dev/null <<Y
apiVersion: v1
kind: Service
metadata: {name: api, namespace: ${GONE}-shop}
spec: {selector: {app: api}, ports: [{port: 8080}]}
Y
# out <domain> <host>: production of that domain gets a way out to it
out() {
  into_production cho-system "$SHOP" "$1" <<Y
apiVersion: chorister.dev/v1alpha1
kind: ChoNetwork
metadata: {name: out}
spec: {application: ${SHOP}, domain: $1, egress: {allowlist: [$2.${OUT}.svc.cluster.local]}}
Y
}
export PROMOTED=copied # One that asks for a login is never ready.
out iso partner
out held partner
# A host that isn't approved can't be promoted. So it is approved for as long as that takes.
patch_app setup "$SHOP" '[{"op": "add", "path": "/spec/policy/network/egress/allowlist/-", "value": {"host": "partner2.scen17-outside.svc.cluster.local", "port": 18456}}]'
open_ways cho-system "$SHOP"
out web partner2
patch_app setup "$SHOP" '[{"op": "remove", "path": "/spec/policy/network/egress/allowlist/1"}]'
into_production cho-system "$GONE" shop < "${SCRIPT_DIR}/fixtures/network-gone.yaml"
for who in removed short kept; do member setup "$who" viewer; done
member setup approver org-admin
cho --kubeconfig "$(as setup)" admin isolate --app "$SHOP" --domain held >/dev/null 2>&1
cho --kubeconfig "$(as setup)" promote --app "$SHOP" --domain pay --sandbox new >/dev/null 2>&1
REQUEST="$(kctl get chopromotionrequest -n cho-system -o jsonpath='{range .items[*]}{.spec.application}/{.spec.sandbox} {.metadata.name}{"\n"}{end}' |
  awk -v from="${SHOP}/new" '$1 == from {print $2}')"
wait_for_condition cho-system chopromotionrequest "$REQUEST" '{.status.phase}' Pending 60
for _ in $(seq 60); do
  GATEWAY="$(kctl get service -n "${GONE}-shop" cilium-gateway-chorister-internet-gateway -o jsonpath='{.spec.clusterIP}' 2>/dev/null || true)"
  if [[ -n "$GATEWAY" ]]; then break; fi
  sleep 1
done

# ── Look all the time ────────────────────────────────────────────────────────

partner() { echo "partner${2:-}.${OUT}.svc.cluster.local:$1/"; }
# Every pod that looks tries its own neighbour too (own-...). A closed path counts only next to that.
from() { # <short name> <namespace> <name=address...>
  local me="$1" ns="$2" own
  shift 2
  own="$(traffic_ip "${ns}/api"):8080/"
  printf '%s own-%s=%s %s\n' "$ns" "$me" "$own" "$*" >> "${TRAFFIC_DIR}/paths"
}
from iso "${SHOP}-iso" "iso-host=$(partner 18455)"
from held "${SHOP}-held" "held-host=$(partner 18455)"
from web "${SHOP}-web" "web-iso=$(traffic_ip "${SHOP}-iso/api"):8080/" "web-held=$(traffic_ip "${SHOP}-held/api"):8080/" "web-vault=$(traffic_ip "${BANK}-vault/api"):8080/" "web-host2=$(partner 18456 2)"
from pay "${SHOP}-pay" "pay-office=$(traffic_ip "${BANK}-office/api"):8080/" "pay-host=$(partner 18455)"
from al "$AL" "al-host=$(partner 18455)"
from office "${BANK}-office" "office-out=$(traffic_ip "${OUT}/api"):8080/"
from vault "${BANK}-vault" "vault-office=$(traffic_ip "${BANK}-office/api"):8080/"
from gone "${GONE}-shop" "gone-host=$(partner 18455)"
from out "$OUT" "in-gone=${GATEWAY}/healthz" "out-office=$(traffic_ip "${BANK}-office/api"):8080/"

# round: the names of the open paths and of those who may read in production
round() {
  local ns targets who
  while read -r ns targets; do
    # shellcheck disable=SC2016,SC2086 # expands in the pod, one argument per target
    operator_kctl exec -n "$ns" db -- sh -c '
      host=$1; shift
      for t; do
        ( [ "$(timeout 4 wget -q -T 2 -O- --header "Host: $host" "http://${t#*=}" 2>/dev/null)" = ok ] && echo ${t%%=*} ) &
      done
      wait' probe "${GONE}-shop.chorister.internal" $targets 2>/dev/null </dev/null &
  done < "${TRAFFIC_DIR}/paths"
  for who in removed short kept new; do
    ( [[ "$(kctl auth can-i get pods -n "${SHOP}-pay" --as "${who}@scen17.test" 2>/dev/null)" == yes ]] && echo "may-${who}" ) &
  done
  wait
}
now() { date +%s.%N | cut -c1-14; }
watch_all() {
  local start open
  while true; do
    start="$(now)"
    open="$(round | sort | tr '\n' ' ')"
    echo "${start} $(now) ${open}" >> "${TRAFFIC_DIR}/rounds"
  done
}
touch "${TRAFFIC_DIR}/rounds"
watch_all &
PIDS+=($!)

OWN="own-al own-gone own-held own-iso own-office own-out own-pay own-vault own-web"
# expect <description> <since> <limit> <names...>: exactly these, in two rounds in a row that began after <since>
expect() {
  local desc="$1" since="$2" limit="$3" want start=$SECONDS got
  shift 3
  want="$(tr ' ' '\n' <<<"$*" | sort | tr '\n' ' ')"
  while true; do
    got="$(awk -v since="$since" '$1 > since { $1 = $2 = ""; sub(/^ +/, ""); print }' "${TRAFFIC_DIR}/rounds" | tail -n 2)"
    if [[ "$(grep -c . <<<"$got")" -eq 2 && "$(sed 's/ *$/ /' <<<"$got" | sort -u)" == "$want" ]]; then
      _assert_pass "${desc} ($((SECONDS - start)) s)"
      return
    fi
    if [[ $((SECONDS - start)) -ge "$limit" ]]; then break; fi
    sleep 0.5
  done
  _assert_fail "$desc" "$(diff <(tr ' ' '\n' <<<"$want") <(tail -n 1 <<<"$got" | tr ' ' '\n' | sort) | grep '^[<>] .' | sed 's/^</missing/; s/^>/unexpected/' | tr '\n' ',')"
}
# closed_after <name> <since>: seconds until the first round that began later and didn't see it any more
closed_after() {
  awk -v name="$1" -v since="$2" '$1 > since && !index($0 " ", " " name " ") { printf "%s %.0f s, ", name, $1 - since; exit }' "${TRAFFIC_DIR}/rounds"
}

expect "before: what is declared is open, and nothing else" "$(now)" 60 $OWN \
  iso-host web-iso pay-office al-host vault-office gone-host in-gone may-removed may-short may-kept

# ── The log goes down ────────────────────────────────────────────────────────

# Not kctl: a function in the background is a shell of its own, and killing that leaves kubectl running
kubectl ${KUBECTL_CONTEXT:+--context "$KUBECTL_CONTEXT"} port-forward -n "$MON" svc/loki 13117:3100 >/dev/null 2>&1 &
PIDS+=($!)
export CHORISTER_LOKI_URL=http://localhost:13117
START="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
events() { # as lines "action actor object domain"
  cho --kubeconfig "$(as setup)" admin audit --since "$(($(date +%s) - $(date -d "$START" +%s) + 1))s" --limit 1000 -o json 2>/dev/null | python3 -c '
import json, sys
for e in json.load(sys.stdin) or []:
    print(e["action"], e["actor"], e.get("resource") or "-", e.get("domain") or "-")'
}
sleep 2
kctl create -f - >/dev/null <<Y
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: ${OUTAGE}, namespace: ${MON}}
spec:
  endpointSelector: {matchLabels: {app: loki}}
  ingressDeny:
  - fromEndpoints: [{matchLabels: {"k8s:io.kubernetes.pod.namespace": cho-system}}]
Y
sleep 3
DOWN="$(now)"
START="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

# What opens
patch_app unisolate "$SHOP" '[{"op": "remove", "path": "/metadata/annotations/chorister.dev~1isolate-held"}]'
member newmember new viewer
patch_app newhost "$SHOP" '[{"op": "add", "path": "/spec/policy/network/egress/allowlist/-", "value": {"host": "partner2.scen17-outside.svc.cluster.local", "port": 18456}}]'
# What closes
T1="$(now)"
patch_app isolate "$SHOP" '[{"op": "add", "path": "/metadata/annotations/chorister.dev~1isolate-iso", "value": "true"}]'
do_as remove delete chodomainmembership scen17-removed -n cho-system --wait=false
patch_app withdraw "$SHOP" '[{"op": "remove", "path": "/spec/links/0"}]'
expect "the log is down: an isolated domain, a withdrawn link and a removed membership are closed, and nothing opens" "$T1" 60 $OWN \
  al-host vault-office gone-host in-gone may-short may-kept
echo "       closed after: $(for p in iso-host web-iso pay-office may-removed; do closed_after "$p" "$T1"; done)"

# The controller is killed. It must not forget what waits
operator_kctl delete pod -n cho-system -l control-plane=controller-manager --grace-period=0 --force >/dev/null 2>&1

T2="$(now)"
# Not for pay: a promotion whose domain got another way out since somebody asked for it has to be asked for again
patch_app newlink "$SHOP" '[{"op": "add", "path": "/spec/links/-", "value": {"name": "new", "target": "scen17-bank", "targetDomain": "vault", "port": 8080, "consumers": ["web"]}}]'
# As in do_as: just after the kill nobody answers the webhooks. Any other refusal is one.
for _ in $(seq 30); do
  rc=0
  said="$(SCENARIO_APPROVER=approver@scen17.test cho_approve "$REQUEST" 2>&1)" || rc=$?
  if [[ "$rc" -eq 0 ]] || ! grep -q 'failed calling webhook' <<<"$said"; then break; fi
  sleep 1
done
if [[ "$rc" -ne 0 ]]; then echo "$said" | tail -5; fi
assert_eq 0 "$rc" "a promotion can be approved while the log is down"
T2="$(now)"
do_as destroy delete chosandbox scen17-al -n cho-system --wait=false
do_as delete delete choapplication "$GONE" -n cho-system --wait=false
do_as shorten patch chodomainmembership scen17-short -n cho-system --type=merge -p "{\"spec\": {\"expiresAt\": \"$(date -u -d '+5 seconds' +%Y-%m-%dT%H:%M:%SZ)\"}}"
chorister_kctl patch networkpolicy default-deny -n "${BANK}-office" --type=json \
  -p '[{"op": "add", "path": "/spec/ingress", "value": [{}]}, {"op": "add", "path": "/spec/egress", "value": [{}]}]' >/dev/null
expect "the controller was killed: a sandbox and an application that are deleted, a shortened membership and an opened policy are closed" "$T2" 90 $OWN \
  vault-office may-kept
echo "       closed after: $(for p in al-host gone-host in-gone may-short; do closed_after "$p" "$T2"; done)"
assert_eq "[]" "$(kctl get networkpolicy default-deny -n "${BANK}-office" -o json | python3 -c 'import json, sys; s = json.load(sys.stdin)["spec"]; print(s.get("ingress", []) + s.get("egress", []))')" "the policy is as before"

# Somebody opens what is being deleted
chorister_kctl patch networkpolicy default-deny -n "${GONE}-shop" --type=json -p '[{"op": "add", "path": "/spec/egress", "value": [{}]}]' >/dev/null
sleep 20
expect "what waits goes on waiting, and what is being deleted stays closed" "$(now)" 30 $OWN vault-office may-kept
# Next to a look that has to find something: people can still read the log, and "nothing" is not an error
old="$(cho --kubeconfig "$(as setup)" admin audit --since 1h --limit 1000 -o json 2>/dev/null | grep -c "$SHOP" || true)"
assert_ne 0 "$old" "the log can be read, and has what happened before"
assert_eq "" "$(events)" "the log has nothing of all that yet"
assert_eq "Active Active" "$(kctl get namespace "${GONE}-shop" "$AL" -o jsonpath='{.items[*].status.phase}')" "no data is deleted before the log knows"
UP="$(now)"
early="$(awk -v from="$DOWN" -v to="$UP" '$1 > from && $2 < to' "${TRAFFIC_DIR}/rounds" | grep -oE '(held-host|web-held|web-host2|web-vault|pay-host|may-new)( |$)' | sort | uniq -c || true)"
assert_eq "" "$early" "nothing opened for a moment either, in $(awk -v from="$DOWN" -v to="$UP" '$1 > from && $2 < to' "${TRAFFIC_DIR}/rounds" | wc -l) rounds"

# ── The log comes back ───────────────────────────────────────────────────────

kctl delete ciliumnetworkpolicy "$OUTAGE" -n "$MON" >/dev/null
OWN="own-held own-iso own-office own-out own-pay own-vault own-web"
expect "the log is back: what waited only for it is open, a new host and a new link wait for approval, and what was closed stays closed" "$UP" 150 $OWN \
  held-host web-held pay-host vault-office may-kept may-new
open_ways cho-system "$SHOP"
expect "somebody else approved them: now they are open too" "$(now)" 60 $OWN \
  held-host web-held web-host2 web-vault pay-host vault-office may-kept may-new
wait_for_namespace_gone "${GONE}-shop" 60 && wait_for_namespace_gone "$AL" 60 && _assert_pass "the application and the sandbox are gone" ||
  _assert_fail "the application and the sandbox are gone"
assert_eq Completed "$(kctl get chopromotionrequest "$REQUEST" -n cho-system -o jsonpath='{.status.phase}')" "the promotion is done"

# Each change once, under the name of who made it
events | sort | uniq -c | awk '{$1 = $1; print}' > "${TRAFFIC_DIR}/events"
wrong=""
while read -r want; do
  # A line with its own count: the action, once. "Edited" is a change that others followed before
  # the controller looked, "Changed" the last one, and which it is depends on the moment.
  [[ "$(grep -cE "^[0-9]+ ${want}$" "${TRAFFIC_DIR}/events")" -eq 1 ]] && grep -qE "^1 ${want}$" "${TRAFFIC_DIR}/events" || wrong+="${want}; "
done <<Y
DomainRestored unisolate@scen17.test ChoApplication/${SHOP} held
DomainIsolated isolate@scen17.test ChoApplication/${SHOP} iso
Application(Edited|Changed) newhost@scen17.test ChoApplication/${SHOP} -
Application(Edited|Changed) withdraw@scen17.test ChoApplication/${SHOP} -
Application(Edited|Changed) newlink@scen17.test ChoApplication/${SHOP} -
MembershipGranted newmember@scen17.test ChoDomainMembership/scen17-new pay
MembershipRemoved remove@scen17.test ChoDomainMembership/scen17-removed pay
Membership(Edited|Changed) shorten@scen17.test ChoDomainMembership/scen17-short pay
MembershipExpired system:chorister-controller ChoDomainMembership/scen17-short pay
PromotionApprovalGiven approver@scen17.test ChoPromotionRequest/${REQUEST} pay
PromotionCompleted system:chorister-controller ChoPromotionRequest/${REQUEST} pay
SandboxDestroyed destroy@scen17.test ChoSandbox/scen17-al pay
ApplicationDeleted delete@scen17.test ChoApplication/${GONE} -
DomainNamespaceDeleted delete@scen17.test ChoApplication/${GONE} shop
NetworkRulesChanged unknown ChoApplication/${BANK} office
NetworkRulesChanged unknown ChoApplication/${GONE} shop
Y
assert_eq "" "$wrong" "each change is in the log once, under the name of who made it"
if [[ -n "$wrong" ]]; then sed 's/^/       /' "${TRAFFIC_DIR}/events"; fi
rc=0
out="$(cho --kubeconfig "$(as setup)" admin audit verify --since 1h 2>&1)" || rc=$?
assert_eq 0 "$rc" "the log is complete and unchanged: $(tail -n 1 <<<"$out")"

print_summary
