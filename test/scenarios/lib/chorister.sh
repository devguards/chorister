#!/usr/bin/env bash
# Thin wrappers for chorister CLI calls with logging.
# Source this file at the top of every run.sh/assert.sh that calls the CLI:
#   source "$(dirname "$0")/../lib/chorister.sh"

set -euo pipefail

# Path to the chorister binary — default assumes running from project root.
CHORISTER="${CHORISTER:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)/bin/chorister}"

# _cho <user> <args...>: runs chorister on the cluster of KUBECTL_CONTEXT, as that user if there is
# one. The CLI takes no context, so it would go to the current one, which may be another cluster.
_cho() {
  local user="$1" kc rc=0
  shift
  kc="$(mktemp)" # With the rights of a cluster administrator, so it doesn't stay.
  if kubectl ${KUBECTL_CONTEXT:+--context "$KUBECTL_CONTEXT"} config view --raw --flatten --minify > "$kc"; then
    if [[ -n "$user" ]]; then
      KUBECONFIG="$kc" kubectl config set "users.$(KUBECONFIG="$kc" kubectl config view -o jsonpath='{.users[0].name}').act-as" "$user" >/dev/null
    fi
    KUBECONFIG="$kc" "$CHORISTER" "$@" || rc=$?
  else
    rc=1
  fi
  rm -f "$kc"
  return "$rc"
}

# cho — run chorister
cho() {
  echo "[CLI] chorister $*" >&2
  _cho "" "$@"
}

# cho_ok <description> <args...>
# Runs chorister, asserts exit 0, prints output.
cho_ok() {
  local desc="$1"
  shift
  local output
  local rc=0
  output="$(_cho "" "$@" 2>&1)" || rc=$?
  if [[ "$rc" -eq 0 ]]; then
    echo "[PASS] ${desc}"
  else
    echo "[FAIL] ${desc} (exit ${rc})"
    echo "       Output: ${output}"
  fi
  echo "$output"
}

# cho_fail <description> <args...>
# Runs chorister, asserts exit non-zero.
cho_fail() {
  local desc="$1"
  shift
  local output
  local rc=0
  output="$(_cho "" "$@" 2>&1)" || rc=$?
  if [[ "$rc" -ne 0 ]]; then
    echo "[PASS] ${desc}"
  else
    echo "[FAIL] ${desc} (expected failure, got exit 0)"
    echo "       Output: ${output}"
  fi
  echo "$output"
}

# cho_output <args...>
# Runs chorister and returns output. Fails if exit code is non-zero.
cho_output() {
  _cho "" "$@" 2>&1
}

# cho_sandbox_create <domain> <name> [--app <app>]
cho_sandbox_create() {
  local domain="$1"
  local name="$2"
  shift 2
  cho sandbox create --domain "$domain" --name "$name" "$@"
}

# cho_sandbox_destroy <domain> <name> [--app <app>]
cho_sandbox_destroy() {
  local domain="$1"
  local name="$2"
  shift 2
  cho sandbox destroy --domain "$domain" --name "$name" "$@"
}

# cho_sandbox_list [args...]
cho_sandbox_list() {
  cho sandbox list "$@"
}

# cho_promote <domain> <sandbox> [--app <app>]
cho_promote() {
  local domain="$1"
  local sandbox="$2"
  shift 2
  cho promote --domain "$domain" --sandbox "$sandbox" "$@"
}

# cho_as <username> <args...>
# Runs chorister as an impersonated identity. Approvals must come from an
# identity other than the requester (separation of duties), so scenario
# scripts approve through a second, impersonated user. Requires the current
# kubeconfig user to hold the "impersonate" verb (kind admin does).
cho_as() {
  local user="$1"
  shift
  echo "[CLI as ${user}] chorister $*" >&2
  _cho "$user" "$@"
}

# cho_approve <id>
# Approves as the dedicated scenario approver identity. The approver must
# hold an active ChoDomainMembership — create one first with
# cho_grant_approver <app> <domain>.
SCENARIO_APPROVER="${SCENARIO_APPROVER:-approver@scenario.test}"

cho_approve() {
  cho_as "$SCENARIO_APPROVER" approve "$1" --confirm
}

# cho_grant_approver <app> <domain>
# Grants the scenario approver an org-admin membership so it can approve.
cho_grant_approver() {
  local app="$1" domain="$2"
  cho admin member add --app "$app" --domain "$domain" \
    --identity "$SCENARIO_APPROVER" --role org-admin
}

# grant_approver <home namespace> <app> <domain>: as cho_grant_approver, for an application in any
# namespace. Another administrator does it than the one who runs the scenario and declares the ways.
grant_approver() {
  kctl --as=granter@scenario.test --as-group=system:masters --as-group=system:authenticated apply -f - >/dev/null <<Y
apiVersion: chorister.dev/v1alpha1
kind: ChoDomainMembership
metadata: {name: $2-$3-approver, namespace: $1}
spec: {application: $2, domain: $3, identity: "${SCENARIO_APPROVER}", role: org-admin}
Y
}

# opening_waits <home namespace> <app>: waits until chorister has looked at the application as it is
# now, and prints the name of the request for what it wants to open. Fails if nothing waits for
# approval after a minute. Until somebody approves it, that has to be closed.
opening_waits() {
  local home="$1" app="$2" now seen status request
  for _ in $(seq 60); do
    read -r now seen status < <(kctl get choapplication "$app" -n "$home" -o \
      jsonpath='{.metadata.generation} {.status.conditions[?(@.type=="OpeningsApproved")].observedGeneration} {.status.conditions[?(@.type=="OpeningsApproved")].status}{"\n"}') || true
    if [[ -n "$now" && "$seen" == "$now" && "$status" == False ]]; then
      request="$(kctl get choopeningrequests -n "$home" -o jsonpath='{range .items[*]}{.metadata.name} {.spec.application} {.status.phase}{"\n"}{end}' |
        awk -v app="$app" '$2 == app && $3 == "Pending" {print $1}')"
      if [[ -n "$request" ]]; then
        echo "$request"
        return 0
      fi
    fi
    sleep 1
  done
  echo "[FAIL] nothing that ${app} declares waits for approval" >&2
  return 1
}

# open_ways <home namespace> <app>: somebody else approves what the application wants to open in
# production now. Before that it is closed. Every scenario that declares a way needs this, after each
# change that opens something. Closing needs nobody. Prints nothing. Needs kubectl.sh.
open_ways() {
  local home="$1" app="$2" request domain said=""
  request="$(opening_waits "$home" "$app")" || return 1
  # An org-admin of one domain may decide about all of the application
  domain="$(kctl get choapplication "$app" -n "$home" -o jsonpath='{.spec.domains[0].name}')"
  grant_approver "$home" "$app" "$domain" || return 1
  # The membership takes a moment until it gives its rights
  for _ in $(seq 30); do
    if said="$(cho_as "$SCENARIO_APPROVER" approve "$request" --namespace "$home" --confirm 2>&1)"; then
      if kctl wait choapplication "$app" -n "$home" --for=condition=OpeningsApproved --timeout=60s >/dev/null; then return 0; fi
      break
    fi
    sleep 1
  done
  echo "[FAIL] what ${app} wants to open isn't approved with ${request}. ${said}" >&2
  kctl get choopeningrequest "$request" -n "$home" -o jsonpath='{.status.phase}: {.status.waitsFor}{"\n"}' >&2
  return 1
}

# into_production <home namespace> <app> <domain>: what is on stdin becomes everything that chorister
# runs in that domain. It goes the way it goes for everybody, through a sandbox and a promotion that
# somebody else approves, because chorister does nothing with a component that no promotion brought.
# Prints nothing. Fails if the promotion isn't completed within two minutes. With PROMOTED=copied
# it is enough that everything was copied, for components that are never ready, such as a
# ChoNetwork with a way in from the internet.
# Needs kubectl.sh. The manifests name no namespace. The home namespace is the one of the application.
into_production() {
  local home="$1" app="$2" domain="$3" sandbox="$2-$3-sandbox-promoter" manifests request me phase said=""
  manifests="$(cat)"
  me="$(kctl auth whoami -o jsonpath='{.status.userInfo.username}')"
  kctl apply -f - >/dev/null <<Y || return 1
apiVersion: chorister.dev/v1alpha1
kind: ChoSandbox
metadata: {name: ${app}-${domain}-promoter, namespace: ${home}}
spec: {application: ${app}, domain: ${domain}, name: promoter, owner: promoter@scenario.test}
Y
  grant_approver "$home" "$app" "$domain" || return 1
  wait_for_condition "$home" chosandbox "${app}-${domain}-promoter" '{.status.conditions[?(@.type=="Ready")].status}' True 60 >/dev/null || return 1
  kctl delete chocomputes,chodatabases,choqueues,chocaches,chostorages,chonetworks --all -n "$sandbox" --timeout=60s >/dev/null || return 1
  if [[ -n "$manifests" ]]; then kctl apply -n "$sandbox" -f - >/dev/null <<<"$manifests" || return 1; fi
  request="$(kctl create -o jsonpath='{.metadata.name}' -f - <<Y
apiVersion: chorister.dev/v1alpha1
kind: ChoPromotionRequest
metadata: {generateName: ${app}-${domain}-, namespace: ${home}}
spec: {application: ${app}, domain: ${domain}, sandbox: promoter, requestedBy: "${me}"}
Y
  )" || return 1
  # Images are looked up and scanned first, which takes a while the first time. A request that
  # can't be approved never gets to Pending, and says why below.
  for _ in $(seq 180); do
    phase="$(kctl get chopromotionrequest "$request" -n "$home" -o jsonpath='{.status.phase}')"
    if [[ -n "$phase" ]]; then break; fi
    sleep 1
  done
  if [[ "$phase" == Pending ]]; then
    # The membership takes a moment until it gives its rights
    for _ in $(seq 30); do
      if said="$(cho_as "$SCENARIO_APPROVER" approve "$request" --namespace "$home" --confirm 2>&1)"; then break; fi
      sleep 1
    done
    for _ in $(seq 120); do
      case "${PROMOTED:-}$(kctl get chopromotionrequest "$request" -n "$home" -o jsonpath='{.status.phase}{.status.conditions[?(@.type=="Copied")].status}')" in
        *Completed* | copiedExecutingTrue) return 0 ;;
        *Failed* | *Rejected*) break ;;
      esac
      sleep 1
    done
  fi
  echo "[FAIL] the promotion ${request} isn't through. ${said}" >&2
  kctl get chopromotionrequest "$request" -n "$home" -o jsonpath='{.status.phase}: {.status.conditions[*].message}{"\n"}' >&2
  return 1
}

# cho_requests [args...]
cho_requests() {
  cho requests "$@"
}

# cho_status [args...]
cho_status() {
  cho status "$@"
}

# cho_version
cho_version() {
  cho version
}
