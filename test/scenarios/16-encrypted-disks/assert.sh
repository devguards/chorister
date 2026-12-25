#!/usr/bin/env bash
# Scenario 16: Sensitive Data Only on Encrypted Disks — assert.sh
# Requires: a default StorageClass that makes volumes, and the controller running in the cluster
#
# Whether a disk really is encrypted can't be seen from here: this tests what follows from what the
# administrator declares. It makes StorageClasses of its own, with the provisioner of the default one.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../lib"
source "${LIB_DIR}/assert.sh"
source "${LIB_DIR}/kubectl.sh"
source "${LIB_DIR}/chorister.sh"

OPEN=scen16-app-open SECRET=scen16-app-secret SANDBOX=scen16-app-secret-sandbox-alice
MARK=storageclass.kubernetes.io/is-encrypted

echo "--- Scenario 16: Sensitive Data Only on Encrypted Disks ---"
for ns in scen16 "$OPEN" "$SECRET" "$SANDBOX"; do
  if namespace_exists "$ns"; then
    echo "[FAIL] Cannot run: namespace ${ns} exists. Left over from an earlier run? Look, then delete it" >&2
    exit 1
  fi
done
PROVISIONER="$(kctl get storageclass -o jsonpath='{.items[?(@.metadata.annotations.storageclass\.kubernetes\.io/is-default-class=="true")].provisioner}')"
if [[ -z "$PROVISIONER" ]]; then echo "[FAIL] Cannot run: no default StorageClass" >&2; exit 1; fi
if [[ -n "$(kctl get storageclass -o json | grep -E "\"(${MARK}|encrypted)\": \"true\"" || true)" ]]; then
  echo "[FAIL] Cannot run: a StorageClass here is encrypted already, so nothing would be refused" >&2
  exit 1
fi
cleanup() {
  # Nothing in them is worth a last backup, and chorister would wait for one
  kctl annotate choapplication scen16-app -n scen16 "chorister.dev/delete-without-backup=open/db,secret/db" >/dev/null 2>&1 || true
  kctl delete choapplication --all -n scen16 --timeout=180s >/dev/null || true # with its sandboxes
  chorister_kctl delete namespace scen16 "$OPEN" "$SECRET" "$SANDBOX" --ignore-not-found --wait=false >/dev/null || true
  kctl delete storageclass scen16-plain scen16-safe --ignore-not-found >/dev/null || true
}
trap cleanup EXIT

kctl apply -f - >/dev/null <<Y
{apiVersion: storage.k8s.io/v1, kind: StorageClass, metadata: {name: scen16-plain}, provisioner: "${PROVISIONER}", volumeBindingMode: WaitForFirstConsumer}
---
{apiVersion: storage.k8s.io/v1, kind: StorageClass, metadata: {name: scen16-safe}, provisioner: "${PROVISIONER}", volumeBindingMode: WaitForFirstConsumer}
---
{apiVersion: v1, kind: Namespace, metadata: {name: scen16}}
---
apiVersion: chorister.dev/v1alpha1
kind: ChoApplication
metadata: {name: scen16-app, namespace: scen16}
spec:
  owners: [platform-admin@example.com]
  policy: {compliance: essential, promotion: {requiredApprovers: 1, allowedRoles: [org-admin]}}
  domains: [{name: open}, {name: secret, sensitivity: confidential}]
---
apiVersion: chorister.dev/v1alpha1
kind: ChoSandbox
metadata: {name: alice, namespace: scen16}
spec: {application: scen16-app, domain: secret, name: alice, owner: alice@example.com}
Y

# components <domain> <class of the cache>: everything that keeps data
components() {
  cat <<Y
apiVersion: chorister.dev/v1alpha1
kind: ChoQueue
metadata: {name: queue}
spec: {application: scen16-app, domain: $1, type: nats, size: small}
---
apiVersion: chorister.dev/v1alpha1
kind: ChoCache
metadata: {name: cache}
spec: {application: scen16-app, domain: $1, size: small, persistence: {enabled: true, storageClass: $2}}
---
apiVersion: chorister.dev/v1alpha1
kind: ChoStorage
metadata: {name: files}
spec: {application: scen16-app, domain: $1, variant: block, size: 1Gi}
---
apiVersion: chorister.dev/v1alpha1
kind: ChoDatabase
metadata: {name: db}
spec: {application: scen16-app, domain: $1, engine: postgres, size: small}
Y
}
KINDS="chodatabase/db chocache/cache choqueue/queue chostorage/files"
# conditions <namespace> <condition> <field>: that field for each of them
conditions() {
  # shellcheck disable=SC2086 # one argument per object
  kctl get -n "$1" $KINDS -o jsonpath="{range .items[*]}{.status.conditions[?(@.type==\"$2\")].$3}{\" \"}{end}"
}
# expect <want> <what> <command...>: waits until the command prints it. On a busy machine the provisioner of Kind
# can fail to start the pod that makes a volume, and tries again only after two minutes.
expect() {
  local want="$1" what="$2" got start=$SECONDS
  shift 2
  until got="$("$@")"; [[ "$got" == "$want" || $((SECONDS - start)) -ge 180 ]]; do sleep 1; done
  assert_eq "$want" "$got" "$what"
}
four() { echo "$1 $1 $1 $1 "; }
bound() { kctl get pvc -n "$1" "$2" --ignore-not-found -o jsonpath='{.status.phase} {.spec.storageClassName}'; }

# Into production by promotion. That isn't completed while something in it is refused. With StackGres the
# databases run too, and on a node with 4 CPUs what is in the sandboxes would take the room that the cache needs later.
export PROMOTED=copied
promote() { # <domain> <class of the cache>
  components "$1" "$2" | into_production scen16 scen16-app "$1"
  # shellcheck disable=SC2086 # one argument per object
  kctl delete $KINDS -n "scen16-app-$1-sandbox-promoter" --timeout=120s >/dev/null
}
promote open scen16-plain
promote secret scen16-plain
wait_for_namespace "$SANDBOX" 60
components secret scen16-plain | kctl apply -n "$SANDBOX" -f - >/dev/null

expect "$(four Unknown)" "an ordinary domain gets its disks, with a warning" conditions "$OPEN" DiskEncrypted status
expect "Bound scen16-plain" "its cache has a volume" bound "$OPEN" data-cache-0
for ns in "$SECRET" "$SANDBOX"; do
  expect "$(four DiskNotEncrypted)" "${ns}: a database, a cache, a queue and storage are refused" conditions "$ns" Ready reason
done
sleep 5
for ns in "$SECRET" "$SANDBOX"; do
  assert_eq "" "$(kctl get statefulsets,pvc,pods -n "$ns" -o name)" "${ns}: nothing was made for them"
done

kctl annotate storageclass scen16-safe "$MARK=true" >/dev/null
expect "Bound scen16-safe" "the queue, which asks for none, gets a volume of the encrypted class" bound "$SECRET" data-queue-0
expect "DiskNotEncrypted" "an encrypted class doesn't help a cache that asks for another one" \
  kctl get chocache cache -n "$SECRET" -o jsonpath='{.status.conditions[?(@.type=="Ready")].reason}'
promote secret scen16-safe
expect "Bound scen16-safe" "so does the cache once it asks for that" bound "$SECRET" data-cache-0
expect "$(four True)" "all four say that their disk is encrypted" conditions "$SECRET" DiskEncrypted status

before="$(kctl get pod queue-0 -n "$OPEN" -o jsonpath='{.metadata.uid}')"
kctl patch choapplication scen16-app -n scen16 --type=merge -p '{"spec":{"domains":[{"name":"open","sensitivity":"confidential"},{"name":"secret","sensitivity":"confidential"}]}}' >/dev/null
expect DiskNotEncrypted "a domain that becomes confidential with data on a plain disk says so" \
  kctl get choqueue queue -n "$OPEN" -o jsonpath='{.status.conditions[?(@.type=="Ready")].reason}'
assert_eq "$before" "$(kctl get pod queue-0 -n "$OPEN" -o jsonpath='{.metadata.uid}')" "and its queue goes on running"

print_summary
