#!/usr/bin/env bash
# Setup a Kind cluster for scenario tests.
# Wraps hack/setup-test-cluster.sh and adds scenario-specific options.
#
# Usage:
#   test/scenarios/setup-scenario-cluster.sh [options]
#
# Options:
#   --cluster-name NAME      Kind cluster name (default: chorister-scenario)
#   --with-stackgres         Install StackGres operator (for real DB scenarios)
#   --with-nats              Install NATS operator
#   --with-tetragon          Install Tetragon (for security scenarios)
#   --skip-apps              Skip building and loading stub apps
#   --skip-controller        Skip deploying chorister controller
#   --dry-run                Print what would happen without doing it
#   -h, --help               Show this message

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

CLUSTER_NAME="${SCENARIO_CLUSTER:-chorister-scenario}"
WITH_STACKGRES=0
WITH_NATS=0
WITH_TETRAGON=0
SKIP_APPS=0
SKIP_CONTROLLER=0
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: test/scenarios/setup-scenario-cluster.sh [options]

Creates a Kind cluster with Cilium for scenario tests, installs chorister, then
optionally loads stub apps and extra operators.

Options:
  --cluster-name NAME      Kind cluster name (default: chorister-scenario)
  --with-stackgres         Install StackGres operator
  --with-nats              Install NATS operator
  --with-tetragon          Install Tetragon
  --skip-apps              Skip building stub apps
  --skip-controller        Skip deploying chorister controller
  --dry-run                Dry run
  -h, --help               Show this message
EOF
}

log() { echo "[$(date +%H:%M:%S)] $*"; }
run() {
  log "+ $*"
  if [[ "$DRY_RUN" -eq 0 ]]; then
    "$@"
  fi
}

kind_context() { printf 'kind-%s' "$CLUSTER_NAME"; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --cluster-name) CLUSTER_NAME="$2"; shift 2 ;;
    --with-stackgres) WITH_STACKGRES=1; shift ;;
    --with-nats) WITH_NATS=1; shift ;;
    --with-tetragon) WITH_TETRAGON=1; shift ;;
    --plain-kind)
      echo "There is no scenario for a cluster without Cilium: chorister refuses to be installed there, because nothing would hold its network rules." >&2
      exit 1 ;;
    --skip-apps) SKIP_APPS=1; shift ;;
    --skip-controller) SKIP_CONTROLLER=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
  esac
done

# ── Cluster creation ──────────────────────────────────────────────────────────

create_cluster() {
  if kind get clusters 2>/dev/null | grep -Fxq "$CLUSTER_NAME"; then
    log "Kind cluster '${CLUSTER_NAME}' already exists — skipping creation"
    return 0
  fi

  log "Creating Cilium-backed Kind cluster '${CLUSTER_NAME}'"
  run bash "${PROJECT_ROOT}/hack/setup-test-cluster.sh" \
    --cluster-name "$CLUSTER_NAME"
}

# ── Controller + CRDs ─────────────────────────────────────────────────────────

deploy_controller() {
  if [[ "$SKIP_CONTROLLER" -eq 1 ]]; then
    log "Skipping controller deploy (--skip-controller)"
    return 0
  fi

  log "Building chorister binaries"
  run make -C "$PROJECT_ROOT" build

  local IMG="${CONTROLLER_IMG:-chorister:dev}"

  log "Building controller image: ${IMG}"
  run make -C "$PROJECT_ROOT" docker-build IMG="$IMG"

  log "Loading controller image into Kind cluster ${CLUSTER_NAME}"
  run kind load docker-image "$IMG" --name "$CLUSTER_NAME"

  # As docs/getting-started.md says. setup looks at the cluster first, and waits until the controller runs.
  log "Installing chorister"
  local kubeconfig
  kubeconfig="$(mktemp)" # The CLI takes no context
  run kind export kubeconfig --name "$CLUSTER_NAME" --kubeconfig "$kubeconfig"
  local rc=0
  run "${PROJECT_ROOT}/bin/chorister" --kubeconfig "$kubeconfig" setup --image "$IMG" || rc=$?
  rm -f "$kubeconfig" # It has the rights of a cluster administrator
  return "$rc"
}

# ── Stub apps ────────────────────────────────────────────────────────────────

build_and_load_apps() {
  if [[ "$SKIP_APPS" -eq 1 ]]; then
    log "Skipping stub app build (--skip-apps)"
    return 0
  fi

  local apps_dir="${SCRIPT_DIR}/apps"
  for app_dir in "${apps_dir}"/*/; do
    local app_name
    app_name="$(basename "$app_dir")"
    local image="chorister-scenario/${app_name}:dev" # with "latest" Kubernetes would ask the registry for it
    log "Building stub app: ${app_name} → ${image}"
    run docker build \
      --platform linux/arm64,linux/amd64 \
      --tag "$image" \
      "$app_dir" || {
      # Try single-platform if multi-arch fails
      run docker build --tag "$image" "$app_dir"
    }
    log "Loading ${image} into Kind cluster ${CLUSTER_NAME}"
    run kind load docker-image "$image" --name "$CLUSTER_NAME"
  done
}

# ── Optional operators ────────────────────────────────────────────────────────

# The version that chorister setup names
install_stackgres() {
  if [[ "$WITH_STACKGRES" -eq 1 ]]; then
    log "Installing StackGres"
    run helm upgrade --install stackgres-operator \
      https://stackgres.io/downloads/stackgres-k8s/stackgres/1.19.8/helm/stackgres-operator.tgz \
      --kube-context "$(kind_context)" \
      --namespace stackgres --create-namespace \
      --wait --timeout 10m
  fi
}

install_nats() {
  if [[ "$WITH_NATS" -eq 1 ]]; then
    log "Installing NATS operator"
    run helm repo add nats https://nats-io.github.io/k8s/helm/charts/ --force-update
    run helm upgrade --install nats nats/nats \
      --kube-context "$(kind_context)" \
      --namespace nats-system --create-namespace \
      --set config.jetstream.enabled=true \
      --wait --timeout 5m
  fi
}

install_tetragon() {
  if [[ "$WITH_TETRAGON" -eq 1 ]]; then
    log "Installing Tetragon"
    run helm repo add cilium https://helm.cilium.io --force-update
    run helm upgrade --install tetragon cilium/tetragon \
      --kube-context "$(kind_context)" \
      --namespace kube-system \
      --wait --timeout 5m
  fi
}

# ── Main ──────────────────────────────────────────────────────────────────────

main() {
  create_cluster
  install_stackgres
  deploy_controller
  build_and_load_apps
  install_nats
  install_tetragon
  log "Cluster '${CLUSTER_NAME}' is ready for scenario tests"
  log "  export KUBECONFIG=\$(kind get kubeconfig --name ${CLUSTER_NAME})"
  log "  or use: kubectl --context kind-${CLUSTER_NAME}"
}

main
