#!/usr/bin/env bash

set -euo pipefail

CLUSTER_NAME="${KIND_CLUSTER:-chorister-test}"
KIND_IMAGE="${KIND_IMAGE:-}"
CILIUM_VERSION="${CILIUM_VERSION:-1.18.4}"
GATEWAY_API_VERSION="${GATEWAY_API_VERSION:-v1.3.0}"

DRY_RUN=0
VALIDATE_ONLY=0

usage() {
	cat <<'EOF'
Usage: hack/setup-test-cluster.sh [options]

Creates or updates a multi-node Kind cluster for chorister e2e work, disables the
default CNI, installs the Gateway API CRDs and Cilium with its Gateway API and Hubble
enabled, and waits for Cilium readiness.

Options:
  --cluster-name NAME   Override Kind cluster name (default: $KIND_CLUSTER or chorister-test)
  --dry-run             Print the commands without executing them
  --validate-prereqs    Check required tools and exit
  -h, --help            Show this help message

Environment overrides:
  KIND_CLUSTER          Kind cluster name
  KIND_IMAGE            Optional Kind node image
  CILIUM_VERSION        Cilium Helm chart version
  GATEWAY_API_VERSION   Gateway API release version
EOF
}

log() {
	echo "[$(date +%H:%M:%S)] $*"
}

retry_run() {
	local attempts="$1"
	local delay_seconds="$2"
	shift 2

	local attempt=1
	local status=0
	while true; do
		if "$@"; then
			return 0
		fi
		status=$?
		if (( attempt >= attempts )); then
			return "$status"
		fi
		log "Command failed with exit code ${status}; retrying in ${delay_seconds}s (${attempt}/${attempts}): $*"
		sleep "$delay_seconds"
		attempt=$((attempt + 1))
		delay_seconds=$((delay_seconds * 2))
	done
}

run() {
	log "+ $*"
	if [[ "$DRY_RUN" -eq 0 ]]; then
		"$@"
	fi
}

require_cmd() {
	local cmd="$1"
	if ! command -v "$cmd" >/dev/null 2>&1; then
		echo "missing required command: $cmd" >&2
		exit 1
	fi
}

ensure_prereqs() {
	require_cmd kind
	require_cmd kubectl
	require_cmd helm
	require_cmd cilium
}

kind_context() {
	printf 'kind-%s' "$CLUSTER_NAME"
}

kubectl_ctx() {
	kubectl --context "$(kind_context)" "$@"
}

cilium_ctx() {
	cilium --context "$(kind_context)" "$@"
}

kind_cluster_exists() {
	kind get clusters | grep -Fxq "$CLUSTER_NAME"
}

create_kind_cluster() {
	local kind_config
	kind_config="$(mktemp)"

	cat >"$kind_config" <<EOF
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  disableDefaultCNI: true
nodes:
  - role: control-plane
  - role: worker
  - role: worker
EOF

	if kind_cluster_exists; then
		rm -f "$kind_config"
		log "Kind cluster '$CLUSTER_NAME' already exists"
		return
	fi

	local args=(create cluster --name "$CLUSTER_NAME" --config "$kind_config")
	if [[ -n "$KIND_IMAGE" ]]; then
		args+=(--image "$KIND_IMAGE")
	fi

	run kind "${args[@]}"
	rm -f "$kind_config"
}

wait_for_nodes_ready() {
	run kubectl_ctx wait --for=condition=Ready nodes --all --timeout=5m
}

install_cilium() {
	run helm repo add cilium https://helm.cilium.io --force-update
	run helm repo update
	run helm upgrade --install cilium cilium/cilium \
		--kube-context "$(kind_context)" \
		--namespace kube-system \
		--create-namespace \
		--version "$CILIUM_VERSION" \
		--set hubble.enabled=true \
		--set hubble.relay.enabled=true \
		--set operator.replicas=1 \
		--set ipam.mode=kubernetes \
		--set gatewayAPI.enabled=true \
		--set envoyConfig.enabled=true \
		--set kubeProxyReplacement=true \
		--set encryption.enabled=true \
		--set encryption.type=wireguard \
		--set k8sServiceHost="${CLUSTER_NAME}-control-plane" \
		--set k8sServicePort=6443

	run kubectl_ctx -n kube-system rollout status daemonset/cilium --timeout=10m
	run kubectl_ctx -n kube-system rollout status deployment/cilium-operator --timeout=10m
	run cilium_ctx status --wait
}

install_gateway_api_crds() {
	local gateway_api_url
	gateway_api_url="https://github.com/kubernetes-sigs/gateway-api/releases/download/${GATEWAY_API_VERSION}/standard-install.yaml"
	retry_run 5 2 run kubectl_ctx apply -f "$gateway_api_url"
}

install_nats_operator() {
	log "Installing NATS operator"
	run helm repo add nats https://nats-io.github.io/k8s/helm/charts/ --force-update
	run helm repo update
	run helm upgrade --install nats nats/nats \
		--kube-context "$(kind_context)" \
		--namespace nats-system \
		--create-namespace \
		--set config.jetstream.enabled=true \
		--wait --timeout 5m
	log "NATS operator installed"
}

print_summary() {
	run cilium_ctx status
	run kubectl_ctx get nodes -o wide
}

main() {
	while [[ $# -gt 0 ]]; do
		case "$1" in
			--cluster-name)
				CLUSTER_NAME="$2"
				shift 2
				;;
			--dry-run)
				DRY_RUN=1
				shift
				;;
			--validate-prereqs)
				VALIDATE_ONLY=1
				shift
				;;
			-h|--help)
				usage
				exit 0
				;;
			*)
				echo "unknown argument: $1" >&2
				usage >&2
				exit 1
				;;
		esac
	done

	ensure_prereqs

	if [[ "$VALIDATE_ONLY" -eq 1 ]]; then
		log "All prerequisites are available"
		exit 0
	fi

	create_kind_cluster
	install_gateway_api_crds # before Cilium, which only looks for them when it starts
	install_cilium
	wait_for_nodes_ready
	install_nats_operator
	print_summary
}

main "$@"