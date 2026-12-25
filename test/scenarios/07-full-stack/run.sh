#!/usr/bin/env bash
# Scenario 07: Full Stack Stub App Health Check — run.sh
# Requires: Cilium, StackGres, and 1 CPU that no other pod asked for
#
# Against a cluster you already have, with the controller running and
# with the CLI built (go build -o bin/chorister ./cmd/chorister, or CHORISTER=path):
#   run.sh --context NAME [--image IMAGE]
# IMAGE is apps/echo-api, which the nodes have already (default chorister-scenario/echo-api:dev).
# Exits with 0 when everything is as declared, 1 otherwise.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCENARIOS_DIR="${SCRIPT_DIR}/.."

CLUSTER_NAME="${SCENARIO_CLUSTER:-chorister-scenario-07}"
CONTEXT=""
SKIP_SETUP=0
SKIP_TEARDOWN=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --cluster-name) CLUSTER_NAME="$2"; shift 2 ;;
    --context) CONTEXT="$2"; SKIP_SETUP=1; SKIP_TEARDOWN=1; shift 2 ;;
    --image) export SCENARIO_ECHO_IMAGE="$2"; shift 2 ;;
    --skip-setup) SKIP_SETUP=1; shift ;;
    --skip-teardown) SKIP_TEARDOWN=1; shift ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
done

export SCENARIO_CLUSTER="$CLUSTER_NAME"
export KUBECTL_CONTEXT="${CONTEXT:-kind-${CLUSTER_NAME}}"

if [[ "$SKIP_SETUP" -eq 0 ]]; then
  # Needs Cilium, so not --plain-kind
  bash "${SCENARIOS_DIR}/setup-scenario-cluster.sh" \
    --cluster-name "$CLUSTER_NAME" \
    --with-stackgres
fi

RC=0
bash "${SCRIPT_DIR}/assert.sh" || RC=$?

if [[ "$SKIP_TEARDOWN" -eq 0 ]]; then
  bash "${SCENARIOS_DIR}/teardown-scenario-cluster.sh" \
    --cluster-name "$CLUSTER_NAME"
fi

exit $RC
