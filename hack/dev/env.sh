# Sourced by the scripts beside it: where the repository and its tools are, and where logs go.
ROOT=$(git -C "$(dirname "${BASH_SOURCE[0]}")" rev-parse --show-toplevel) || exit 1
cd "$ROOT" || exit 1
# A worktree has no bin/ of its own. The one of the main checkout is as good.
BIN=$ROOT/bin
[ -d "$BIN/k8s" ] || BIN=$(dirname "$(git rev-parse --path-format=absolute --git-common-dir)")/bin
LOGS=${DEV_LOGS:-${TMPDIR:-/tmp}/chorister-dev/$(basename "$ROOT")}
mkdir -p "$LOGS"
if [ -z "$KUBEBUILDER_ASSETS" ]; then
  KUBEBUILDER_ASSETS=$(ls -d "$BIN"/k8s/*/ 2>/dev/null | sort -V | tail -1)
  export KUBEBUILDER_ASSETS=${KUBEBUILDER_ASSETS%/}
fi
[ -n "$KUBEBUILDER_ASSETS" ] || { echo "no envtest binaries in $BIN/k8s: run 'make setup-envtest' first" >&2; exit 2; }
free=$(df -Pm "$ROOT" | awk 'NR==2 {print $4}')
[ "$free" -ge 3000 ] || echo "WARNING: only $free MB of disk are free" >&2
