#!/usr/bin/env bash
# Runs the commands of docs/getting-started.md, from an empty directory, so that they stay
# true. It begins with "2. Install it": the cluster and the image have to be there.
#
# For an empty cluster with Cilium, KUBECONFIG of a cluster administrator:
#   test/quick-start.sh IMAGE
# IMAGE, such as chorister:dev, hashicorp/http-echo:1.0 and busybox:1.36 must be there for the nodes, and
# bin/chorister must be built. --keep before IMAGE leaves out the last block, "Take it away again".
# --check instead of IMAGE only looks whether this script still finds its commands (part of make test).

set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
keep=0
if [[ "${1:-}" == --keep ]]; then keep=1; shift; fi
image="${1:?which image? For example chorister:dev}"
chorister="${CHORISTER:-$root/bin/chorister}"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir "$work/bin" "$work/empty"
ln -s "$chorister" "$work/bin/chorister"

python3 - "$root/docs/getting-started.md" "$keep" "$image" > "$work/commands.sh" <<'P'
import re, sys
path, keep, image = sys.argv[1:]
section = open(path).read().split("\n## 2. Install it\n")[1]
blocks = re.findall(r"^```bash\n(.*?)^```$", section, re.S | re.M)
if len(blocks) != 13:
    sys.exit(f"docs/getting-started.md has {len(blocks)} blocks after the build, not 13: is this script still right?")
if keep == "1":
    blocks.pop()
print("\n".join(blocks).replace("chorister:dev", image))
P

if [[ "$image" == --check ]]; then bash -n "$work/commands.sh"; exit; fi

cd "$work/empty"
PATH="$work/bin:$PATH" bash -euxo pipefail "$work/commands.sh"
echo "[PASS] the commands of docs/getting-started.md work"
