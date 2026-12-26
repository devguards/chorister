#!/usr/bin/env bash
# Runs the commands of "Quick start" in README.md, from an empty directory, so that they stay
# true. It leaves out the first block, which builds the image.
#
# For an empty cluster with Cilium, KUBECONFIG of a cluster administrator:
#   test/quick-start.sh IMAGE
# IMAGE, such as chorister:dev, and hashicorp/http-echo:1.0 must be there for the nodes, and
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

python3 - "$root/README.md" "$keep" "$image" > "$work/commands.sh" <<'P'
import re, sys
path, keep, image = sys.argv[1:]
section = open(path).read().split("\n## Quick start\n")[1].split("\n## ")[0]
blocks = re.findall(r"^```bash\n(.*?)^```$", section, re.S | re.M)[1:]
if len(blocks) != 9:
    sys.exit(f"README.md has {len(blocks)} blocks after the build, not 9: is this script still right?")
if keep == "1":
    blocks.pop()
print("\n".join(blocks).replace("chorister:dev", image))
P

if [[ "$image" == --check ]]; then bash -n "$work/commands.sh"; exit; fi

cd "$work/empty"
PATH="$work/bin:$PATH" bash -euxo pipefail "$work/commands.sh"
echo "[PASS] the quick start of README.md works"
