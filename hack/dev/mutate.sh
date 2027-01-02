#!/usr/bin/env bash
# Breaks one line and says whether a test notices. The worktree stays as it is: go builds with an overlay.
#   hack/dev/mutate.sh FILE 'OLD TEXT' 'NEW TEXT' PACKAGE FOCUS [RUN]
#   hack/dev/mutate.sh internal/compiler/network_paths.go 'a.Namespace != b.Namespace || ' '' compiler '' TestAPath
# OLD TEXT is taken literally and has to be there exactly once. The last arguments are those of spec.sh.
# Exit: 0 KILLED (a test failed), 1 SURVIVED, 2 it says nothing: it didn't build, nothing ran, or it took too long.
. "$(dirname "$0")/env.sh"
[ $# -ge 5 ] || { sed -n '2,/^[^#]/s/^# \?//p' "$0"; exit 64; }
file=$1 old=$2 new=$3
shift 3
made=$LOGS/mutant.go.txt
OLD=$old NEW=$new python3 -I - "$file" "$made" <<'PY' || exit 64
import os, sys
text, old = open(sys.argv[1]).read(), os.environ["OLD"]
if text.count(old) != 1:
    sys.exit(f"the old text is there {text.count(old)} times, not once")
open(sys.argv[2], "w").write(text.replace(old, os.environ["NEW"]))
PY
printf '{"Replace": {"%s": "%s"}}\n' "$ROOT/${file#"$ROOT"/}" "$made" > "$LOGS/overlay.json"
out=$(OVERLAY=$LOGS/overlay.json NAME=mutant hack/dev/spec.sh "$@")
case $? in
  0) echo "SURVIVED: $(echo "$out" | head -1)"; exit 1 ;;
  1) echo "KILLED by: $(echo "$out" | grep -E '\[FAIL\]|--- FAIL' | head -2 | sed 's/^ *//')"; exit 0 ;;
  *) echo "NO ANSWER"; echo "$out"; exit 2 ;;
esac
