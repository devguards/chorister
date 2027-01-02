#!/usr/bin/env bash
# Shows Go code by name instead of by line numbers.
#   hack/dev/sym.sh takenOver goingOut       the whole definition of each, with its comment
#   hack/dev/sym.sh -u takenOver             the lines that use it, tests last
#   hack/dev/sym.sh -l internal/controller/promotion_rollout.go    what is in a file: each definition with its lines
#   hack/dev/sym.sh -l internal/compiler     the same for a package, without the tests
#   hack/dev/sym.sh -t 'closes at once'      specs and tests by their text
. "$(dirname "$0")/env.sh"
[ $# -ge 1 ] || { sed -n '2,/^[^#]/s/^# \?//p' "$0"; exit 64; }
tool=$LOGS/sym
[ "$tool" -nt hack/dev/sym/main.go ] || go build -o "$tool" ./hack/dev/sym || exit 2
exec "$tool" "$@"
