#!/usr/bin/env bash
# Everything that has to pass before a commit goes to main, with one line for each part. It takes about 25 minutes, so run
# it in the background and read its last lines once it ends.
#   hack/dev/gate.sh [BASE]      BASE: what the linter compares with, default origin/main
# Only one runs at a time on a machine: another one waits. It pushes nothing.
. "$(dirname "$0")/env.sh"
exec 9> "${TMPDIR:-/tmp}/chorister-dev/gate.lock"
flock -n 9 || { echo "waiting for another gate"; flock 9; }
[ -z "$(git status --porcelain)" ] || echo "NOTE: there are changes that are in no commit"
echo "commit $(git rev-parse --short HEAD)"
bad=0
part() { # name, pattern of the lines to show, command...
  local name=$1 show=$2 begin=$SECONDS; shift 2
  # An etcd that outlives its test must not keep the lock: 9>&-
  if "$@" > "$LOGS/gate-$name.log" 2>&1 9>&-; then word=ok; else word=FAIL bad=1; fi
  echo "$word $name ($((SECONDS - begin)) s, log: $LOGS/gate-$name.log)"
  grep -aE "$show" "$LOGS/gate-$name.log" | sort -u | cut -c1-250 | head -20 | sed 's/^ */        /'
}
QUICK=1 hack/dev/check.sh "$@" 9>&- || { echo "RED before the long tests"; exit 1; }
part traffic '^FAIL' bash test/scenarios/lib/traffic_test.sh
# These two have an API server and run in four processes, see below. The other tests in their packages run here, once.
suites='^(TestControllers|TestAPIs)$'
# shellcheck disable=SC2046
part packages '^(FAIL|--- FAIL|panic:)|\[FAIL\]' go test -timeout 30m -count=1 -p 3 -skip "$suites" $(go list ./... | grep -v /e2e)
if docker info > /dev/null 2>&1; then
  part logins '^(FAIL|--- FAIL)' go test -tags docker -count=1 -timeout 10m ./internal/controller -run '^TestImageLogins$'
else
  echo "SKIPPED logins: no docker"
  without=" WITHOUT logins"
fi
for suite in controller webhook; do
  package=./internal/controller
  [ $suite = controller ] || package=./internal/webhook/v1alpha1
  part $suite '^Ran |^  \[(FAIL|PANICKED|TIMEDOUT)' \
    go run github.com/onsi/ginkgo/v2/ginkgo --no-color --procs=4 --timeout=60m $package -- -test.run="$suites"
done
[ $bad = 0 ] && echo "GREEN$without" || echo RED
exit $bad
