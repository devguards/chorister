#!/usr/bin/env bash
# What has to pass before a commit, without the long suites: one line for each check, and the output only of those that fail.
#   hack/dev/check.sh [BASE]      BASE: what the linter compares with, default origin/main
# It writes the generated files. Look at 'git status' afterwards and commit them too.
# The long suites stay: 'make test' before anything goes to main.
. "$(dirname "$0")/env.sh"
base=${1:-origin/main} bad=0
check() { # name, command...
  local name=$1 begin=$SECONDS; shift
  if "$@" > "$LOGS/check-$name.log" 2>&1; then echo "ok    $name ($((SECONDS - begin)) s)"; else
    echo "FAIL  $name ($((SECONDS - begin)) s, log: $LOGS/check-$name.log)"
    grep -vE '^(ok|\?|=== |#)|no test files' "$LOGS/check-$name.log" | tail -20 | cut -c1-300 | sed 's/^/        /'
    return 1
  fi
}
formatted() { local out; out=$(gofmt -l api cmd config internal test hack); [ -z "$out" ] || { echo "$out"; return 1; }; }
lint() { GOTOOLCHAIN=go1.25.5 "$BIN/golangci-lint" run -j 2 --new-from-rev="$base"; }
generated() {
  git diff -- config api docs/reference > "$LOGS/before.diff"
  make manifests generate docs && git diff -- config api docs/reference > "$LOGS/after.diff" || return 1
  cmp -s "$LOGS/before.diff" "$LOGS/after.diff" || { echo "these were out of date and are written now:"; git diff --stat -- config api docs/reference; return 1; }
}
check generated generated || bad=1
check gofmt formatted || bad=1
check vet go vet -tags=docker,e2e ./... || bad=1
check lint lint || bad=1
check quick-start bash test/quick-start.sh --check || bad=1
if [ -z "$QUICK" ]; then # the gate runs these packages anyway
  # All sources and pages go through these, so a change anywhere can break them.
  # The tests of how long internal/redact takes need two minutes, and only a change in there can break them.
  skip=(-skip 'InTime$')
  [ -z "$(git diff --name-only "$base" -- internal/redact; git ls-files -o --exclude-standard internal/redact)" ] || skip=()
  check texts go test ./internal/redact "${skip[@]}" & a=$!
  check seals-and-evidence go test ./internal/vouch/... ./config ./internal/evidence & b=$!
  check pages go test ./cmd/chorister -run 'Documents|Reference|Link|Approve' & c=$!
  wait $a || bad=1; wait $b || bad=1; wait $c || bad=1
fi
[ $bad = 0 ] && echo "ALL OK" || echo "NOT OK"
exit $bad
