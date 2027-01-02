#!/usr/bin/env bash
# Runs some tests of one package and prints only what matters: how many ran, and each failure once.
#   hack/dev/spec.sh controller 'closes at once'     specs whose text matches (Ginkgo)
#   hack/dev/spec.sh webhook/v1alpha1 'deletes'
#   hack/dev/spec.sh evidence '' TestSummary         plain Go tests (-run)
# The package is below internal/, or a path such as ./cmd/chorister. OVERLAY=FILE builds with go's -overlay.
# Exit: 0 passed, 1 failed, 2 didn't build, 3 nothing ran, 4 stopped: it took longer than LIMIT seconds (default 110).
. "$(dirname "$0")/env.sh"
[ $# -ge 2 ] || { sed -n '2,/^[^#]/s/^# \?//p' "$0"; exit 64; }
pkg=$1 focus=$2 run=$3
[ -d "$pkg" ] || pkg=./internal/$pkg
case $pkg in /* | ./*) ;; *) pkg=./$pkg ;; esac
[ -d "$pkg" ] || { echo "no package $pkg"; exit 64; }
if [ -n "$focus" ] && ! grep -qs 'RunSpecs(' "$pkg"/*_test.go; then
  echo "$pkg has no Ginkgo specs: give '' and then the name of a test"; exit 64
fi
name=${NAME:-$(echo "${pkg#./}" | tr / _)}
bin=$LOGS/$name.test log=$LOGS/$name.log
go test -c ${OVERLAY:+-overlay "$OVERLAY"} -o "$bin" "$pkg" > "$log" 2>&1 || { echo "DOESN'T BUILD"; grep -v '^#' "$log" | head -15 | cut -c1-300; exit 2; }
args=(-test.v)
if [ -n "$focus" ]; then
  suite=$(grep -lE 'RunSpecs\(' "$pkg"/*_test.go | xargs grep -hoE '^func Test\w+' | awk '{print $2}' | paste -sd'|')
  args=(-test.run "^(${run:-$suite})\$" -ginkgo.no-color -ginkgo.focus "$focus")
elif [ -n "$run" ]; then
  args+=(-test.run "$run")
fi
# A run that is killed leaves its etcd and kube-apiserver behind. The mark says which are ours.
# They hold nothing that lasts, and an API server without its etcd doesn't end when asked.
export DEV_RUN=$$-$RANDOM
leftovers() { grep -lsz "^DEV_RUN=$DEV_RUN\$" /proc/[0-9]*/environ | cut -d/ -f3 | while read -r pid; do
  case $(cat "/proc/$pid/comm" 2>/dev/null) in etcd | kube-apiserver) kill -9 "$pid" ;; esac
done; }
trap leftovers EXIT
begin=$SECONDS
(cd "$pkg" && timeout --foreground -s INT -k 20 "${LIMIT:-110}" "$bin" "${args[@]}") > "$log" 2>&1
code=$?
ran=$(grep -aE '^Ran [0-9]+ of' "$log" | tail -1)
[ -n "$focus" ] || ran="$(grep -acE '^ *--- PASS' "$log") passed, $(grep -acE '^ *--- FAIL' "$log") failed"
echo "$ran ($((SECONDS - begin)) s, log: $log)"
case $code in
  124) echo "STOPPED after ${LIMIT:-110} s. Narrow it down, or set LIMIT"; exit 4 ;;
  137) echo "KILLED after $((SECONDS - begin)) s: it didn't stop when asked, or something else killed it"; exit 4 ;;
esac
if [[ $ran == "Ran 0 of"* || $ran == "0 passed, 0 failed" ]] && [ $code = 0 ]; then echo "NOTHING RAN: no test matches"; exit 3; fi
[ $code = 0 ] && { echo PASSED; exit 0; }
if [ -n "$focus" ]; then
  grep -aE '^ +\[(FAIL|PANICKED|TIMEDOUT|INTERRUPTED)\]' "$log" | sort -u | cut -c1-250 | head -20
  # Ginkgo prints each failure twice. The first has all of it.
  awk '/^  \[(FAILED|PANICKED)\] [^i]/ && n++ < 5 {left = 14} left > 0 {print; left--}' "$log" | cut -c1-400
else
  grep -aE '^ *--- FAIL|^ +\S+_test\.go:[0-9]+:|^panic:' "$log" | cut -c1-500 | head -30
fi
# Something before the tests failed, such as an API server that doesn't start.
grep -qaE '^ *--- FAIL: |^ +\[(FAIL|PANICKED|TIMEDOUT|INTERRUPTED)\] .*\[It\]' "$log" || tail -12 "$log" | cut -c1-300
echo FAILED
exit 1
