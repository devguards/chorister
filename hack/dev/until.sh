#!/usr/bin/env bash
# Waits until a command succeeds, and prints its output once. For a cluster, a log, a file.
#   hack/dev/until.sh 120 kubectl get pod web -n shop-web
#   hack/dev/until.sh 300 bash -c 'kubectl get cho... -o jsonpath=... | grep -q Completed'
# Exit: 0 it succeeded, 4 it didn't within so many seconds (then the last output is printed).
[ $# -ge 2 ] || { sed -n '2,/^[^#]/s/^# \?//p' "$0"; exit 64; }
limit=$1; shift
begin=$SECONDS
while true; do
  out=$(timeout 30 "$@" 2>&1) && { echo "after $((SECONDS - begin)) s:"; echo "$out" | tail -n "${LINES_MAX:-20}" | cut -c1-400; exit 0; }
  [ $((SECONDS - begin)) -lt "$limit" ] || { echo "NOT within $limit s. The last answer:"; echo "$out" | tail -n "${LINES_MAX:-20}" | cut -c1-400; exit 4; }
  sleep 2
done
