#!/usr/bin/env bash
# Checks the judge in traffic.sh without a cluster: does it notice? Part of `make test`.
set -euo pipefail

LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${LIB_DIR}/assert.sh"
source "${LIB_DIR}/kubectl.sh"
source "${LIB_DIR}/traffic.sh"
trap 'rm -rf "$TRAFFIC_DIR"' EXIT

expected="${TRAFFIC_DIR}/expected"
results="${TRAFFIC_DIR}/results"
cat > "$expected" <<'E'
a/*  a/*  *        # comment
b/*  b/*  *
a/*  b/api  tcp/8080
b/*  cluster/apiserver  tcp/443
E

# Two namespaces, everything as expected
for from in a/api a/db b/api b/db; do
  for to in a/api a/db b/api b/db; do
    if [[ "$from" == "$to" ]]; then continue; fi
    for port in tcp/8080 tcp/9090 udp/8080 udp/9090; do
      result=closed
      if [[ "${from%/*}" == "${to%/*}" || "${from%/*} ${to} ${port}" == "a b/api tcp/8080" ]]; then result=open; fi
      echo "$from $to $port $result"
    done
  done
  if [[ "$from" == b/* ]]; then result=open; else result=closed; fi
  echo "$from cluster/apiserver tcp/443 $result"
done > "${TRAFFIC_DIR}/good"
cp "${TRAFFIC_DIR}/good" "$results"

change() { sed -i.bak "$1" "$results"; }

# judge <exit code> <text it must print> <description>: judges the results, then makes them good again
judge() {
  local rc=0 out
  out="$(traffic_judge "$expected" "$results" a b)" || rc=$?
  assert_eq "$1" "$rc" "$3"
  assert_contains "$out" "$2" "$3: says so"
  cp "${TRAFFIC_DIR}/good" "$results"
}

judge 0 "52 paths, 20 open" "everything as declared passes"
change 's|^b/db a/db udp/9090 closed|b/db a/db udp/9090 open|'
judge 1 "b/db -> a/db udp/9090: open, expected closed" "an undeclared path that is open fails"
change 's|^a/db b/api tcp/8080 open|a/db b/api tcp/8080 closed|'
judge 1 "a/db -> b/api tcp/8080: closed, expected open" "a declared path that is closed fails"
change '/^a\/api b\/db tcp\/9090 /d'
judge 1 "a/api -> b/db tcp/9090: not tried, expected closed" "a path that wasn't tried fails"
change 's|^a/api b/db tcp/9090 closed|a/api b/db tcp/9090 answered: Connection refused|'
judge 1 "answered: Connection refused, expected closed" "a refused connection isn't closed, the packet arrived"
: > "$results"
judge 1 "a/api reached nothing" "no results at all fails"

echo "KNOWN b/* a/api tcp/9090" >> "$expected"
judge 1 "b/api -> a/api tcp/9090: closed, expected open" "a known hole that has closed fails until its line goes"
change 's|^\(b/.* a/api tcp/9090\) closed|\1 open|'
judge 3 "2 undeclared paths open" "a known hole that is open isn't a pass"

# With no line that reaches b/db, "closed" is what a dead pod looks like
printf '%s\n' 'a/* a/* *' 'b/db b/api *' 'a/* b/api tcp/8080' 'b/* cluster/apiserver tcp/443' > "$expected"
change 's|^\(b/api b/db .*\) open|\1 closed|'
judge 1 "nobody reached b/db tcp/8080, so closed proves nothing" "closed paths to a pod nobody reaches fail"
echo 'c/* a/* *' >> "$expected"
judge 1 "line 5 of the expected results matches no path" "a line that matches nothing fails"

print_summary
