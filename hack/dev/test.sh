#!/usr/bin/env bash
# Checks the instructions for Claude sessions against the code: each command in them is run, or looked up if it takes long.
# And it tries the scripts beside it on a small package of its own. check.sh runs it, so a change that makes an
# instruction wrong is red at once.
. "$(dirname "$0")/env.sh"
bad=0
fail() { bad=1; echo "FAIL: $*"; }
expect() { # CODE TEXT COMMAND... : it ends with CODE and its output has TEXT
  local code=$1 text=$2 out got; shift 2
  out=$("$@" 2>&1); got=$?
  [ "$got" = "$code" ] && [[ $out == *"$text"* ]] && return
  fail "$*"; printf '  expected %s "%s", got %s:\n%s\n' "$code" "$text" "$got" "$(echo "$out" | head -8)"
}

# 1. The instructions. A command is what stands in backticks or, in the head of a script, after three spaces.
skills=(.claude/skills/*/SKILL.md)
commands() {
  grep -ohE '`hack/dev/[^`]+`' AGENTS.md "${skills[@]}" | tr -d '`'
  grep -ohE '^#   hack/dev/.*' hack/dev/*.sh | sed -E "s/^# +//; s/   +[^' ].*//"
}
n=0
while read -r line; do
  read -r script _ <<< "$line"
  [ -x "$script" ] || { fail "'$line': no script $script"; continue; }
  eval "words=($line)" 2> /dev/null || { fail "'$line' is no command"; continue; }
  case $line in
    *" ["* | *FILE*) continue ;; # says how, and is no example
    */sym.sh\ * | */mutate.sh\ *) expect 0 "" "${words[@]}" ;;
    */spec.sh\ *) # these take long: is there such a test in that package?
      found=$(hack/dev/sym.sh -t "${words[2]:-${words[3]}}")
      [[ $found == *"internal/${words[1]}/"* ]] || fail "'$line': no such test" ;;
  esac
  n=$((n + 1))
done < <(commands)
[ $n -ge 10 ] || fail "only $n commands were found in the instructions"
for script in hack/dev/*.sh; do
  case $script in */env.sh | */test.sh) continue ;; esac
  grep -q "\`$script[\` ]" AGENTS.md || fail "AGENTS.md doesn't say what $script is for"
done
for skill in "${skills[@]}"; do
  folder=$(dirname "$skill")
  grep -q "$skill" AGENTS.md || fail "AGENTS.md doesn't name $skill"
  [ "$(sed -n 's/^name: //p' "$skill")" = "$(basename "$folder")" ] || fail "$skill has another name than its folder"
  for file in $(grep -ohE '`[a-z./-]+\.(md|sh)\b' "$skill" | tr -d '`' | sort -u); do
    [ -e "$file" ] || [ -e "$folder/$file" ] || fail "$skill names $file, which isn't there"
  done
  for use in $(grep -ohE '`[a-z]+\.sh [a-z]+' "$skill" | tr -d '`' | sort -u | tr ' ' :); do
    grep -qE "^ +${use#*:}\)" "$folder/${use%:*}" || fail "$skill says '${use/:/ }', which ${use%:*} doesn't know"
  done
done
for target in $(grep -ohE '(^|`)make [a-z0-9 -]+' AGENTS.md | sed -E 's/^`?make //'); do
  case $target in helm-*) [ -e dist/chart ] || continue ;; esac # they come with the chart
  grep -qE "^$target:" Makefile || fail "AGENTS.md says 'make $target', which the Makefile doesn't have"
done

# 2. The scripts, in a repository of their own.
work=$(mktemp -d) && [ -d "$work" ] || exit 1
trap 'rm -rf "${work:?}"' EXIT
mkdir -p "$work/hack" "$work/internal/small" "$work/bin/k8s/1" && cp -r hack/dev "$work/hack/"
unset KUBEBUILDER_ASSETS GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE
export DEV_LOGS=$work/logs GOFLAGS=-mod=mod
cd "$work" && git init -q . && printf 'module example.com/small\n\ngo 1.24\n' > go.mod || exit 1
cat > internal/small/small.go <<'GO'
package small

// Positive says whether n is above zero.
func Positive(n int) bool { return n > 0 }

func unused() int { return 1 }
GO
cat > internal/small/small_test.go <<'GO'
package small

import "testing"

func TestPositive(t *testing.T) {
	if Positive(0) || !Positive(1) {
		t.Error("zero is not positive")
	}
}

func TestRed(t *testing.T) { t.Error("always red") }
GO
spec=hack/dev/spec.sh mutate=hack/dev/mutate.sh file=internal/small/small.go
expect 0 "1 passed, 0 failed" $spec small '' TestPositive
expect 1 "small_test.go:11: always red" $spec small '' ''
expect 3 "NOTHING RAN" $spec small '' TestNone
expect 64 "no Ginkgo specs" $spec small TestPositive
expect 64 "no package" $spec none '' ''
expect 0 "KILLED by: --- FAIL: TestPositive" $mutate $file 'n > 0' 'n >= 0' small '' TestPositive
expect 1 "SURVIVED" $mutate $file 'return 1' 'return 2' small '' TestPositive
expect 2 "DOESN'T BUILD" $mutate $file 'n > 0' 'm > 0' small '' TestPositive
expect 2 "isn't green without" $mutate $file 'n > 0' 'n >= 0' small '' TestRed
expect 64 "0 times" $mutate $file 'n > 9' '' small '' TestPositive
expect 64 "only Go files" $mutate go.mod small x small '' TestPositive
grep -q 'n > 0' $file || fail "mutate.sh changed the file"
expect 0 "// Positive says" hack/dev/sym.sh Positive
expect 0 "small_test.go:6" hack/dev/sym.sh -u Positive
expect 0 "TestPositive" hack/dev/sym.sh -t TestPositive
expect 1 "no definition" hack/dev/sym.sh Negative
expect 0 "here" hack/dev/until.sh 5 echo here
expect 4 "NOT within 0 s" hack/dev/until.sh 0 false
[ $bad = 0 ] && echo "$n commands in the instructions and the scripts: ok"
exit $bad
