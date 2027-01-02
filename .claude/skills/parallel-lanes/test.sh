#!/usr/bin/env bash
# Tests lane.sh and ship.sh in a throwaway clone, with a stub for claude and for the gate. It takes a few seconds.
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d) && [ -d "$work" ] || exit 1
trap 'rm -rf "${work:?}"' EXIT
exec 9>&1 > "$work/log" 2>&1
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.com GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.com
export LANES=$work/lanes PATH=$work/stub:$PATH CLAUDE_CONFIG_DIR=$work/config PAUSE=0.01
mkdir -p "$work/stub" "$work/config/projects"
cat > "$work/stub/claude" <<'STUB'
#!/usr/bin/env bash
echo "$*" > "$LANES/asked"
eval "$DOES"
printf '%s' "${SAYS-$(echo '{"result": "my report"}')}"
STUB
git init -q --bare -b main "$work/origin"
git clone -q "$work/origin" "$work/a&b" && cd "$work/a&b" || exit 1
git checkout -q -b main
mkdir -p .claude/skills hack/dev && cp -r "$here" .claude/skills/parallel-lanes
printf '#!/usr/bin/env bash\ncd "$(dirname "$0")/../.." && eval "$GATE"\n' > hack/dev/gate.sh
printf '/bin\n.env\n/.claude/worktrees/\n' > .gitignore
chmod +x "$work/stub/claude" hack/dev/gate.sh
git add . && git commit -qm one && git push -q origin main
mkdir bin && echo items > "$work/brief"
lane=.claude/skills/parallel-lanes/lane.sh ship=.claude/skills/parallel-lanes/ship.sh trees=$PWD/.claude/worktrees
bad=0
expect() { # CODE TEXT COMMAND... : it ends with CODE and its output has TEXT
  local code=$1 text=$2 out got; shift 2
  out=$("$@" 2>&1); got=$?
  [ "$got" = "$code" ] && [[ $out == *"$text"* ]] && return
  bad=1; printf 'FAIL: %s\n  expected %s "%s", got %s:\n%s\n' "$*" "$code" "$text" "$got" "$out" >&9
}
is() { [ "$1" = "$2" ] || { bad=1; echo "FAIL line ${BASH_LINENO[0]}: '$1' is not '$2'" >&9; }; }

expect 0 "my report" $lane start one author "$work/brief"
is "$(git -C "$trees/one" branch --show-current)" lane/one
is "$(grep -c "a&b/.claude/worktrees/one, at commit $(git rev-parse HEAD)" "$LANES/asked")" 1
is "$(grep -c '{[A-Z]*}' "$LANES/asked")" 0
expect 0 "ended (0)" $lane status
expect 0 "has ended" $lane watch one
expect 0 "my report" $lane resume one 'go on'
is "$(grep -c "resume $(cat "$LANES/one/session")" "$LANES/asked")" 1
expect 1 "is there already" $lane start one author "$work/brief"
expect 64 "" $lane start ../one author "$work/brief"
expect 1 "ship.sh has" $lane start ship author "$work/brief"
expect 1 "no lane two runs" $lane watch two
# A session that says nothing, or ends with an error, is no success.
SAYS='' expect 1 "no result" $lane resume one 'go on'
SAYS='{"result": null}' expect 1 "no report" $lane resume one 'go on'
SAYS='{"result": "limit", "is_error": true}' expect 1 "with an error" $lane resume one 'go on'
# Nothing that is in no commit, or on no branch, is removed.
echo x > "$trees/one/new.txt"; expect 1 "new.txt" $lane remove one; rm "$trees/one/new.txt"
echo x > "$trees/one/.env"; expect 1 ".env" $lane remove one; rm "$trees/one/.env"
expect 0 "my report" $lane start two reviewer "$work/brief"
git -C "$trees/two" commit -q --allow-empty -m lost; expect 1 "on no branch" $lane remove two
is "$([ -e "$trees/one" ] && [ -e "$trees/two" ] && echo there)" there
expect 0 removed $lane remove one
expect 1 "no lane one runs" $lane watch one
# While it runs: it is seen, not removed, and its context is counted.
export DOES='id=$(cat "$LANES/three/session"); printf "%s\n" "{\"message\": {\"usage\": null}}" "{\"message\": {\"usage\": {\"input_tokens\": 700}}}" > "$CLAUDE_CONFIG_DIR/projects/$id.jsonl"; until [ -e "$LANES/stop" ]; do sleep 0.05; done'
$lane start three reviewer "$work/brief" & began=$!
until ls "$CLAUDE_CONFIG_DIR"/projects/*.jsonl; do sleep 0.05; done
expect 0 "holds 700 tokens" $lane watch three 500
expect 0 "three            runs" $lane status
expect 1 "still runs" $lane remove three
touch "$LANES/stop"; wait $began
unset DOES
expect 0 removed $lane remove three

at() { git ls-remote origin refs/heads/main | cut -f1; }
old=$(at)
echo two > two && git add two && git commit -qm two
new=$(git rev-parse HEAD)
GATE=false expect 1 "not pushed" $ship "$new" --push
GATE='echo x > made' expect 1 "made" $ship "$new" --push
expect 1 "has changes" $ship "$new" --push
rm "$trees/ship/made"
expect 64 "" $ship "$new" --psuh
expect 0 "nothing pushed" $ship "$new"
is "$(at)" "$old"
git worktree remove "$trees/ship" && mkdir "$trees/ship"
expect 1 "is no worktree" $ship "$new" --push
is "$(git branch --show-current)" main
rmdir "$trees/ship"
expect 0 "main is at $new" $ship "$new" --push
is "$(at)" "$new"
expect 1 "lacks" $ship "$old" --push
is "$(at)" "$new"
# HEAD means the worktree where somebody stands.
git worktree add -q -b other "$work/other" && cd "$work/other" && git commit -q --allow-empty -m three
expect 0 "main is at $(git rev-parse HEAD)" $ship HEAD --push
expect 0 "my report" $lane start four author "$work/brief" HEAD
is "$(git rev-parse lane/four)" "$(git rev-parse HEAD)"
[ $bad = 0 ] && echo "lane.sh and ship.sh: ok" >&9
exit $bad
