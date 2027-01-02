#!/usr/bin/env bash
# One lane: a Claude session of its own in its own worktree. See SKILL.md.
#   lane.sh start NAME author|reviewer BRIEF [COMMIT]   runs until the session ends, then prints its report.
#                                                       COMMIT is origin/main if left out. LANE_MODEL=... picks a model
#   lane.sh resume NAME 'MESSAGE'                      goes on with a session that has ended, with the same worktree
#   lane.sh watch NAME [LIMIT]                          ends when the session holds LIMIT tokens (250000), or ends
#   lane.sh status                                      all lanes
#   lane.sh remove NAME                                 takes the worktree away. The branch and the report stay
# Reports and temporary files of a lane are in $LANES/NAME, by default below the directory for temporary files.
shopt -u patsub_replacement 2> /dev/null # an & in a path is an &
here=$(cd "$(dirname "$0")" && pwd)
main=$(dirname "$(git -C "$here" rev-parse --path-format=absolute --git-common-dir)")
LANES=${LANES:-${TMPDIR:-/tmp}/chorister-dev/lanes}
usage() { sed -n '2,/^[^#]/s/^# \?//p' "$0"; exit 64; }
die() { echo "$*" >&2; exit 1; }

name=$2 files=$LANES/$2 tree=$main/.claude/worktrees/$2
case $1 in start | resume | watch | remove) [[ $name =~ ^[a-z0-9][a-z0-9-]*$ ]] || usage ;; esac

context() { # the tokens that the session of a transcript holds now
  python3 -I - "$1" <<'PY'
import json, sys
held = 0
try:
    for line in open(sys.argv[1], encoding="utf8", errors="replace"):
        try:
            usage = dict(json.loads(line)["message"]["usage"])
        except (ValueError, KeyError, TypeError):
            continue
        held = sum(usage.get(k) or 0 for k in ("input_tokens", "cache_read_input_tokens", "cache_creation_input_tokens"))
except OSError:
    pass
print(held)
PY
}
transcript() { find "${CLAUDE_CONFIG_DIR:-$HOME/.claude}/projects" -name "$(cat "$1/session").jsonl" 2> /dev/null | head -1; }
runs() { [ -s "$1/pid" ] && [ ! -s "$1/exit" ] && kill -0 "$(cat "$1/pid")" 2> /dev/null; }

start() {
  local role=$1 brief commit text
  case $role in author | reviewer) ;; *) usage ;; esac
  [ -s "$2" ] || die "no brief at $2"
  brief=$(realpath "$2")
  [ "$name" != ship ] || die "ship.sh has the worktree of that name"
  [ -n "$3" ] || git -C "$main" fetch -q origin main || die "could not fetch origin"
  # HEAD is the one of the worktree where this is called, not of the main checkout.
  commit=$(git rev-parse --verify "${3:-origin/main}^{commit}") || exit 1
  [ ! -e "$tree" ] || die "$tree is there already: take another name, or 'lane.sh remove $name' first"
  mkdir -p "$files" || exit 1
  if [ "$role" = author ]; then
    git -C "$main" worktree add -q -b "lane/$name" "$tree" "$commit" || exit 1
  else
    git -C "$main" worktree add -q --detach "$tree" "$commit" || exit 1
  fi
  [ -e "$tree/bin" ] || ln -s "$main/bin" "$tree/bin"
  text=$(cat "$here/common.md" && echo && cat "$here/$role.md")
  text=${text//'{BRIEF}'/$brief} text=${text//'{WORKTREE}'/$tree} text=${text//'{COMMIT}'/$commit}
  text=${text//'{FILES}'/$files} text=${text//'{BRANCH}'/lane/$name}
  echo "$commit" > "$files/commit"
  cat /proc/sys/kernel/random/uuid > "$files/session"
  work "$text" --name "$name" --session-id "$(cat "$files/session")"
}

resume() {
  [ -s "$files/session" ] && [ -e "$tree" ] || die "no lane $name to go on with"
  ! runs "$files" || die "$name runs: use SendMessage"
  work "$1" --resume "$(cat "$files/session")"
}

work() { # PROMPT OPTIONS... : runs the session to its end and prints its report
  local text=$1 code
  shift
  : > "$files/exit"
  : > "$files/report.md"
  cd "$tree" || exit 1
  claude -p "$text" "$@" --permission-mode auto --output-format json \
    ${LANE_MODEL:+--model "$LANE_MODEL"} > "$files/result.json" 2> "$files/errors.log" < /dev/null &
  echo $! > "$files/pid"
  wait $!
  code=$?
  python3 -I - "$files" <<'PY'
import json, sys
try:
    said = json.load(open(sys.argv[1] + "/result.json"))
except ValueError:
    sys.exit("the session left no result, see " + sys.argv[1] + "/errors.log")
said = said[-1] if isinstance(said, list) else said
if not said.get("result"):
    sys.exit("the session left no report, see " + sys.argv[1] + "/result.json")
open(sys.argv[1] + "/report.md", "w").write(said["result"])
print(said["result"])
for refused in said.get("permission_denials") or []:
    print("REFUSED:", json.dumps(refused)[:300])
if said.get("is_error"):
    sys.exit("the session ended with an error")
PY
  [ $? = 0 ] || [ "$code" != 0 ] || code=1
  echo "$code" > "$files/exit"
  echo "-- $name ended with $code. Report: $files/report.md"
  echo "-- to go on with it: lane.sh resume $name 'continue'"
  exit "$code"
}

watch() {
  local held file
  for _ in $(seq 60); do
    runs "$files" || [ -s "$files/exit" ] && break
    sleep "${PAUSE:-2}"
  done
  runs "$files" || [ -s "$files/exit" ] || die "no lane $name runs"
  while runs "$files"; do
    file=$(transcript "$files") held=0
    [ -z "$file" ] || held=$(context "$file")
    [ "$held" -lt "$1" ] || { echo "$name holds $held tokens: tell it to finish the item in hand and stop"; exit 0; }
    sleep 60
  done
  sleep 1
  [ -s "$files/exit" ] || die "$name died"
  echo "$name has ended"
}

status() {
  local lane dir word file ahead held
  for dir in "$LANES"/*/; do
    [ -s "$dir/session" ] || continue
    dir=${dir%/} lane=$(basename "$dir") word=died ahead=- held='?'
    [ ! -s "$dir/exit" ] || word="ended ($(cat "$dir/exit"))"
    ! runs "$dir" || word=runs
    file=$(transcript "$dir")
    [ -z "$file" ] || held=$(context "$file")
    [ ! -e "$main/.claude/worktrees/$lane" ] ||
      ahead=$(git -C "$main/.claude/worktrees/$lane" rev-list --count "$(cat "$dir/commit")..HEAD")
    printf '%-16s %-10s %7s tokens  %s commits\n' "$lane" "$word" "$held" "$ahead"
  done
}

remove() {
  ! runs "$files" || die "$name still runs"
  [ -e "$tree" ] || die "no worktree $tree"
  local left
  left=$(git -C "$tree" status --porcelain --ignored | grep -vxE '!! bin/?')
  [ -z "$left" ] || { echo "$left"; die "these are in no commit (!! are files that git ignores): nothing was removed"; }
  [ -n "$(git -C "$tree" for-each-ref --contains HEAD refs/heads refs/remotes)" ] ||
    die "$(git -C "$tree" rev-parse --short HEAD) is on no branch: nothing was removed"
  git -C "$main" worktree remove "$tree" || exit 1
  # Whoever takes this name again must not find the old session.
  [ ! -d "$files" ] || { : > "$files/session"; : > "$files/pid"; : > "$files/exit"; }
  echo "removed $tree"
}

case $1 in
  start) [ $# -ge 4 ] || usage; start "$3" "$4" "$5" ;;
  resume) [ -n "$3" ] || usage; resume "$3" ;;
  watch) watch "${3:-250000}" ;;
  status) status ;;
  remove) remove ;;
  *) usage ;;
esac
