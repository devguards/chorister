#!/usr/bin/env bash
# Runs the whole gate on exactly one commit, in a worktree of its own, and pushes it to main if it is green.
#   ship.sh COMMIT            tries it only
#   ship.sh COMMIT --push     also pushes. Only if the user has allowed pushing to main
[ $# -ge 1 ] && [ "${2:---push}" = --push ] || { sed -n '2,/^[^#]/s/^# \?//p' "$0"; exit 64; }
common=$(git -C "$(dirname "$0")" rev-parse --path-format=absolute --git-common-dir) || exit 1
main=$(dirname "$common") tree=$(dirname "$common")/.claude/worktrees/ship
# HEAD is the one of the worktree where this is called, not of the main checkout.
commit=$(git rev-parse --verify "$1^{commit}") || exit 1
on_top() { # of what is on GitHub now
  git -C "$main" fetch -q origin main || { echo "could not fetch origin"; exit 1; }
  git -C "$main" merge-base --is-ancestor origin/main "$commit" ||
    { echo "origin/main has commits that this one lacks: put it on top of them first"; exit 1; }
}
on_top
exec 8> "$common/ship.lock"
flock -n 8 || { echo "another ship.sh runs"; exit 1; }
git -C "$main" worktree prune # one whose directory is gone
if [ -e "$tree" ]; then
  [ "$(git -C "$tree" rev-parse --show-toplevel)" = "$(realpath "$tree")" ] || { echo "$tree is no worktree"; exit 1; }
  [ -z "$(git -C "$tree" status --porcelain)" ] || { echo "$tree has changes, look at them first"; exit 1; }
  git -C "$tree" checkout -q --detach "$commit" || exit 1
else
  git -C "$main" worktree add -q --detach "$tree" "$commit" || exit 1
fi
[ -e "$tree/bin" ] || ln -s "$main/bin" "$tree/bin"
echo "new files:"
git -C "$tree" diff --name-only --diff-filter=A origin/main "$commit" | sed 's/^/  /'
"$tree/hack/dev/gate.sh" origin/main 8>&- || { echo "not pushed"; exit 1; }
left=$(git -C "$tree" status --short)
[ -z "$left" ] || { echo "the gate changed files that should be in the commit, not pushed:"; echo "$left"
  echo "Commit them, see what is different in $tree, and put it back to its commit before the next try."; exit 1; }
[ "$2" = --push ] || { echo "nothing pushed"; exit 0; }
on_top
git -C "$main" push origin "$commit:refs/heads/main" 2>&1 | tail -1
there=$(git -C "$main" ls-remote origin refs/heads/main | cut -f1)
[ "$there" = "$commit" ] || { echo "the push FAILED, main is at $there"; exit 1; }
echo "main is at $commit"
