---
name: parallel-lanes
description: Work through several items of CHECKLIST.md in this repository with separate local Claude sessions, each in its own worktree - an author, an independent reviewer, fixes, the full test gate, then main. Use when the user asks to work through the checklist, to run several pieces of work at once, or to have a change built and reviewed independently. Not for a single small change.
---

# Parallel lanes

You coordinate. Each piece of work is a lane: a Claude session of its own (`claude -p`) in its own worktree. A session
keeps its prompt cache for an hour, a subagent for five minutes, so a session can wait for its tests without paying
for its context again.

Below, `lane.sh` and `ship.sh` are `.claude/skills/parallel-lanes/lane.sh` and `.claude/skills/parallel-lanes/ship.sh`.

## One round

1. **Pick.** Take the most important items: wrong or missing evidence, access that nobody declared, lost data, then the
   rest. Put items that touch the same code into one lane, six at most. Lanes that run at once must not touch the same files.
2. **Brief.** Write one file for each lane, about 20 lines: each item in the words of CHECKLIST.md, what is decided
   already, which files to begin with. The rules for all lanes are in `common.md`, `author.md` and `reviewer.md` here,
   and the session gets them by itself. Don't repeat them.
3. **Author.** `lane.sh start NAME author BRIEF` as a background command. Its end is the notice, its output is the report.
   Also run `lane.sh watch NAME` in the background: it ends when the session holds 250,000 tokens. Then tell it with
   SendMessage to finish the item in hand and stop. What it hasn't begun goes into the next lane.
   A session that ended too early goes on with `lane.sh resume NAME 'MESSAGE'`.
4. **Reviewer.** Always another session: `lane.sh start NAME-qa reviewer BRIEF lane/NAME`. Its brief has the items and how
   to try them, never what the author concluded. It changes nothing in the repository.
5. **Fixes.** `lane.sh start NAME-fix author BRIEF lane/NAME`, with the findings in the brief. Fix a handful of lines
   yourself. If a fix changes behaviour, let a reviewer look at the fixes alone.
6. **Combine.** Cherry-pick the lanes onto the newest `origin/main` in one worktree, one commit for each item.
   Finished lines leave CHECKLIST.md in the same commit.
7. **Ship.** `ship.sh COMMIT` runs the whole gate on exactly that commit, in the background (about 25 minutes).
   `ship.sh COMMIT --push` also pushes it to `main` when it is green. Use `--push` only if the user has allowed pushing
   to `main`.
8. **Tidy.** `lane.sh remove NAME` takes the worktree away. It refuses if anything in it is in no commit, or a commit is on
   no branch.

`lane.sh status` shows all lanes: whether they run, how much context they hold, how many commits they have.

## Rules for you

- A report is a claim. Read the diff yourself, and believe the gate.
- At most two lanes at once on 4 cores, and no lane beside the gate. Keep 3 GB of disk free.
- Only one lane at a time may use a cluster, and its brief says which. Use a throwaway one, see AGENTS.md.
- A question that has a sensible default: decide it and write down why. Ask the user only about real trade-offs.
- The repository is public. Briefs and reports stay outside it.
- Tell the user when something lands or goes wrong, in a few plain words.
