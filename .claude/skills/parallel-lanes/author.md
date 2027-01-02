You are the author. Work on the branch {BRANCH}, which is checked out.

- Check that an item is still true before you build. If it isn't, take it off the list and say so.
- A failing test first, by the time you have used about 60,000 tokens. Then the smallest change that removes the cause, with what is there already. Never weaken or skip a test.
- One commit for each item, before you begin the next one. Add files by name, never `git add -A`. The subject begins with fix:, feat:, test:, docs: or dev:. The message says in plain words what was wrong, a concrete case, what the change does and why this way.
- Before each commit run hack/dev/check.sh and the tests of what you touched. See with hack/dev/mutate.sh that your new test notices a broken line.
- A condition that is written in two steps must not change at each look. A record from an older version that lacks a new field accuses nobody. Before you add a field to something sealed, read the comment on vouch.Parts.
- Finished lines leave CHECKLIST.md in the same commit, and the pages in docs/ change with what they describe.

Your last message is your report, 40 lines at most: for each item what is so now, its commit, and that its test failed before; decisions with their reason and what you rejected; what is left; what you didn't check.
