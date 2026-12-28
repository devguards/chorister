# What it can't do

chorister is new, and nobody runs production with it so far. This page has what it doesn't protect you from, and what is missing. Read it before you rely on it.

## What it doesn't protect you from

- **Inside one domain, everything reaches everything.** That is on purpose, so [the lines between domains](domains.md) matter.
- **The machine a pod runs on always reaches it**, and so do pods that use the network of that machine.
- **One person with two accounts.** Whoever opens a link or asks for a promotion needs somebody else to approve it, but chorister knows names, not people.
- **An administrator of the cluster.** They can switch chorister's rules off. chorister notices it, and the evidence says from when to when.

## What it doesn't do yet

- Nobody publishes an image or a program: you build both. chorister is new, and nobody runs production with it so far.
- **To the internet**, only paths without a login are published, over HTTP and under a name that nobody can look up. A path that asks for a login stays closed.
- A link between applications can't ask for a login or a rate limit.
- Production in a second cluster doesn't work together with the rules that protect it. There is no way to roll a promotion back.
- The result of the CIS benchmark (kube-bench) isn't read. People who leave a group of your identity provider keep their access until it expires or somebody takes it away.
- It was tried on Kind with Cilium 1.18 and IPv4. With IPv6 it never was, so try over IPv6 what should be closed before you rely on it. A second instance of a database (`ha`) is best effort: it takes over by itself, and what was written in the last moment before a crash can be lost. When a machine is lost, a database with two instances was away for just under a minute, and one with a single instance until the machine was back. When it was the machine of chorister's controller, it took up to 20 seconds until a path could be closed. That needs a second machine, where the other controller runs.

[STATUS.md](../STATUS.md#known-gaps-deliberate-tracked) has the complete list with the details, and [CHECKLIST.md](../CHECKLIST.md) what is missing before the first production cluster. Both are written for people who work on chorister.
