# Documentation

## Getting started

| Page | What it answers |
|---|---|
| [Getting started](getting-started.md) | How do I see it work, on my own computer, in about half an hour? |
| [What your cluster needs](requirements.md) | Can I install it into the cluster that I have? |

## Understand it

| Page | What it answers |
|---|---|
| [What a domain is, and where to draw the line](domains.md) | How do I divide my application? What do `supplies` and `consumes` mean? |
| [How it works](how-it-works.md) | What are a sandbox, a promotion, a link and the evidence, and who does what? |
| [What you write](what-you-write.md) | What do the files look like? |
| [What it can't do](limits.md) | What doesn't it protect me from, and what is missing? |

## How to

All guides go on with the shop from Getting started, and say who types what. [The shop in the guides](example-shop.md) explains how, and makes the shop in a few minutes if you don't have it.

| Page | What it answers |
|---|---|
| [Begin with your own application](begin-with-your-own-application.md) | chorister runs. How does the first program of my own get into production? |
| [Bring a change into production, and undo it](promote-and-undo.md) | It works in my sandbox. How does it get out, and how do I get it back? |
| [Connect two domains](connect-two-domains.md) | How does a program call one in another domain? |
| [Give another domain access to a database](share-a-database.md) | How do others read my tables, without my password? |
| [Let a program call an outside API](call-an-outside-api.md) | How does it reach a host outside the cluster? |
| [Give a program a key or a password](give-a-program-a-key.md) | How does it get a key of its own, such as the one for an outside API? |
| [Publish a path to the internet](publish-to-the-internet.md) | How does somebody outside reach a program, and what is missing for that? |
| [Add and remove people](people.md) | Somebody joins or leaves. What do I do? |
| [Cut off a domain in an emergency](isolate-a-domain.md) | Somebody broke in. How do I stop it now? |
| [Prepare for an audit](prepare-for-an-audit.md) | What do I do in the months before, and what on the day? |
| [Approve a link](approve-a-link.md) | Who has to agree before something opens, and how does that go? |
| [See who can reach what](access.md) | Which ways are open, and is that what was declared? |
| [Turn on encryption](encryption.md) | How do I encrypt between machines and on disks, and how do I see that it is on? |
| [Back up databases](back-up-databases.md) | Where do backups go, and how do I turn them on? |
| [Get a database back](restore-a-database.md) | It is gone, or somebody deleted rows. What now? |
| [Collect evidence for an audit](evidence.md) | What do I give the auditor, and how do they check it? |
| [Look after the audit log](audit-log.md) | Where is it, how long does it stay, who may read it, and what if it is down? |

## Look something up

| Page | What it answers |
|---|---|
| [All commands](reference/commands.md) | Which command do I need, and what are its flags? |
| [All fields](reference/fields.md) | What can I write in a file, what are the defaults, and what does a field really do today? |
| [Sizes](reference/sizes.md) | How much CPU, memory and disk are `small`, `medium` and `large`? |
| [Who may do what](reference/roles.md) | What does each role allow in production, in a sandbox, and in the application? |
| [Security and compliance](../SECURITY_COMPLIANCE.md) | What does each level of `compliance` change, and which controls of SOC 2, ISO 27001 and CIS does a check support? |
| [Examples](../config/samples/README.md) | What does a file of each kind look like, with comments? |

## For contributors

These are for people who work on chorister itself. You don't need them to use it.

| Page | What it answers |
|---|---|
| [STATUS.md](../STATUS.md) | What exactly works, and what was tried on a cluster? |
| [ARCHITECTURE_DECISIONS.md](../ARCHITECTURE_DECISIONS.md) | Why is it built like this? |
| [ROADMAP.md](../ROADMAP.md) | In which steps was it planned? |
| [CLI_IMPLEMENTATION.md](../CLI_IMPLEMENTATION.md) | How was the command line planned? |
| [CHECKLIST.md](../CHECKLIST.md) | What is missing before the first production cluster? |
