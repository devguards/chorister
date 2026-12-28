# How it works

This page explains the ideas behind chorister, one at a time. They are used in all other pages with exactly these words. The first one, the domain, has [a page of its own](domains.md).

In short:

```mermaid
flowchart LR
  A["Dana writes files<br/>and tries them"] --> B["sandbox"]
  B -- "promotion:<br/>Dana asks" --> C{"Olga looks<br/>and approves"}
  C -- "chorister copies" --> D["production"]
  B -.-> E["audit log"]
  C -.-> E
  D -.-> E
  E --> F["evidence<br/>for the auditor"]
```

## Application and domain

An **application** is what you run as a whole, such as a shop. It is divided into **domains**, the parts of the business: orders, payments, the warehouse. For each domain chorister makes a Kubernetes namespace with the name `<application>-<domain>`, such as `shop-orders`, and closes it: nothing gets in or out that isn't declared.

An administrator writes the application down in one file, of the kind `ChoApplication`. It has the domains, the links between them, and the rules, such as how many people have to approve.

## Component

A **component** is something that runs or keeps data in a domain. There are six kinds:

| You write | You get |
|---|---|
| `ChoCompute` | A program that runs all the time, or a job |
| `ChoDatabase` | A PostgreSQL database |
| `ChoQueue` | A queue for messages (NATS) |
| `ChoCache` | A store in memory that speaks the protocol of Redis (Dragonfly) |
| `ChoStorage` | A disk. No program can use it yet |
| `ChoNetwork` | A way to a host outside, or in from the internet |

You write what you want in a few lines, and chorister makes the many Kubernetes objects that this takes. If somebody gets past the rules and changes one of these, chorister puts it back and notes it.

## Sandbox

A **sandbox** is a room of its own for trying things out. It belongs to one person and to one domain, and is a namespace, too: `shop-orders-sandbox-dana`. Dana can start, change and delete components there without asking anybody.

- It begins **empty**. It isn't a copy of production, and never gets data from there.
- It is **closed**. It reaches neither production nor another domain, and nothing comes in. Only the hosts outside that the application names are open, if the sandbox asks for them.

## Production and promotion

**Production** is the namespace of the domain itself. Nobody starts, changes or deletes a component there by hand, not even an administrator. The API server of Kubernetes refuses that.

The only way in is a **promotion**: somebody asks chorister to bring what is in a sandbox into production. chorister then shows what would change, field by field.

**After a promotion, production has what the sandbox has.** That works in both directions: a program that isn't in the sandbox any more is deleted in production. A database, queue, cache or disk that isn't there any more is *archived*: it stays for at least 30 days, with its data. So put everything that the domain needs into the sandbox, not just what is new. Whoever approves sees what would be deleted or archived.

## Approval

An **approval** is the yes of a second person. There are two things that need one:

- a promotion
- a change of the application that opens something in production, or makes a rule easier

Nobody can approve what they asked for or changed themselves. What makes things *stricter*, such as closing a link, needs nobody and counts at once.

The approval is for exactly what was shown. If somebody changes the sandbox afterwards, the request fails and has to be made again. The exact version of each image (its digest) is written down as well, so nobody can put another one under the same name. If the registry can't say which it is, the approvers see that, and with stricter rules (`compliance: standard` or `regulated`) they can't approve.

## Link

A **link** is a way from one domain to a certain program or database of another one. Both sides declare it: one says what it offers (`supplies`), the other says that it uses it (`consumes`). [How two domains agree on a link](domains.md#how-two-domains-agree-on-a-link) shows it with an example. Then it needs an approval. A link has a direction, from the one that asks to the one that answers: if `orders` may ask `payments`, then `payments` can't ask `orders`.

Links to other applications, to hosts outside and in from the internet follow the same idea: declared, approved, and closed in all other cases.

About once a minute chorister compares what is open in the cluster with what is declared, and notes each difference. You can do the same with `chorister admin access`.

## Audit log and evidence

chorister writes down who did what: each edit, each approval, each promotion, each link that opens or closes. That is the **audit log**. Each entry has a checksum over the one before it, so that a missing or changed entry shows.

What makes something open or go into production waits until the entry is stored. Closing never waits.

The **evidence** is what you give an auditor: one file with a page to read and what is behind it. It says who may reach what, who approved it, what was wrong and from when to when. It can be checked without the cluster. It says what is known, and names what isn't.

## Who does what

chorister does little by itself. It turns what you declare into objects for programs that others make, and watches whether it stays that way.

| | Does |
|---|---|
| **Kubernetes** | Starts and restarts the programs, keeps people out where they have no rights, and refuses changes to production by hand |
| **Cilium** | Lets through or blocks each connection between pods, and encrypts what goes from machine to machine. Without Cilium the walls would only be on paper |
| **StackGres** | Runs the PostgreSQL databases, and their backups |
| **Loki** | Stores the audit log. chorister starts it itself |
| **Trivy** | Looks for known holes in images. It is part of chorister |
| **chorister** | Decides what these are told, asks for approvals, notes what happens, compares, and collects the evidence |

You install Cilium and StackGres yourself. `chorister admin cluster requirements` says what is missing and what that means. StackGres is only needed for databases.

## What it can't do

- Inside a domain everything reaches everything.
- The machine a pod runs on always reaches it, and so do pods that use the network of that machine.
- chorister knows names, not people. If one person has two accounts, they can approve their own work.
- An administrator of the cluster can switch chorister's rules off. chorister notices, and the evidence says from when to when.

[STATUS.md](../STATUS.md#known-gaps-deliberate-tracked) has the complete list of what is missing.

## The words

| Word | Meaning | Kind of object |
|---|---|---|
| Application | What you run as a whole, with its rules | `ChoApplication` |
| Domain | A part of the business within an application, with a wall around it | `domains` in the `ChoApplication` |
| Component | Something that runs or keeps data in a domain | The six kinds above |
| Sandbox | A closed, empty room for one person to try things | `ChoSandbox` |
| Production | The namespace of a domain, which only promotions change | |
| Promotion | A request to bring a sandbox into production | `ChoPromotionRequest` |
| Approval | The yes of a second person | In the request |
| Link | A way from one domain to something in another one | In the `ChoApplication` |
| `supplies` | "We offer this to other domains": what may be called | In the `ChoApplication` |
| `consumes` | "We use this of another domain": who calls | In the `ChoApplication` |
| Opening | Something in an application that waits for an approval, such as a new link | `ChoOpeningRequest`, made by chorister |
| Membership | What a person may do in a domain, as developer or approver for example | `ChoDomainMembership` |
| Archived | Taken out of production, but kept with its data for a while | |
| Isolated | A domain that an administrator has cut off in an emergency | |
| Audit log | The record of who did what | In Loki |
| Evidence | The file for the auditor | |
| Controller | The part of chorister that runs in the cluster and does all this | |
| Settings of the cluster | What holds for all applications, such as where backups go | `ChoCluster` |
