# chorister

chorister runs your application on Kubernetes and puts walls between its parts. A part reaches another one only where you declared it and a second person approved it. Everything that happens is written down, so that you can show an auditor who could reach what, who allowed it, and when.

For example, a shop. Its web pages may ask the orders, and the orders may ask the payments. Nothing else gets through:

```mermaid
flowchart LR
  subgraph shop
    web["<b>web</b><br/>pages, search"]
    orders["<b>orders</b><br/>cart, orders, database"]
    pay["<b>payments</b><br/>cards, refunds, database"]
  end
  world["other programs<br/>in the cluster"]
  web -- "open: declared and approved" --> orders
  orders -- "open: declared and approved" --> pay
  web -. "closed" .-x pay
  world -. "closed" .-x pay
```

Each of the three boxes is a **domain**: a part of the business that belongs together. If somebody breaks into `web`, they don't get straight to the cards. In a plain Kubernetes cluster they could try, because there every program can reach every other one.

## What you get

- **Only what is declared is open**, between domains, between applications, and to and from the internet. chorister compares that with the cluster about once a minute, and so can you.
- **Nobody changes production by hand.** Developers try things in a closed sandbox of their own. From there they ask for a *promotion*, and somebody else sees every change and approves it.
- **A record that shows gaps.** Who did what is in an audit log. If an entry is missing or changed, a check says so.
- **Evidence in one file**: a page that an auditor can read, and what is behind it. It can be checked without your cluster.

You describe programs, databases, queues and caches in a few lines, and chorister sets them up.

## Is it for you?

**Yes, if** several people run something on Kubernetes that handles money, health or personal data, and somebody will ask you to prove who can reach it and who changed it.

**No, if**

- you work alone. Every change to production takes a second person.
- you can't choose the network of your cluster. It has to be [Cilium](https://cilium.io/), with Kubernetes 1.33 or later.
- you want something that others run in production already.

## How far it is

chorister is early. Nobody runs production with it so far, and nobody publishes an image yet: you build it yourself. It makes nobody compliant, it collects what an auditor asks for. [What it can't do](docs/limits.md) says what is missing and what it doesn't protect you from. Read that before you rely on it.

## Where to go

| | |
|---|---|
| **[Getting started](docs/getting-started.md)** | See it work on your own computer: a request that is blocked, a second person who approves, and the same request that gets through |
| **[How-to guides](docs/README.md#how-to)** | Bring a change into production, connect two domains, add people, cut off a domain in an emergency, prepare for an audit |
| **[Understand it](docs/README.md#understand-it)** | [What a domain is, and where to draw the line](docs/domains.md), and [how the rest works](docs/how-it-works.md) |
| **[Look something up](docs/README.md#look-something-up)** | [All commands](docs/reference/commands.md), [all fields](docs/reference/fields.md), what each level of strictness changes, and examples of every kind |

## For contributors

`make help` lists what you can build and test, and [AGENTS.md](AGENTS.md) has the rules for changes. [STATUS.md](STATUS.md) says exactly what works and what was tried, and [CHECKLIST.md](CHECKLIST.md) what comes next. The other documents about the inside are [in the index](docs/README.md#for-contributors).

## License

Apache License 2.0, see [LICENSE](LICENSE).
