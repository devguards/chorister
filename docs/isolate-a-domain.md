# Cut off a domain in an emergency

**When you need it:** you think that somebody broke into a program, or a domain does damage. You want to stop it from reaching anything, now, and look into it afterwards.

This closes all ways in and out of one domain in production, also those that are declared and approved. It needs no second person. The programs go on running, so you can still look at them.

## Before you begin

You are an administrator: only they may change the ChoApplication. The example is the domain `payments` of the shop from [Getting started](getting-started.md). To try it out there, [make the shop](example-shop.md#make-the-shop) if you don't have it. The administrator types everything on this page.

Know what it means for others: whoever uses the domain gets no answer. And **a database in the domain stops** within about 30 seconds, also for the domain's own programs. It keeps its data.

## Steps

As the administrator:

```bash
chorister admin isolate --app shop --domain payments
```

It waits until the network is closed, and says:

```
Domain payments in application shop is isolated.
Closed: all traffic between it and other domains, links, the internet and DNS. Promotions are blocked.
Still possible: traffic between its own pods, and from the node a pod runs on. Its sandboxes are not affected.
```

Connections that were open are cut as well. This works while the audit log is down, too.

## How you see that it worked

As the administrator:

```bash
chorister admin access --app shop
```

The ways of the domain are `declared-but-closed`, and the reason is that it is isolated.

## If it doesn't work

- **`ITS NETWORK MAY STILL BE OPEN`:** chorister couldn't close it in time and goes on trying. Look whether it runs: `kubectl get pods -n cho-system`.
- **`is NOT isolated, because chorister didn't answer`:** close the network by hand, as "Break-glass" in [Security and compliance](../SECURITY_COMPLIANCE.md) says.

## What stays open

- **Inside the domain** everything still reaches everything.
- **The machine** that a pod runs on still reaches it, and so do pods that use the network of that machine.
- **Sandboxes** of the domain. They are separate, and never reach production.
- **People** keep their access. If it is about a person, [remove them](people.md#remove-somebody).

## Look into it

Logs are still there: `kubectl logs -n shop-payments deployment/payments-api`. A shell in a production pod is refused; "Break-glass" says how an administrator gets one all the same. `chorister admin audit --domain payments --since 7d` shows what changed there and who did it. From your own computer it needs [a way to the log](prepare-for-an-audit.md#4-collect-the-evidence).

## End it

You can't promote a repaired version while the domain is isolated, because promotions are blocked. So prepare it in a sandbox. If the broken program mustn't get out again, first take its links and its hosts out of the ChoApplication: closing needs nobody, and opening them again later takes an approval. Then, as the administrator:

```bash
chorister admin unisolate --app shop --domain payments
```

The ways that are declared and approved open again as soon as the audit log has it. Databases come back with their data. Other domains that use one of them get a new login, which takes up to two minutes.

An auditor will ask about this later. When it was isolated, by whom, and when that ended is in the [evidence](evidence.md).
