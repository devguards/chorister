# Connect two domains

**When you need it:** a program in one domain has to call a program in another one. Between domains everything is closed until both sides declare the link and somebody else approves it.

For a database of another domain, see [Give another domain access to a database](share-a-database.md). For something outside the cluster, see [Let a program call an outside API](call-an-outside-api.md).

## Before you begin

- You are an administrator: you may change the ChoApplication.
- Somebody else can approve it, usually an `org-admin`. Their membership has to be there **before** you write the link. Whoever writes a link can't choose afterwards who approves it. [Add people](people.md) says how.
- You know who calls whom. Whoever makes the call *consumes*, the other one *supplies*. [This picture](domains.md#how-two-domains-agree-on-a-link) shows it.

The example is the shop from [What a domain is](domains.md): `orders-api` in the domain `orders` has to ask `payments-api` in the domain `payments`.

## Steps

**1. Declare both sides.** Open the application:

```bash
kubectl edit choapplication shop -n cho-system
```

Add `supplies` to the domain that is called, and `consumes` to the one that calls. If you keep the application in a file, change it there and use `kubectl apply`.

```yaml
domains:
- name: payments
  supplies:
    services: [payments-api]   # the name of the ChoCompute
    port: 8080                 # its port
- name: orders
  consumes:
  - domain: payments
    services: [payments-api]
    port: 8080
    computes: [orders-api]     # only this program. Without it, all of orders gets in
```

The other domains of the application stay in the list. A domain that you leave out is taken out, and its namespace is deleted.

Kubernetes saves it and prints lines that begin with `Warning: waits for approval:`. They say what would open.

**2. Somebody else approves it.** They find the request, look at it, and approve:

```bash
chorister requests --app shop
chorister approve shop-opens-68c6550855
chorister approve shop-opens-68c6550855 --confirm
```

The name of your request has another number. The first `approve` only shows what would open, and ends with `nothing is approved yet`. [Who approves a link](approve-a-link.md) has the details.

**3. Call it.** In production, the address is the name of the program, then the namespace: `http://payments-api.shop-payments.svc.cluster.local:8080`. The namespace is called `<application>-<domain>`.

## How you see that it worked

```bash
kubectl wait choapplication/shop -n cho-system --for=condition=OpeningsApproved --timeout=1m
chorister admin access --app shop
```

The second command has a line with `declared-and-open` from `shop-orders/orders-api` to `shop-payments/payments-api`.

## If it doesn't work

| What you see | What to do |
|---|---|
| `"payments" does not declare supplies` | Only one side is there. Add the other one |
| `declared-but-closed` in `admin access` | The output says why, for example that a domain is [isolated](isolate-a-domain.md) |
| It is `declared-and-open`, but nobody answers | The program isn't in production yet, or doesn't run: [promote it](promote-and-undo.md), and look at `chorister status payments --app shop` |
| No line at all | The link still waits for its approval: `chorister requests --app shop` |
| It works in production, but not in a sandbox | That is on purpose. No sandbox reaches another domain. Put a stand-in into the sandbox, and take it out before you promote |
| It connects, but isn't answered as you expect | A domain with `sensitivity: restricted` only takes HTTP from others. Another protocol doesn't get through |
| Kubernetes refuses it because of a cycle | `payments` already consumes `orders`, perhaps over a third domain. [Turn one arrow round](domains.md#common-wrong-turns) |

## To close it again

Take the entry out of `consumes`, and out of `supplies` if nobody else uses it. That counts at once and needs no approval. To open it again does.
