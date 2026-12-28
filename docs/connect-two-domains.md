# Connect two domains

**When you need it:** a program in one domain has to call a program in another one. Between domains everything is closed until both sides declare the link and somebody else approves it.

For a database of another domain, see [Give another domain access to a database](share-a-database.md). For something outside the cluster, see [Let a program call an outside API](call-an-outside-api.md).

## Before you begin

- You are an administrator: only they may change the ChoApplication.
- Somebody else can approve it, usually an `org-admin`. Their membership has to be there **before** you write the link. Whoever writes a link can't choose afterwards who approves it. [Add people](people.md) says how.
- You know who calls whom. Whoever makes the call *consumes*, the other one *supplies*. [This picture](domains.md#how-two-domains-agree-on-a-link) shows it.

**The example** goes on with the shop from [Getting started](getting-started.md). If you don't have it, [make it](example-shop.md#make-the-shop). That page also says [how to type something as Dana or as Olga](example-shop.md#who-types-what). In the shop, `web` may already ask `payments-api`. Now a new domain `orders` with the program `orders-api` has to ask it, too.

## The new domain

With an application of your own, you have both domains already: go to [Steps](#steps).

As the administrator, add the domain, let Dana work in it, and make a sandbox:

```bash
kubectl patch choapplication shop -n cho-system --type=json -p '[{"op": "add", "path": "/spec/domains/-", "value": {"name": "orders", "sensitivity": "internal"}}]'
kubectl wait --for=jsonpath='{.status.domainNamespaces.orders}' choapplication/shop -n cho-system --timeout=1m
chorister admin member add --app shop --domain orders --identity dana@example.com --role developer
chorister sandbox create --app shop --domain orders --name dana-orders --owner dana@example.com
chorister wait --for Ready --type sandbox --name dana-orders
# until Dana may work in it, usually a few seconds
for i in {1..60}; do kubectl auth can-i create chocomputes.chorister.dev -n shop-orders-sandbox-dana-orders --as dana@example.com > /dev/null 2>&1 && break; sleep 1; done
```

As Dana, write a program that asks `payments-api` every three seconds, and ask for its promotion:

```bash
cat > orders.yaml <<EOF
apiVersion: chorister.dev/v1alpha1
kind: ChoCompute
metadata:
  name: orders-api
spec:
  image: busybox:1.36
  runAsUser: 1000
  command: [sh, -c]
  args: ["trap exit TERM; while true; do wget -q -O - -T 3 http://payments-api.shop-payments.svc.cluster.local:8080 2> /dev/null || echo no answer; sleep 3; done"]
EOF
chorister apply --app shop --domain orders --sandbox dana-orders --file orders.yaml
chorister promote --app shop --domain orders --sandbox dana-orders
```

Olga [approves it](promote-and-undo.md#steps). In production, `kubectl logs -n shop-orders deployment/orders-api --tail 2` then shows `no answer`: the way is closed.

## Steps

**1. Declare both sides.** As the administrator, open the application:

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

**2. Somebody else approves it.** As Olga, find the request, look at it, and approve:

```bash
chorister requests --app shop
chorister approve shop-opens-68c6550855
chorister approve shop-opens-68c6550855 --confirm
```

The name of your request has another number. The first `approve` only shows what would open, and ends with `nothing is approved yet`. [Who approves a link](approve-a-link.md) has the details.

**3. Call it.** In production, the address is the name of the program, then the namespace: `http://payments-api.shop-payments.svc.cluster.local:8080`. The namespace is called `<application>-<domain>`. `orders-api` does that already.

## How you see that it worked

As the administrator:

```bash
kubectl wait choapplication/shop -n cho-system --for=condition=OpeningsApproved --timeout=1m
sleep 15    # until the way is open
kubectl logs -n shop-orders deployment/orders-api --tail 2
chorister admin access --app shop
```

The program gets its answer, and the last command has a line with `declared-and-open` from `shop-orders/orders-api` to `shop-payments/payments-api`.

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
