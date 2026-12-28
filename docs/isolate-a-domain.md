# Cut off a domain in an emergency

**When you need it:** you think that somebody broke into a program, or a domain does damage. You want to stop it from reaching anything, now, and look into it afterwards.

This closes all ways in and out of one domain in production, also those that are declared and approved. It needs no second person. The programs go on running, so you can still look at them.

## Before you begin

You are an administrator: only they may change the ChoApplication. The example is the domain `payments` of the shop from [Getting started](getting-started.md). To try it out there, [make the shop](example-shop.md#make-the-shop) if you don't have it. The administrator types everything on this page.

Know what it means for others: whoever uses the domain gets no answer. And **a database in the domain stops** within about 30 seconds, also for the domain's own programs. It keeps its data. Its Ready says why it stopped, and it starts again after the isolation. While it is stopped it gets no backup, so a domain that you take out of the application stays until you end its isolation.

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

If the domain has databases, a line below names those that stop.

If the domain was isolated before, the command says so and changes nothing. It needs no chorister for that.

Connections that were open are cut as well. This works while the audit log is down, too.

## How you see that it worked

As the administrator:

```bash
chorister admin access --app shop
```

The ways of the domain are `declared-but-closed`, and the reason is that it is isolated.

## If it doesn't work

- **`ITS NETWORK MAY STILL BE OPEN`:** chorister couldn't close it in time and goes on trying. Look whether it runs: `kubectl get pods -n cho-system`.
- **`is NOT isolated, because chorister didn't answer`**, or after 15 seconds `is NOT isolated yet`: go on [without chorister](#if-chorister-doesnt-answer). You don't have to wait until `isolate` gives up, which takes a minute.

## If chorister doesn't answer

`isolate` needs chorister. If that is down, or you don't trust it any more, close the domain with a network policy of your own. It works as long as Kubernetes and Cilium do.

**1. Take the rule away that lets nobody but chorister write network policies.** As the administrator:

```bash
kubectl delete validatingadmissionpolicybinding chorister-network-policies
sleep 5    # until Kubernetes has noticed
```

**2. Close the domain.** The namespace is `<application>-<domain>`. As the administrator:

```bash
kubectl create -f - <<EOF
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: emergency, namespace: shop-payments}
spec:
  endpointSelector: {}
  ingressDeny: [{fromEntities: [world, cluster]}]
  egressDeny: [{toEntities: [world, cluster]}]
EOF
```

What is denied here counts more than all that chorister allows, so it holds also when chorister comes back. It closes more than `isolate` does: the programs of the domain can't reach each other either. chorister hasn't noted this as an isolation, so promotions aren't blocked.

**3. See that it is closed.** Something that uses the domain gets no answer any more. In the shop, as the administrator:

```bash
kubectl logs -n shop-web deployment/page --tail 2
```

It says `no answer`.

**4. When chorister runs again, undo it in this order.** First isolate the domain properly, so that it stays closed in between. Then take your policy away, and put the rule back, with the image that you installed chorister with. As the administrator:

```bash
chorister admin isolate --app shop --domain payments
kubectl delete ciliumnetworkpolicy emergency -n shop-payments
chorister setup --image chorister:dev
```

From here on it is an isolation like any other, and [ends like one](#end-it). While the rule was away, everybody who may write network policies could do so in production. chorister puts that on record when it runs again, and an auditor will ask about it: write down who did it, when and why.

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
