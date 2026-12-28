# Examples

A small bookshop, with one file for each kind that people write. The comments in the files say what the fields do. You need a cluster with chorister, as in
[Getting started](../../docs/getting-started.md), and [StackGres](https://stackgres.io) for the database: `chorister admin cluster requirements` says whether it is there, and
how to install it. The rest needs nothing more. Run this in the repository, as an administrator of the cluster.

**1. The application**, who works on it, and a sandbox for Dana. The application comes first without its links, then Olga's membership, and then the links. In another
order Olga's approval wouldn't count: you wrote the links, so you can't choose afterwards who approves them.

```bash
chorister admin app create bookshop --owners platform@example.com --domains orders,web
kubectl apply -f config/samples/chorister_v1alpha1_chodomainmembership.yaml
kubectl apply -k config/samples
chorister wait --for Ready --type sandbox --name dana
```

kubectl prints `waits for approval`: in production, the link from `web` to `orders` and the way out to `api.stripe.com` open only after somebody else has approved them, see
[docs/approve-a-link.md](../../docs/approve-a-link.md). In a sandbox the way out is open at once. It also warns that `last-applied-configuration` is missing, because
chorister made the application. That does no harm.

**2. What runs in the sandbox**: a program with a database, a queue, a cache and a way out to one host. chorister has just made the namespace for them, so this can't be
part of the first step.

```bash
kubectl apply -f config/samples/sandbox
chorister wait --for Ready --type compute --name api --namespace bookshop-orders-sandbox-dana
```

Without StackGres the program starts too, but nothing answers at the address in `DATABASE_URL`, and the ChoDatabase says so: `Ready` is `False`.

**3. Into production.** First Olga approves what waits since step 1: `chorister requests --app bookshop` has its name, and `chorister approve NAME --confirm` approves it.
The [Getting started](../../docs/getting-started.md) shows how two people get their logins. Until then every promotion fails that brings the way out along.

A promotion is asked for in one's own name, so this one has to come from Dana. As an administrator you can send it like this:

```bash
kubectl create --as dana@example.com -f config/samples/promotion
```

Usually Dana runs `chorister promote --app bookshop --domain orders --sandbox dana`. Then Olga approves with `chorister approve`, and nobody else can.

**The settings for the cluster** aren't part of the bookshop. `chorister setup` has made them, and this changes how long metrics and logs stay:

```bash
kubectl apply -f config/samples/cluster
```

**Take it away again**, with everything in it: `chorister admin app delete bookshop --confirm`. If the database is in production, chorister refuses that until there is a
last backup. Without a bucket for backups there can't be one, so give the data up first, as the refusal says.

chorister itself makes the kinds that have no example here: `ChoOpeningRequest` when a link waits for approval, and `ChoVulnerabilityReport` when it has scanned images.
