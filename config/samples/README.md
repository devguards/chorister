# Examples

A small bookshop, with one file for each kind that people write. The comments in the files say what the fields do. You need a cluster with chorister, as in
[Quick start](../../README.md#quick-start), and [StackGres](https://stackgres.io) for the database. Run this in the repository, as an administrator of the cluster.

**1. The application**, who works on it, and a sandbox for Dana. kubectl prints `waits for approval`: in production, the link from
`web` to `orders` and the way out to `api.stripe.com` open only after somebody else has approved them, see [docs/approve-a-link.md](../../docs/approve-a-link.md).
In a sandbox the way out is open at once.

```bash
kubectl apply -k config/samples
chorister wait --for Ready --type sandbox --name dana
```

**2. What runs in the sandbox**: a program with a database, a queue, a cache and a way out to one host. chorister has just made the namespace for them, so this can't be
part of the first step.

```bash
kubectl apply -f config/samples/sandbox
chorister wait --for Ready --type compute --name api --namespace bookshop-orders-sandbox-dana
```

Without StackGres there is no login for the database, and the program waits for it. Take `DATABASE_URL` out of
[the program](sandbox/chorister_v1alpha1_chocompute.yaml) then.

**3. Into production.** A promotion is asked for in one's own name, so this one has to come from Dana. As an administrator you can send it like this:

```bash
kubectl create --as dana@example.com -f config/samples/promotion
```

Usually Dana runs `chorister promote --app bookshop --domain orders --sandbox dana`. Then Olga approves with `chorister approve`, and nobody else can: the
[Quick start](../../README.md#quick-start) shows how two people get their logins.

**The settings for the cluster** aren't part of the bookshop. `chorister setup` has made them, and this changes how long metrics and logs stay:

```bash
kubectl apply -f config/samples/cluster
```

**Take it away again**, with everything in it: `chorister admin app delete bookshop --confirm`

chorister itself makes the kinds that have no example here: `ChoOpeningRequest` when a link waits for approval, and `ChoVulnerabilityReport` when it has scanned images.
