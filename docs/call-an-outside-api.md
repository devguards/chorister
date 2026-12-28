# Let a program call an outside API

**When you need it:** a program has to ask something outside the cluster, such as `api.stripe.com`. Without this, no program gets out.

Two things have to be there. The *application* says which hosts are allowed at all, and somebody else approves that. The *domain* says which of them it uses.

## Before you begin

- You know the full name and the port of the host. A wildcard such as `*.stripe.com` or an address such as `10.1.2.3` isn't possible.
- It is TCP, as HTTPS and most others are. UDP isn't possible.
- For step 1 you are an administrator, and somebody else can approve. For step 2 a sandbox is enough.
- **The example** is the domain `payments` of the shop from [Getting started](getting-started.md), with Dana's sandbox `dana`. If you don't have it, [make it](example-shop.md#make-the-shop). That page also says [how to type something as Dana or as Olga](example-shop.md#who-types-what).
- If the API wants a key, read [Give a program a key or a password](give-a-program-a-key.md) as well.

## Steps

**1. Allow the host in the application.** As the administrator, open it with `kubectl edit choapplication shop -n cho-system` and add:

```yaml
policy:
  network:
    egress:
      allowlist:
      - {host: api.stripe.com, port: 443}
```

Leave the rest of `policy` as it is. Kubernetes prints `Warning: waits for approval:`. For a sandbox the host counts at once. For production somebody else [approves it](approve-a-link.md#step-by-step).

**2. Say in the domain that you use it.** This is a ChoNetwork, and you keep it next to your programs. It counts for all programs of the domain:

```yaml
apiVersion: chorister.dev/v1alpha1
kind: ChoNetwork
metadata:
  name: outside
spec:
  egress:
    allowlist: [api.stripe.com]
```

Write it to `outside.yaml`, and put it into the sandbox. As Dana:

```bash
chorister apply --app shop --domain payments --sandbox dana --file outside.yaml
```

**3. Try it in the sandbox, then [promote it](promote-and-undo.md).** Until the host is approved, a promotion that brings it along fails with `NetworkNotAllowed`.

## How you see that it worked

As Dana:

```bash
kubectl wait chonetwork/outside -n shop-payments --for=condition=Ready --timeout=1m
```

For the administrator, `chorister admin access --app shop` has a line for the way to the host.

## If it doesn't work

`kubectl describe chonetwork outside -n shop-payments` shows `Ready` with a reason:

| Reason | What to do |
|---|---|
| `NotApproved` | The host waits for somebody: `chorister requests --app shop` |
| `ValidationFailed`, and the message says `is not in the application's approved allowlist` | The application doesn't name this host. Do step 1, and look for a typing error |
| `WaitingForAuditLog` | chorister opens nothing before it has written that down. Wait, and if it stays, look at [the audit log](audit-log.md#where-the-events-go) |

If `Ready` is `True` and the call still fails, look whether the API sends you on to another host. That one needs its own line.

## What it doesn't protect you from

chorister opens the addresses that the name has. Another site at the same address and port, as is common behind a CDN, can be reached too.
