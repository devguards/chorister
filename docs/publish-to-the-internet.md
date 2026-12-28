# Publish a path to the internet

**When you need it:** somebody outside the cluster has to reach a program, for example a service that calls you back when a payment went through.

**Read this first, because much is missing.** This is enough to try it, and for callers whose signature the program checks itself. It isn't enough for a public web site.

- **Everybody reaches the path.** chorister can't check a login yet. A path without `auth: none` stays closed, and one that asks for a login has to name it (`auth.jwt`).
- It is **HTTP**, not HTTPS. What goes through can be read on the way.
- The host is `<application>-<domain>.chorister.internal`, a name that nobody can look up. Something in front of the cluster has to send it.
- A path counts exactly as written. No wildcards.
- A path belongs to one program. If two ChoNetworks of a domain declare the same one, and one of them opens it, chorister refuses the second in the sandbox, and the promotion. To move a path, take it out of the first, apply that, and then add it to the other. If the old ChoNetwork goes with the promotion, because you gave your program a new name for example, and all its paths and outside hosts go over, the old program answers until the new one runs. Then the path goes over, and for a moment nobody answers there. If the old ChoNetwork stays and only loses the path, or if anything that it opened closes, the path changes at once, and nobody answers there until the new program runs.
- Only production. Nothing in a sandbox can be reached from the internet.
- Nothing comes into a domain with `sensitivity: restricted`.

## Before you begin

- Cilium with its Gateway API turned on. `chorister admin cluster requirements` says whether it is there.
- **Something that gives an address to a Service of the type LoadBalancer.** In a cloud that is there. In Kind it isn't. Without an address nobody gets in, and the promotion ends as `Failed` after ten minutes.
- You are an administrator, and somebody else can approve.
- Give the program that everybody reaches **a domain of its own**. If somebody breaks into it, they are not next to your payments.

**The example** goes on with the shop from [Getting started](getting-started.md). If you don't have it, [make it](example-shop.md#make-the-shop). That page also says [how to type something as Dana or as Olga](example-shop.md#who-types-what). The new program is called `hook`, and gets the domain `callbacks`. As the administrator:

```bash
kubectl patch choapplication shop -n cho-system --type=json -p '[{"op": "add", "path": "/spec/domains/-", "value": {"name": "callbacks", "sensitivity": "internal"}}]'
kubectl wait --for=jsonpath='{.status.domainNamespaces.callbacks}' choapplication/shop -n cho-system --timeout=1m
chorister admin member add --app shop --domain callbacks --identity dana@example.com --role developer
chorister sandbox create --app shop --domain callbacks --name dana-callbacks --owner dana@example.com
chorister wait --for Ready --type sandbox --name dana-callbacks
# until Dana may work in it, usually a few seconds
for i in {1..60}; do kubectl auth can-i create chocomputes.chorister.dev -n shop-callbacks-sandbox-dana-callbacks --as dana@example.com > /dev/null 2>&1 && break; sleep 1; done
```

## Steps

**1. Allow paths without a login in the application.** As the administrator, open it with `kubectl edit choapplication shop -n cho-system` and add:

```yaml
policy:
  network:
    ingress:
      allowAnonymousRoutes: true
```

Leave the rest of `policy` as it is. [Somebody else has to approve it](approve-a-link.md#step-by-step).

**2. Write the program, and name the path.** The ChoNetwork has to have **the same name as the program**, here `hook`. Its `port` is the `port` of the program, or the promotion is refused. Dana writes both to `hook.yaml`:

```yaml
apiVersion: chorister.dev/v1alpha1
kind: ChoCompute
metadata:
  name: hook
spec:
  image: hashicorp/http-echo:1.0
  args: ["-listen=:8080", "-text=thank you"]
  port: 8080
---
apiVersion: chorister.dev/v1alpha1
kind: ChoNetwork
metadata:
  name: hook
spec:
  ingress:
    from: internet
    port: 8080
    routes:
    - {path: /paid, auth: none}    # open to everybody
```

Every path that isn't listed stays closed. If the program also [calls something outside](call-an-outside-api.md), `egress` can stand in the same ChoNetwork.

**3. Put it into the sandbox and [promote it](promote-and-undo.md).** As Dana:

```bash
chorister apply --app shop --domain callbacks --sandbox dana-callbacks --file hook.yaml
chorister promote --app shop --domain callbacks --sandbox dana-callbacks
```

Olga approves the promotion. It is `Completed` as soon as the program runs and the gateway has an address.

## How you see that it worked

As the administrator:

```bash
kubectl get gateway -n shop-callbacks
address=$(kubectl get gateway chorister-internet-gateway -n shop-callbacks -o jsonpath='{.status.addresses[0].value}')
curl -H "Host: shop-callbacks.chorister.internal" http://$address/paid
```

`curl` shows what the program answers, here `thank you`. With a path that you didn't list, the answer is 404, and the program doesn't notice. If your own computer can't reach the address, try it from a machine of the cluster.

`chorister admin access --app shop` has a line for the path. It also has one for the sandbox, with `declared-and-open`, although nobody outside gets there: a sandbox has no gateway.

## If it doesn't work

As the administrator:

```bash
kubectl describe chonetwork hook -n shop-callbacks
```

`Ready` says why:

| What you see | What to do |
|---|---|
| `WaitingForGateway`, `Gateway waiting for address` | Nothing in the cluster gives addresses to a Service of the type LoadBalancer. Repair that. If the promotion has `Failed` by then, ask again |
| `WaitingForGateway`, with something else | The message says what: Cilium's Gateway API may be off, or the gateway didn't accept the path |
| `NotApproved` | Step 1 waits for somebody: `chorister requests --app shop` |
| `ValidationFailed` | The message says what doesn't fit |
| `WrongPort` | `ingress.port` isn't the `port` of the ChoCompute with the same name, so nothing answers. Correct it in the sandbox and promote again |
| `PathTaken` | Another ChoNetwork in this domain has the same path, and the message names it. Only that one decides whether the path is open. Take it out of one of them. While both have it, it can go over to the older one when the domain was isolated for a time |
| `PathsStayClosed` | The rest is open. The paths that it names stay closed, because they ask for a login or have a wildcard. The approvers were warned of them, and the promotion doesn't wait for them |

## To close it

Take `allowAnonymousRoutes` out of the application. That closes all such paths within seconds, without an approval and without a promotion.

Then take the ChoNetwork out of the sandbox as well. While it is there, every promotion of this domain fails, because it asks for a path that the application doesn't allow.
