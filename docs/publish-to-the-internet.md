# Publish a path to the internet

**When you need it:** somebody outside the cluster has to reach a program, for example a service that calls you back when a payment went through.

**Read this first, because much is missing.** This is enough to try it, and for callers that check a signature of their own. It isn't enough for a public web site.

- Only paths **without a login** are published. chorister can't check a login yet, so a path that asks for one stays closed. All the same you have to name a login and at least one path that asks for it, or the file is refused.
- **The promotion ends as `Failed`**, ten minutes after everything was copied, because the ChoNetwork never gets `Ready` while nothing checks logins. The path is open all the same. That is so for each later promotion of this domain, too, so give the program that you publish a domain of its own.
- It is **HTTP**, not HTTPS. What goes through can be read on the way.
- The host is `<application>-<domain>.chorister.internal`, a name that nobody can look up. Something in front of the cluster has to send it.
- A path counts exactly as written. No wildcards.
- Only production. Nothing in a sandbox can be reached from the internet.
- Nothing comes into a domain with `sensitivity: restricted`.

## Before you begin

- Cilium with its Gateway API turned on. `chorister admin cluster requirements` says whether it is there.
- Something that gives an address to a Service of the type LoadBalancer. In a cloud that is there.
- You are an administrator, and somebody else can approve.

## Steps

**1. Allow it in the application**: paths without a login, and who may check logins. [Somebody else has to approve it](approve-a-link.md#step-by-step):

```yaml
policy:
  network:
    ingress:
      allowAnonymousRoutes: true
      allowedIdPs:
      - {issuer: "https://login.example.com", jwksUri: "https://login.example.com/keys"}
```

**2. Name the path.** The ChoNetwork has to have **the same name as the program**, here `payments-api`:

```yaml
apiVersion: chorister.dev/v1alpha1
kind: ChoNetwork
metadata:
  name: payments-api
spec:
  ingress:
    from: internet
    port: 8080
    auth:
      jwt: {issuer: "https://login.example.com", jwksUri: "https://login.example.com/keys"}
    routes:
    - {path: /paid, auth: none}    # open
    - {path: /admin}               # asks for a login, so it stays closed
```

Every path that isn't listed stays closed. If the program also [calls something outside](call-an-outside-api.md), `egress` can stand in the same file.

**3. [Promote it](promote-and-undo.md).** `chorister get promotion NAME` says when everything is copied. Then look at the path itself, and don't wait for `Completed`.

## How you see that it worked

```bash
kubectl get gateway -n shop-payments
address=$(kubectl get gateway chorister-internet-gateway -n shop-payments -o jsonpath='{.status.addresses[0].value}')
curl -H "Host: shop-payments.chorister.internal" http://$address/paid
```

`curl` shows what the program answers. The same with a path that you didn't list isn't answered by the program.

## If it doesn't work

`chorister get network payments-api --app shop --domain payments` shows `Ready`. It is always `False` here, with the reason `JWTNotEnforced`. The message says what is open, and what the gateway still waits for, such as an address. Any other reason keeps the path closed: `NotApproved` waits for somebody, and `ValidationFailed` says what doesn't fit.

## To close it

Take `allowAnonymousRoutes` out of the application. That closes all such paths at once, without an approval and without a promotion.
