# Give a program a key or a password

**When you need it:** a program needs something that nobody else may see, such as the key for an outside API or the password of a mail server.

For the login of a database, a queue or a cache in chorister you need none of this. chorister makes that Secret itself: see [What you write](what-you-write.md#what-runs-in-it).

**How it works:** the key is in a Kubernetes Secret, and the program names that Secret. **A promotion brings only the name into production, never the key.** So you make the Secret twice: once in the sandbox, with a key for testing, and once in production, with the real one.

| | In a sandbox | In production |
|---|---|---|
| Who makes the Secret | The developer whose sandbox it is | Only an administrator of the cluster |
| Who can read it | Whoever works in that sandbox | Only an administrator. And the programs of the domain that name it |

## Before you begin

- **The example** is `payments-api` of the shop from [Getting started](getting-started.md). If you don't have it, [make it](example-shop.md#make-the-shop). That page also says [how to type something as Dana or as Olga](example-shop.md#who-types-what).
- **Choose a name for the Secret** that doesn't begin with the name of the domain and a hyphen, so not `payments-stripe`. Those names are kept for databases, and chorister refuses them. Put a number or a date at the end, such as `stripe-1`. That helps when the key changes.
- Never write a key into the file of a program, as an ordinary variable or in a command. The approvers see that file. chorister hides what looks like a secret, but it can't know that the value of an ordinary variable is one: `chorister get` shows it too.

## Steps

**1. Make the Secret in the sandbox, with a key for testing.** As Dana:

```bash
printf %s "not-a-real-key" > stripe-key.txt
kubectl create secret generic stripe-1 -n shop-payments-sandbox-dana --from-file=key=stripe-key.txt
```

The key is in a file and not in the command, because your terminal keeps what you type. Delete the file afterwards.

**2. Name it in the program**, under `env`. Dana writes this to `payments.yaml`:

```yaml
apiVersion: chorister.dev/v1alpha1
kind: ChoCompute
metadata:
  name: payments-api
spec:
  image: hashicorp/http-echo:1.0
  args: ["-listen=:8080", "-text=hello"]
  port: 8080
  env:
  - name: STRIPE_KEY                 # what your program reads
    valueFrom:
      secretKeyRef: {name: stripe-1, key: key}
```

A variable is the only way. A Secret can't be given to a program as a file.

As Dana:

```bash
chorister apply --app shop --domain payments --sandbox dana --file payments.yaml
chorister wait --for Ready --type compute --name payments-api --namespace shop-payments-sandbox-dana
```

**3. Make the Secret in production, before the promotion is approved.** It has the same name and the same `key`, and the real value. As the administrator:

```bash
kubectl create secret generic stripe-1 -n shop-payments --from-file=key=stripe-key.txt
```

Without it the new version can't start there. The one before goes on running, and the promotion waits. For a `cronjob` it doesn't wait: only the runs don't start until the Secret is there. If the Secret comes within ten minutes, it goes on by itself. Otherwise it ends as `Failed`. If the Secret or its key wasn't there when somebody asked for the promotion, `promote` says so, and Olga reads it before the approval. It is a warning: the promotion can be approved all the same.

**4. [Promote it](promote-and-undo.md).** As Dana:

```bash
chorister promote --app shop --domain payments --sandbox dana
```

It lists the name of the Secret and the name of the key in it, and not what is in there:

```
  changes ChoCompute/payments-api
    env[STRIPE_KEY].valueFrom.secretKeyRef.key: not set -> "key"
    env[STRIPE_KEY].valueFrom.secretKeyRef.name: not set -> "stripe-1"
```

Olga sees the same before the approval.

## How you see that it worked

As the administrator:

```bash
kubectl get pods -n shop-payments
kubectl get chocompute payments-api -n shop-payments -o jsonpath='{.spec.env}'
```

The pod is `Running`, and the second command shows which Secret it uses.

## If it doesn't work

| What you see | What to do |
|---|---|
| The pod has `CreateContainerConfigError` | The Secret isn't there, or has no `key` of that name. `kubectl describe pod` says which |
| `names that start with payments- are kept for those` | Choose another name for the Secret |
| `SecretRefused` in the ChoCompute | It belongs to a database or to chorister, or is the token of a service account. Use a Secret of your own |
| The program still has the old key | It reads the key only when it starts. See below |

## Change the key

Make a new Secret, `stripe-2`, in the sandbox and in production. Name it in `payments.yaml` and promote that. The promotion starts the program again with the new key, and who asked and who approved is on record. When it is `Completed`, delete `stripe-1` in both.

You could also change what is in `stripe-1`. Then nobody has to approve, but the program goes on with the old key until its pods start again. `kubectl rollout restart` is refused in production. An administrator can delete the pods, and Kubernetes starts new ones.

## What isn't on record

An auditor may ask about this, so know it before:

- **chorister doesn't write down who made, changed or read a Secret of your own.** The audit log and the evidence have its name, as part of the program, from the promotion on. For more, turn on the audit log of the Kubernetes API server.
- **It doesn't notice when the key changes**, and doesn't start the program again.
- **It doesn't compare the two Secrets.** If production has the key for testing, nothing says so.
- **Every program of the domain may name the Secret**, if a promotion with it is approved. A key that only one team may use needs a domain of its own.
- Kubernetes keeps Secrets unencrypted in its own database, unless somebody [turned encryption on for them](https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/). chorister doesn't check that.
