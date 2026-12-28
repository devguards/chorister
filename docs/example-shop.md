# The shop in the guides

All how-to guides go on with the same small shop, the one from [Getting started](getting-started.md). If you have just made it there, keep it, read [Who types what](#who-types-what), and take any guide. If you haven't, [make it](#make-the-shop) in a few minutes.

## What is in it

The application is called `shop`. Two domains are in production, and one link between them is open:

| Domain | Program | What it does | Dana's sandbox |
|---|---|---|---|
| `payments` | `payments-api` | Answers "hello" on port 8080 | `dana` |
| `web` | `page` | Asks `payments-api` every three seconds, and prints the answer | `dana-web` |

Some guides add another domain, and have the commands for it.

## Who types what

In real life these are different people at different computers. The guides say before each block who types it:

| | Who that is | Their name in Kubernetes |
|---|---|---|
| **As the administrator** | Runs the cluster, and decides which domains there are and who works in them | the one from your own `kubectl` |
| **As Dana** | Develops, and asks for promotions. Role `developer` | `dana@example.com` |
| **As Olga** | Looks, and approves. Role `org-admin` | `olga@example.com` |

It matters: nobody can approve what they asked for themselves. If you type `promote` and `approve` as the same person, chorister refuses the second one.

**On your own computer you play all three.** Step 3 of Getting started made the files `dana.kubeconfig` and `olga.kubeconfig`. Open one terminal for each person, in the directory with these files. In the one for Dana, begin with this. As Dana:

```bash
export KUBECONFIG=$PWD/dana.kubeconfig
```

In Olga's, do the same with `olga.kubeconfig`. Everything that you type there is then done by that person. In the terminal of the administrator, leave it as it was. For a single command, `--kubeconfig dana.kubeconfig` does the same, for `chorister` and for `kubectl`.

## Make the shop

You need a cluster with chorister, and two people with their files: steps [1](getting-started.md#1-build-it), [2](getting-started.md#2-install-it) and [3](getting-started.md#3-two-people) of Getting started. The steps after them explain what happens here.

**1.** As the administrator:

```bash
chorister admin app create shop --owners platform@example.com --domains payments,web
chorister admin member add --app shop --domain payments --identity dana@example.com --role developer
chorister admin member add --app shop --domain web --identity dana@example.com --role developer
chorister admin member add --app shop --domain payments --identity olga@example.com --role org-admin
chorister sandbox create --app shop --domain payments --name dana --owner dana@example.com
chorister sandbox create --app shop --domain web --name dana-web --owner dana@example.com
chorister wait --for Ready --type sandbox --name dana
chorister wait --for Ready --type sandbox --name dana-web
# until Dana may work in them, usually a few seconds
for sandbox in shop-payments-sandbox-dana shop-web-sandbox-dana-web; do
  for i in {1..60}; do kubectl auth can-i create chocomputes.chorister.dev -n $sandbox --as dana@example.com > /dev/null 2>&1 && break; sleep 1; done
done
kubectl patch choapplication shop -n cho-system --type=merge -p '{"spec": {"domains": [
  {"name": "payments", "sensitivity": "internal", "supplies": {"services": ["payments-api"], "port": 8080}},
  {"name": "web", "sensitivity": "internal", "consumes": [{"domain": "payments", "services": ["payments-api"], "port": 8080}]}]}}'
```

**2.** Olga approves the link between the two. This comes before Dana asks for anything: a request that waits while a link of its domain opens is no longer good. As Olga, with the name from the list:

```bash
chorister requests --app shop
chorister approve shop-opens-68c6550855 --confirm
```

**3.** As Dana:

```bash
cat > payments.yaml <<EOF
apiVersion: chorister.dev/v1alpha1
kind: ChoCompute
metadata:
  name: payments-api
spec:
  image: hashicorp/http-echo:1.0
  args: ["-listen=:8080", "-text=hello"]
  port: 8080
EOF
cat > page.yaml <<EOF
apiVersion: chorister.dev/v1alpha1
kind: ChoCompute
metadata:
  name: page
spec:
  image: busybox:1.36
  runAsUser: 1000
  command: [sh, -c]
  args: ["trap exit TERM; while true; do wget -q -O - -T 3 http://payments-api.shop-payments.svc.cluster.local:8080 2> /dev/null || echo no answer; sleep 3; done"]
EOF
chorister apply --app shop --domain payments --sandbox dana --file payments.yaml
chorister apply --app shop --domain web --sandbox dana-web --file page.yaml
chorister wait --for Ready --type compute --name payments-api --namespace shop-payments-sandbox-dana
chorister wait --for Ready --type compute --name page --namespace shop-web-sandbox-dana-web
chorister promote --app shop --domain payments --sandbox dana
chorister promote --app shop --domain web --sandbox dana-web
```

**4.** Two promotions wait now. As Olga, look at them:

```bash
chorister requests --app shop
```

Then approve both, with the names from your list. `--confirm` means that you have seen what it does. As Olga:

```bash
chorister approve shop-payments-5ndsp --confirm
chorister approve shop-web-x7k2p --confirm
```

**5.** As soon as both programs run, `page` gets its answer. That takes up to a minute. Until then the command says `NotFound` or shows `no answer`. As the administrator:

```bash
kubectl logs -n shop-web deployment/page --tail 2
```

```
hello
hello
```

## Take it away

`chorister admin app delete shop --confirm`, as the administrator, deletes the shop with everything in it.
