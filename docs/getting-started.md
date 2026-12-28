# Getting started

In about half an hour you build a small shop on your own computer. You watch one program fail to reach another, open the way between them with somebody else's approval, and watch it get through. At the end you hold the file that an auditor would get.

You need to know what a container and a Kubernetes pod are, and have used `kubectl`. Everything else is explained on the way.

## The idea

A shop has a part that shows web pages and a part that takes payments. Different people look after them, and a hole in the web pages shouldn't lead to the payments. chorister calls such a part a **domain**. Here they are called `web` and `payments`.

```mermaid
flowchart LR
  subgraph web
    page
  end
  subgraph payments
    payments-api
  end
  page -- "closed, until you declare it and somebody approves" --> payments-api
```

chorister puts a wall around each domain. Two people work with it: **Dana** develops, and **Olga** approves what goes into production. You play both, and also the administrator who sets it up.

## Before you begin

You need `docker`, [`kind`](https://kind.sigs.k8s.io/) 0.29 or later, [`helm`](https://helm.sh/), the [`cilium` program](https://docs.cilium.io/en/v1.18/gettingstarted/k8s-install-default/#install-the-cilium-cli), `kubectl`, `openssl`, `make` and Go. And this repository, because nobody publishes chorister yet:

```bash
git clone https://github.com/devguards/chorister
cd chorister
```

**A cluster.** Kind runs a Kubernetes cluster in containers on your computer. The network in it has to be [Cilium](https://cilium.io/), because that is what blocks and lets through connections for chorister. This script makes a cluster with three machines, with Cilium, and with encryption between the machines:

```bash
hack/setup-test-cluster.sh --cluster-name chorister
```

It takes a few minutes. At the end it shows the state of Cilium and lists three machines that are `Ready`. `kubectl` then talks to this cluster.

If you have a cluster already, it needs Kubernetes 1.33 or later, Cilium, and you as its administrator. With more than one machine, [turn on encryption between them](encryption.md#between-nodes) first: without it nothing goes into production.

## 1. Build it

```bash
go build -o bin/chorister ./cmd/chorister
make docker-build IMG=chorister:dev
kind load docker-image chorister:dev --name chorister
export PATH=$PWD/bin:$PATH
```

You now have the program `chorister` that you type commands with, and an image of the part that runs in the cluster, the *controller*. `kind load` puts the image into the cluster. In another cluster, name it like your registry and push it with `make docker-push IMG=...`.

Go to an empty directory now, because the next steps write files.

## 2. Install it

```bash
chorister setup --image chorister:dev
```

It first checks what the cluster has, and changes nothing if something necessary is missing. Things marked `(optional)` can be missing here. Then it lists what it creates, and ends with:

```
Waiting for the controller
created ChoCluster default
Waiting for the audit log
chorister runs, and its audit log takes events
```

The audit log is where chorister writes down who did what. If the last line says that the log isn't there yet, wait a few minutes: the cluster is still downloading it.

## 3. Two people

Nobody can approve their own work, so you need a second person. In a company, people come from the login that you already have. Here each gets a certificate and a file with it, `dana.kubeconfig` and `olga.kubeconfig`. Whoever uses that file is that person. Below, `--kubeconfig dana.kubeconfig` in a command means that Dana types it. A command without it is typed by you, the administrator:

```bash
for person in dana olga; do
  openssl req -new -newkey rsa:2048 -nodes -subj "/CN=$person@example.com" -keyout $person.key -out $person.csr
  kubectl create -f - <<EOF
apiVersion: certificates.k8s.io/v1
kind: CertificateSigningRequest
metadata: {name: $person}
spec: {request: $(base64 < $person.csr | tr -d '\n'), signerName: kubernetes.io/kube-apiserver-client, usages: [client auth]}
EOF
  kubectl certificate approve $person
  kubectl wait csr $person --for=jsonpath='{.status.certificate}'
  kubectl get csr $person -o jsonpath='{.status.certificate}' | base64 -d > $person.crt
  kubectl config view --raw --minify --flatten > $person.kubeconfig
  config="kubectl --kubeconfig $person.kubeconfig config"
  $config delete-user "$($config view -o jsonpath='{.users[0].name}')"    # you, not them
  $config set-credentials $person --client-certificate=$person.crt --client-key=$person.key --embed-certs
  $config set-context --current --user=$person
done
```

For each of the two you see, among other lines, `User "dana" set.`

## 4. The shop

You, the administrator, make an application called `shop` with the two domains, and say who may do what:

```bash
chorister admin app create shop --owners platform@example.com --domains payments,web
chorister admin member add --app shop --domain payments --identity dana@example.com --role developer
chorister admin member add --app shop --domain web --identity dana@example.com --role developer
chorister admin member add --app shop --domain payments --identity olga@example.com --role org-admin
```

```
Application shop created with 2 domain(s)
Membership added: dana@example.com as developer in shop/payments
Membership added: dana@example.com as developer in shop/web
Membership added: olga@example.com as org-admin in shop/payments
```

`org-admin` is the role that may approve, and it counts for all domains of the shop.

chorister has now made two Kubernetes namespaces, `shop-payments` and `shop-web`. That is **production**. Nobody can start a program there by hand, not even you.

So Dana needs a place to try things. That is a **sandbox**: a closed, empty namespace that belongs to one person. Dana gets one for each domain:

```bash
chorister sandbox create --app shop --domain payments --name dana --owner dana@example.com
chorister sandbox create --app shop --domain web --name dana-web --owner dana@example.com
chorister wait --for Ready --type sandbox --name dana
chorister wait --for Ready --type sandbox --name dana-web
# until Dana may work in the new sandboxes, usually a few seconds
for sandbox in shop-payments-sandbox-dana shop-web-sandbox-dana-web; do
  for i in {1..60}; do kubectl auth can-i create chocomputes.chorister.dev -n $sandbox --as dana@example.com > /dev/null 2>&1 && break; sleep 1; done
done
```

At the end stands `Condition "Ready" met on sandbox/dana-web`.

## 5. Dana develops

Dana writes two programs. `payments-api` belongs to payments and answers "hello". `page` belongs to the web pages and asks `payments-api` every three seconds. It prints the answer, or `no answer`.

A `ChoCompute` is a program that chorister runs for you. `runAsUser` is there because no program may run as root:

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
chorister --kubeconfig dana.kubeconfig apply --app shop --domain payments --sandbox dana --file payments.yaml
chorister --kubeconfig dana.kubeconfig apply --app shop --domain web --sandbox dana-web --file page.yaml
chorister --kubeconfig dana.kubeconfig wait --for Ready --type compute --name payments-api --namespace shop-payments-sandbox-dana
chorister --kubeconfig dana.kubeconfig wait --for Ready --type compute --name page --namespace shop-web-sandbox-dana-web
```

For each of them you see `Applied 1 resources to sandbox ...` and, once it runs, `Condition "Ready" met on compute/...`

`payments-api.shop-payments.svc.cluster.local` is the address of the program `payments-api` in the namespace `shop-payments`. In the sandbox `page` never gets an answer, because no sandbox reaches another domain.

Now Dana asks to bring both into production. That is a **promotion**:

```bash
chorister --kubeconfig dana.kubeconfig promote --app shop --domain payments --sandbox dana
chorister --kubeconfig dana.kubeconfig promote --app shop --domain web --sandbox dana-web
sleep 5    # until the requests wait for approvals
```

chorister prints what would change in production. For `payments-api`:

```
Promotion of sandbox "dana" to production, application "shop" domain "payments", requested by dana@example.com:
  changed in the sandbox since the last promotion by: dana@example.com
  adds ChoCompute/payments-api
    args: ["-listen=:8080","-text=hello"]
    image: "hashicorp/http-echo:1.0@sha256:fcb75f691c8b0414d670ae570240cbf95502cc18a9ba57e982ecac589760a186"
    port: 8080
    replicas: 1
    variant: "long-running"
```

`sha256:...` is the exact version of the image. Even if somebody puts another image under the same name later, this one is what runs.

## 6. Olga approves

Nothing runs in production yet. Olga lists what waits, looks at it, and approves:

```bash
chorister --kubeconfig olga.kubeconfig requests --app shop
for request in $(kubectl get chopromotionrequests -n cho-system -o jsonpath='{.items[*].metadata.name}'); do
  chorister --kubeconfig olga.kubeconfig approve $request --confirm
  chorister --kubeconfig olga.kubeconfig wait --for Completed --type promotion --name $request --namespace cho-system
done
kubectl get pods -n shop-payments
kubectl get pods -n shop-web
```

The names of the requests differ each time. `approve` shows Olga the same list that Dana saw, and then says:

```
Approval recorded on "shop-payments-5ndsp" by olga@example.com (role: org-admin)
```

At the end one pod runs in each of the two namespaces. If Dana tries to approve, chorister refuses.

## 7. The way is closed

`page` runs in production now and asks `payments-api` every three seconds. Look what it gets:

```bash
sleep 15
kubectl logs -n shop-web deployment/page --tail 3 | grep "no answer"
```

```
no answer
no answer
no answer
```

Both programs are fine, and in a plain Kubernetes cluster `page` would get its `hello`. Here the wall around `payments` holds it back, because nobody said that `web` may come in.

## 8. Declare the link

To open a way, both sides have to say so. `payments` says "I offer `payments-api` to others", and `web` says "I use `payments-api` of `payments`". chorister's words for this are `supplies` for the one that offers, and `consumes` for the one that uses it. [How two domains agree on a link](domains.md#how-two-domains-agree-on-a-link) has a picture of it.

You, the administrator, write both into the application:

```bash
kubectl patch choapplication shop -n cho-system --type=merge -p '{"spec": {"domains": [
  {"name": "payments", "sensitivity": "internal", "supplies": {"services": ["payments-api"], "port": 8080}},
  {"name": "web", "sensitivity": "internal", "consumes": [{"domain": "payments", "services": ["payments-api"], "port": 8080}]}]}}'
kubectl wait choapplication/shop -n cho-system --for=condition=OpeningsApproved=False --timeout=1m
kubectl logs -n shop-web deployment/page --tail 3 | grep "no answer"
```

Kubernetes saves it, and chorister says that it isn't open yet:

```
Warning: waits for approval: other domains of shop that declare it may reach payments-api in shop/payments, on port 8080 if it is a ChoCompute. Those that declare it now: shop/web. One that declares it later needs an approval for itself only
Warning: waits for approval: everything in shop/web may reach payments-api in shop/payments on port 8080
Warning: until somebody else approves, production stays as it was. See who can: chorister requests --app shop
choapplication.chorister.dev/shop patched
```

`page` still says `no answer`. To write a link down isn't enough. Somebody else has to agree.

## 9. Olga approves the link

The first `approve` only shows what would open, and ends with an error on purpose, because nothing is approved yet. The second one approves it:

```bash
link=$(kubectl get choopeningrequests -n cho-system -o jsonpath='{.items[0].metadata.name}')
chorister --kubeconfig olga.kubeconfig approve $link || true
chorister --kubeconfig olga.kubeconfig approve $link --confirm
kubectl wait choapplication/shop -n cho-system --for=condition=OpeningsApproved --timeout=1m
```

```
Application "shop" wants to open in production:
  other domains of shop that declare it may reach payments-api in shop/payments, on port 8080 if it is a ChoCompute. Those that declare it now: shop/web. One that declares it later needs an approval for itself only
  everything in shop/web may reach payments-api in shop/payments on port 8080
Changed since the last approval by: kubernetes-admin
Approval recorded by olga@example.com (role: org-admin). It opens as soon as nothing more is missing: chorister requests --app shop
```

You couldn't have approved it yourself: you are `kubernetes-admin`, who wrote it.

## 10. The same request gets through

Nobody touched `page`. Look again:

```bash
sleep 15    # until the way is open
kubectl logs -n shop-web deployment/page --tail 2 | grep hello
chorister admin access --app shop
```

```
hello
hello
```

You don't have to believe that no other way is open. The last command compares every way in and out of the two domains with what is declared. The line for your link begins like this:

```
VERDICT            FROM                 TO                          PORTS     DECLARED BY
declared-and-open  shop-web (all pods)  shop-payments/payments-api  TCP 8080  consumes of all programs of domain web, supplies of domain payments
```

Below the table is a sum, with `0 open but not declared, 0 unknown` in it. If it says `unknown`, Cilium started less than five minutes ago: try again. [Who can reach what](access.md) explains the other lines.

## 11. The evidence

An auditor wants to know who opened that way, and when. chorister has written it down. The first command below opens a connection to the audit log. `audit verify` checks that no entry is missing or changed. The last ones collect everything in one file, and check that file as the auditor would:

```bash
kubectl -n cho-monitoring port-forward service/loki 3100 > /dev/null &
sleep 3
export CHORISTER_LOKI_URL=http://localhost:3100
chorister admin audit verify
chorister admin compliance report --app shop
chorister admin evidence collect --app shop --output shop.tar.gz --allow-partial | tee collected.txt
kill $!
digest=$(sed -n 's/^Digest: //p' collected.txt)
chorister admin evidence verify shop.tar.gz --allow-partial --digest $digest
```

`audit verify` says, with other numbers:

```
RESULT  DETAIL
intact  65 event(s) match their hash
```

The report has one line for each check. `kube-bench-result` is `Unknown`, because chorister doesn't read that result yet, and some are `NotApplicable`: there is no database, for example. The report makes nobody compliant. It supports an auditor's work.

Then you see `Wrote shop.tar.gz` and a `Digest`, a checksum of the whole. You give it to the auditor in another way than the file, so that they see whether it is the same file. `--allow-partial` goes on if something couldn't be collected, and says what.

Unpack it with `tar -xzf shop.tar.gz` and open `SUMMARY.html` in the new directory with a browser. It begins with what is wrong, if anything is. Further down are Dana's requests, Olga's approvals, and the link, with who wrote it, who approved it and when.

## 12. Where to go now

You have seen the whole way once. **Keep the shop**: the guides go on with it, with the same names and the same two people. [The shop in the guides](example-shop.md) says how they show who types what. Good next steps:

- [Bring a change into production, and undo it](promote-and-undo.md)
- [Connect two domains](connect-two-domains.md), with a third domain, `orders`
- [Cut off a domain in an emergency](isolate-a-domain.md), and open it again
- [All other guides](README.md#how-to)

For a program of your own, take [Begin with your own application](begin-with-your-own-application.md), and before that [What a domain is, and where to draw the line](domains.md). [How it works](how-it-works.md) has the other ideas and all words.

When you don't need the shop any more, take the last step.

## 13. Take it away again

```bash
chorister admin app delete shop --confirm
kubectl wait --for=delete choapplication/shop -n cho-system --timeout=2m
kubectl wait --for=delete namespace/shop-payments namespace/shop-web namespace/shop-payments-sandbox-dana namespace/shop-web-sandbox-dana-web --timeout=2m
chorister uninstall --confirm
```

The first command deletes the shop with everything in it: domains, sandboxes, memberships and requests. `--dry-run` instead of `--confirm` only lists them. If there were a database in production, chorister would make a last backup of it first, or refuse without a place for backups. `uninstall` takes chorister out of the cluster, and keeps the audit log. If you made the cluster for this, delete all of it instead: `kind delete cluster --name chorister`.
