# chorister

chorister is a Kubernetes operator. You declare the parts of an application, such as programs, databases and queues, and which of them may
talk to each other. chorister runs them, closes every other way, and collects the evidence that an auditor asks for.

**What it promises, and how you see whether that's true:**

| Promise | Look yourself |
|---|---|
| **Only links that are declared and approved are reachable**, between the domains of an application (see below), between applications, and to and from the internet | `chorister admin access --app shop` compares what is open with what may be. chorister does the same about once a minute and records each difference |
| **Production changes only by a promotion** that somebody else approved. Nobody writes there by hand | `chorister requests --app shop` lists who asked and who approved |
| **What happened is on record**, and a gap or a change in the record shows | `chorister admin audit verify` |
| **The evidence is easy to hand over**: a page for an auditor and the files behind it, which can be checked without the cluster | `chorister admin evidence collect --app shop`, then `chorister admin evidence verify` with the digest it printed |

**What these promises don't cover:** inside one domain, everything reaches everything. A machine of the cluster always reaches the pods on it, and so do pods on the network of that machine. Whoever
opens a link needs somebody else to approve it, but chorister can't see whether two accounts belong to one person. An administrator of the cluster can switch chorister's rules
off; it notices, and the evidence says from when to when.

**What it doesn't do yet:**

- Nobody publishes an image or a program: you build both. chorister is new, and nobody runs production with it so far.
- **To the internet**, only paths without a login are published, over HTTP and under a name that nobody can look up. A path that asks for a login stays closed.
- A link between applications can't ask for a login or a rate limit.
- Production in a second cluster doesn't work together with the rules that protect it. There is no way to roll a promotion back.
- The result of the CIS benchmark (kube-bench) isn't read. People who leave a group of your identity provider keep their access until it expires or somebody takes it away.
- It was tried on Kind with Cilium 1.18 and IPv4. With IPv6 it never was, so try over IPv6 what should be closed before you rely on it. A second instance of a database (`ha`) is best effort: it takes over by itself, and what was written in the last moment before a crash can be lost. When a machine is lost, a database with two instances was away for just under a minute, and one with a single instance until the machine was back. When it was the machine of chorister's controller, it took up to 20 seconds until a path could be closed. That needs a second machine, where the other controller runs.

[STATUS.md](STATUS.md) says exactly what works, and [CHECKLIST.md](CHECKLIST.md) what is missing before the first production cluster.

---

## What you write

An **application** is divided into **domains**, usually one for each team. Each has a namespace of its own, where nothing gets in or out that isn't declared here. An
administrator writes this and applies it with `kubectl apply`:

```yaml
apiVersion: chorister.dev/v1alpha1
kind: ChoApplication
metadata:
  name: bank
  namespace: cho-system
spec:
  owners: [platform@example.com]
  policy:
    compliance: standard              # essential, standard or regulated
    promotion:
      requiredApprovers: 1
      allowedRoles: [org-admin]
    network:
      egress:
        allowlist:                    # what the domains may ask for in the world outside
        - {host: api.stripe.com, port: 443}
  domains:
  - name: payments
    supplies:
      services: [api, ledger]         # a program and a database that others may use
      port: 8080                      # of the program. A database, cache or queue has its own
      databases:
      - {name: ledger, access: read}  # what the others may do in it: read, or write
  - name: reports
    consumes:
    - {domain: payments, services: [api], port: 8080}                         # for every program of reports
    - {domain: payments, services: [ledger], port: 5432, computes: [monthly]} # only for this one
```

A domain that uses the database of another one gets a login of its own, with these rights and no more. chorister puts it into a Secret and takes it away with the link. To
use something of another **application**, declare it under `links`; it opens when the other side names you in `supplies.consumers`.

In production all of this opens only after **somebody else has approved it**, and between two applications somebody on each side: [docs/approve-a-link.md](docs/approve-a-link.md).

Those who develop write the **components**: `ChoCompute` (programs and jobs), `ChoDatabase` (PostgreSQL, run by StackGres),
`ChoQueue` (NATS), `ChoCache` (Dragonfly), `ChoStorage` and `ChoNetwork` (ways out to the hosts above, and in from the internet). For the domain `payments`:

```yaml
apiVersion: chorister.dev/v1alpha1
kind: ChoDatabase
metadata:
  name: ledger
spec:
  engine: postgres
  size: small
---
apiVersion: chorister.dev/v1alpha1
kind: ChoCompute
metadata:
  name: api
spec:
  image: registry.example.com/payments-api:1.4.0
  port: 8080
  metrics: {port: 9090}               # collected in production, and shown in Grafana
  env:
  - name: DATABASE_URL
    valueFrom:
      secretKeyRef: {name: payments--database--ledger-credentials, key: uri}
---
apiVersion: chorister.dev/v1alpha1
kind: ChoNetwork
metadata:
  name: api
spec:
  egress:
    allowlist: [api.stripe.com]       # one of the hosts that the application allows
```

They first go into a **sandbox**, a copy of the domain for one person, and from there into production by a **promotion**:

```
chorister apply      puts a file into a sandbox, never into production
chorister diff       compares the sandbox with production
chorister promote    asks for the promotion
chorister approve    is for somebody else, who sees every change first
```

`chorister serve` shows applications, requests and what a promotion changes in a browser.

`compliance` decides how strict chorister is: from `standard` on, every image is scanned before a promotion and each day after it, and `regulated` allows
only confidential and restricted domains. [SECURITY_COMPLIANCE.md](SECURITY_COMPLIANCE.md) has the rest, and which controls of SOC 2, ISO 27001 and the
CIS benchmark each check of `chorister admin compliance report` supports. It makes nobody compliant.

---

## What the cluster needs

Kubernetes 1.33 or later. When a namespace is deleted there, its pods go first and its network policies last. Older versions have no such order, so a pod that
takes long to stop could be open to everybody, and neither `chorister setup` nor the controller starts there. Leave the feature gate `OrderedNamespaceDeletion` on: chorister
can't see whether somebody turned it off.

chorister runs Loki, Mimir, Alloy and Grafana itself. It installs no other operators, but looks every few minutes whether what it uses is there and works. `chorister admin cluster requirements` shows it, with `--output yaml` also the commands that install it:

| | Without it |
|---|---|
| **Cilium**, required | Nothing closes the paths between applications. The ChoCluster isn't `Ready` |
| Encryption between nodes, a setting of Cilium | No promotion into production begins, and no application is `Ready`. With a single node nothing goes from node to node, so there it isn't needed. See [docs/encryption.md](docs/encryption.md) |
| A default StorageClass | Loki gets no disk, so the audit log is only in the output of the controller. Mimir gets none either, so there are no metrics |
| Cilium's Gateway API | Nothing can be published to the internet |
| StackGres | A ChoDatabase gets no database. With StackGres it runs. For backups, name a bucket in `spec.databaseBackups` of the ChoCluster |
| Tetragon | Nobody logs which programs run in restricted domains and regulated applications |

Queues (NATS), caches (Dragonfly) and image scans (Trivy) need no operator.

---

## Quick start

You need a cluster with Kubernetes 1.33 or later and [Cilium](https://docs.cilium.io/en/v1.18/gettingstarted/k8s-install-default/), and a kubeconfig of a cluster administrator. With more than one node, [turn on encryption between them](docs/encryption.md#between-nodes) first, or the promotion below waits for it. The commands below are all it takes; `test/quick-start.sh` runs exactly these, but for the build.

**Build it.** Nobody publishes chorister yet, so you build the program and the image of the controller, in this repository:

```bash
go build -o bin/chorister ./cmd/chorister
make docker-build IMG=chorister:dev
kind load docker-image chorister:dev    # on Kind; elsewhere name the image like your registry, and: make docker-push IMG=...
export PATH=$PWD/bin:$PATH
```

**Install it.** From here on you don't need the repository. `setup` checks first whether the cluster has what chorister needs, says what is missing, and changes nothing in that case. `chorister setup --dry-run` shows what it would do.

```bash
chorister setup --image chorister:dev
```

**Two people.** Whoever asks for a promotion or opens a link can't approve it, so you need two. Usually they come from your identity provider; here each gets a certificate:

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

**An application** with two domains and a sandbox for Dana, who develops. Olga approves:

```bash
chorister admin app create shop --owners platform@example.com --domains pay,web
chorister admin member add --app shop --domain pay --identity dana@example.com --role developer
chorister admin member add --app shop --domain pay --identity olga@example.com --role org-admin
chorister sandbox create --app shop --domain pay --name dana --owner dana@example.com
chorister wait --for Ready --type sandbox --name dana
# until Dana's membership works in the new sandbox, usually a few seconds
until kubectl auth can-i create chocomputes.chorister.dev -n shop-pay-sandbox-dana --as dana@example.com > /dev/null 2>&1; do sleep 1; done
```

**Dana** runs something in the sandbox and asks to promote it:

```bash
cat > api.yaml <<EOF
apiVersion: chorister.dev/v1alpha1
kind: ChoCompute
metadata:
  name: api
spec:
  image: hashicorp/http-echo:1.0
  args: ["-listen=:8080", "-text=hello"]
  port: 8080
EOF
chorister --kubeconfig dana.kubeconfig apply --app shop --domain pay --sandbox dana --file api.yaml
chorister --kubeconfig dana.kubeconfig wait --for Ready --type compute --name api --namespace shop-pay-sandbox-dana
chorister --kubeconfig dana.kubeconfig promote --app shop --domain pay --sandbox dana
sleep 5    # until the request waits for approvals
```

**Olga** looks at it and approves. Then it runs in production, where nobody can change it by hand:

```bash
chorister --kubeconfig olga.kubeconfig requests --app shop
request=$(kubectl get chopromotionrequests -n cho-system -o jsonpath='{.items[0].metadata.name}')
chorister --kubeconfig olga.kubeconfig approve $request --confirm
chorister --kubeconfig olga.kubeconfig wait --for Completed --type promotion --name $request --namespace cho-system
kubectl get pods -n shop-pay
```

**A link.** So far nothing else reaches `api`. You let the domain `web` use it. `kubectl` prints `waits for approval`, because this is production:

```bash
kubectl patch choapplication shop -n cho-system --type=merge -p '{"spec": {"domains": [
  {"name": "pay", "sensitivity": "internal", "supplies": {"services": ["api"], "port": 8080}},
  {"name": "web", "sensitivity": "internal", "consumes": [{"domain": "pay", "services": ["api"], "port": 8080}]}]}}'
kubectl wait choapplication/shop -n cho-system --for=condition=OpeningsApproved=False --timeout=1m
```

**Olga** approves that too. The first `approve` only shows what opens and ends with an error, because nothing is approved yet. After the second one the link opens, and the last command has a line for it with `declared-and-open`. If it says `unknown`, Cilium started less than five minutes ago: try again. [docs/approve-a-link.md](docs/approve-a-link.md) has the details.

```bash
link=$(kubectl get choopeningrequests -n cho-system -o jsonpath='{.items[0].metadata.name}')
chorister --kubeconfig olga.kubeconfig approve $link || true
chorister --kubeconfig olga.kubeconfig approve $link --confirm
kubectl wait choapplication/shop -n cho-system --for=condition=OpeningsApproved --timeout=1m
sleep 10    # until the network rules are there
chorister admin access --app shop
```

**The evidence**: that nobody changed the audit log, and what was checked in the cluster:

```bash
kubectl -n cho-monitoring port-forward service/loki 3100 > /dev/null &
sleep 3
CHORISTER_LOKI_URL=http://localhost:3100 chorister admin audit verify
kill $!
chorister admin compliance report --app shop
```

**Take it away again.** Deleting an application takes its sandboxes, memberships and requests along, also with `kubectl delete`. `--dry-run` lists them first. If it has a database in production, chorister first makes a last backup of that, which takes about half a minute for a small one. Without a bucket for backups an administrator has to give up the data first: the refusal says how. `uninstall` refuses while anything is left, and keeps the audit log. Evidence about the application can still be collected from it, see [An application that was deleted](docs/evidence.md#an-application-that-was-deleted):

```bash
chorister admin app delete shop --confirm
kubectl wait --for=delete choapplication/shop -n cho-system --timeout=2m
kubectl wait --for=delete namespace/shop-pay namespace/shop-web namespace/shop-pay-sandbox-dana --timeout=2m
chorister uninstall --confirm
```

---

## More

| To know | Read |
|---|---|
| What a domain is, and where to draw the line between two | [docs/domains.md](docs/domains.md) |
| How it works: sandbox, promotion, approval, link, evidence, and what each word means | [docs/how-it-works.md](docs/how-it-works.md) |
| What a file of each kind looks like, with an example that you can apply | [config/samples](config/samples/README.md) |
| Who has to approve a link before it opens, and how that goes | [docs/approve-a-link.md](docs/approve-a-link.md) |
| Which ways are open, what the verdicts mean, and what nobody can see | [docs/access.md](docs/access.md) |
| What the evidence holds, how to hand it over, sign and check it, also after an application was deleted | [docs/evidence.md](docs/evidence.md) |
| Where the audit log is, how long it stays, who reaches it, what happens without it, and the login of Grafana | [docs/audit-log.md](docs/audit-log.md) |
| How to get a database back from a backup | [docs/restore-a-database.md](docs/restore-a-database.md) |
| Encryption between nodes and on disks: chorister checks it, and how you turn it on | [docs/encryption.md](docs/encryption.md) |
| What each profile changes, what is checked, and which controls that supports | [SECURITY_COMPLIANCE.md](SECURITY_COMPLIANCE.md) |
| What works today, field by field, and what was tried on a cluster | [STATUS.md](STATUS.md) |
| Why it is built like this, and what it is meant to become | [ARCHITECTURE_DECISIONS.md](ARCHITECTURE_DECISIONS.md), [ROADMAP.md](ROADMAP.md) |

## License

Apache License 2.0, see [LICENSE](LICENSE).
