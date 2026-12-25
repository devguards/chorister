# chorister

An opinionated infrastructure platform that runs as a Kubernetes operator. Define your entire stack in a DSL, get production-grade infrastructure with security, compliance, and networking built in — not bolted on.

This README describes the intended end-state product shape and UX, and chorister is early: **much of it isn't built yet**. [STATUS.md](STATUS.md) says what works today.

---

## This is an illustrative full-stack app

```hcl
application "saas-product" {

  policy {
    compliance = "standard"   // essential | standard | regulated
    promotion {
      requiredApprovers = 1
      requireSecurityScan = true
    }
    network {
      egress {
        allow "stripe"  { host = "api.stripe.com";  port = 443 }
        allow "slack"   { host = "hooks.slack.com";  port = 443 }
      }
      ingress {
        allowedIdPs = ["https://login.company.com"]
      }
    }
  }

  domain "auth" {
    owners      = ["team-identity@company.com"]
    sensitivity = "confidential"
    supplies    { services = ["api"]; port = 8080 }

    compute "api"    { image = "auth-api:v2.1.0"; replicas = 3 }
    database "users" { engine = "postgres"; size = "medium"; ha = true }
    cache "sessions" { size = "small" }
  }

  domain "payments" {
    owners      = ["team-payments@company.com"]
    sensitivity = "confidential"
    consumes "auth" { services = ["api"]; port = 8080 }
    supplies        { services = ["api"]; port = 8080 }

    compute "api"     { image = "payments-api:v3.0.1"; replicas = 3 }
    compute "worker"  { image = "payments-worker:v3.0.1"; replicas = 2 }
    database "ledger" { engine = "postgres"; size = "large"; ha = true }
    queue "events"    { type = "nats" }
  }

  domain "dashboard" {
    owners = ["team-product@company.com"]
    consumes "auth"     { services = ["api"]; port = 8080 }
    consumes "payments" { services = ["api"]; port = 8080 }

    compute "web" { image = "dashboard:v1.4.0"; replicas = 2 }
    cache "views" { size = "small" }

    network "public" {
      ingress {
        from = "internet"; port = 443
        auth { jwt { issuer = "https://login.company.com" } }
        routes {
          "/app/*"    {}
          "/healthz"  { auth = "none" }
        }
      }
    }
  }
}
```

The example above uses HCL-like pseudo-syntax to show the model clearly. The first implementation will finalize the input format as YAML or CUE; the resource model and workflow are the committed parts.

That's it. `chorister apply` and you get:

- **3 isolated namespaces** with deny-all NetworkPolicy
- **HA Postgres** (Patroni failover, PgBouncer pooling, automated backups) — no Cloud SQL bill (in part: a database runs and a compute can use it, and production is backed up to a bucket if you name one; it can begin again with what is there)
- **NATS JetStream** queue, **Dragonfly** caches — all on-cluster
- **Zero-trust networking** — payments can reach auth:8080, dashboard can reach both, nothing else is allowed
- **JWT-authenticated ingress** via Gateway API + Cilium (planned: until tokens are checked, only paths declared public are published)
- **Egress locked** to Stripe and Slack only — no surprise outbound traffic
- **`standard` compliance** enforced: image scanning before promotion, audit logs to Loki, OPA admission policies, RBAC lifecycle, HA databases, continuous vulnerability scanning
- **Metrics** of each component that says where they are (`metrics: {port: 9090}`), collected without opening anything else, and shown in Grafana per application and domain

All running on any K8s cluster. Same manifests on GKE, EKS, bare metal, or your laptop with Kind.

---

## Why chorister?

**Infrastructure platforms today are either too flexible or too fragile.**

Terraform gives you infinite knobs and a state file that drifts. Helm charts are copy-paste YAML with string templating. Platform teams spend months wiring together 15 tools that each solve 10% of the problem. Developers wait weeks for "just a Postgres database."

chorister takes a different stance: **one opinionated path, enforced by a K8s operator.**

You declare what you need — compute, database, queue, cache, network boundaries — in a high-level DSL. The chorister controller compiles it into production-ready K8s manifests, wires up networking, enforces security policies, and reconciles continuously. No Terraform. No cloud-specific APIs. No glue scripts.

### The bet

- **K8s is the universal control plane.** If it runs on K8s, it runs anywhere — GKE, EKS, AKS, bare metal, your laptop.
- **Opinions beat optionality.** One database engine (StackGres), one queue (NATS), one cache (Dragonfly), one CNI (Cilium). Fewer choices = fewer failure modes.
- **Compliance is a compiler feature, not an audit scramble.** Safe settings are the default and are checked all the time, with evidence for an auditor. That supports controls of SOC 2, ISO 27001 and the CIS Kubernetes Benchmark; it doesn't make anybody compliant.

---

## Killer Features

### 1. Sandbox-first development, deterministic promotion

Developers work in isolated sandboxes. In normal chorister workflows, humans do not write production namespaces directly. Production changes flow through `ChoPromotionRequest` approvals and are applied by the controller.

```
chorister apply        → always targets a sandbox
chorister diff         → compare sandbox vs production
chorister promote      → create a promotion request (requires approval)
```

There is no `--env prod` flag. chorister-managed RBAC keeps human roles read-only in production namespaces; any break-glass cluster access outside chorister is outside this product contract.

### 2. Zero-trust networking from a dependency graph

Declare which domains consume and supply services. The controller compiles this into NetworkPolicy, CiliumNetworkPolicy (HTTP only in front of restricted domains), and Gateway API routes. Everything else is **deny by default**.

```
domain "payments" {
  consumes "auth"   { services = ["api"]; port = 8080 }
  consumes "orders" { services = ["api"]; port = 8080 }
  supplies          { services = ["api"]; port = 8080 }
}
```

A way is open to every program of the domain that consumes it, unless `computes` names the ones that need it.

No undeclared traffic. No forgotten firewall rules. The dependency graph IS the network policy.

### 3. Compliance as code — one word

Pick a profile for the application. It decides how strict chorister is and which checks its compliance report makes.

```hcl
compliance = "standard"   // essential | standard | regulated
```

| Profile | Meant for | What it adds today |
|---|---|---|
| `essential` | Internal tools, dev environments | Closed networks, the strictest Pod Security level, an audit log. The same in all profiles |
| `standard` | Production SaaS, customer-facing | A scan of every image before a promotion and every day after it |
| `regulated` | Banking, healthcare, government, sensitive data | No domain below `confidential`, and policies for Tetragon in every domain |

Each check in `chorister admin compliance report` names the controls of SOC 2, ISO 27001 and the CIS Kubernetes Benchmark that it supports. It doesn't satisfy them: that is for an auditor to decide, and much of it is about people and processes outside the platform. [SECURITY_COMPLIANCE.md](SECURITY_COMPLIANCE.md) has the list, and what isn't built.

### 4. It says what is missing

The controller reads `ChoCluster` and runs Loki, Mimir, Alloy and Grafana. It installs no other operators, but looks every few minutes whether what it uses is there and works. `chorister admin cluster requirements` shows it, with `--output yaml` also the commands that install it:

| | Without it |
|---|---|
| **Cilium**, required | Nothing closes the paths between applications. The ChoCluster isn't `Ready` |
| A default StorageClass | Loki gets no disk, so the audit log is only in the output of the controller |
| Cilium's Gateway API | Nothing can be published to the internet |
| StackGres | A ChoDatabase gets no database. With StackGres it runs. For backups, name a bucket in `spec.databaseBackups` of the ChoCluster |
| Tetragon | Nobody logs which programs run in restricted domains and regulated applications |

Queues (NATS), caches (Dragonfly) and image scans (Trivy) need no operator.

### 5. Server-side compilation, thin CLI

The CLI is a thin client — it creates CRDs and watches status via the K8s Watch API. All compilation, validation, and enforcement happens in the controller on-cluster. One compiler version. Full cluster context for validation. No client-side drift.

### 6. DDD-native hierarchy

```
Application (policy boundary)
  └── Domain (bounded context = namespace = team)
       └── Components (compute, database, queue, cache, storage, network)
```

Domains are bounded contexts (payments, orders, auth), not infrastructure layers (api, worker, frontend). Data sensitivity, access control, and network policy all operate at the domain boundary.

### 7. Portable by construction

Same manifests run on GKE, EKS, AKS, bare metal, and local Kind clusters. No Cloud SQL, no RDS, no Pub/Sub. StackGres Postgres is 3-5x cheaper than managed equivalents and runs identically everywhere.

Cloud-native exceptions are limited to object storage (S3/GCS/Azure Blob) and container registries — services with zero ops burden and no portability cost.

---

## Architecture at a glance

```
┌──────────────────────────────────────────────────────────┐
│  chorister CLI  (thin client — CRD CRUD + watch)         │
└───────────────────────┬──────────────────────────────────┘
                        │ kubectl apply (CRDs)
                        ▼
┌──────────────────────────────────────────────────────────┐
│  K8s Cluster                                             │
│                                                          │
│  chorister controller                                    │
│    • Reconciles CRDs → K8s resources directly             │
│    • Validates & enforces compliance guardrails           │
│    • Reconciles memberships → RoleBindings                │
│    • Reconciles promotions → approval gates               │
│                                                          │
│  K8s native  → Deployment, Service, NetworkPolicy, RBAC  │
│  StackGres   → PostgreSQL (Patroni HA, PgBouncer)        │
│  NATS        → queues (JetStream)                        │
│  Dragonfly   → cache (Redis-compatible)                  │
│  Cilium      → networking (CNI + Gateway API)            │
│  Grafana      → observability (Mimir + Loki + Alloy)    │
└──────────────────────────────────────────────────────────┘
```

---

## Quick start

You need a cluster with Kubernetes 1.33 or later and [Cilium](https://docs.cilium.io/en/v1.18/gettingstarted/k8s-install-default/), and a kubeconfig of a cluster administrator. The commands below are all it takes; `test/quick-start.sh` runs exactly these.

**Build it.** Nobody publishes chorister yet, so you build the program and the image of the controller, in this repository:

```bash
go build -o bin/chorister ./cmd/chorister
make docker-build IMG=chorister:dev
kind load docker-image chorister:dev    # on Kind; elsewhere push it to a registry: make docker-push
export PATH=$PWD/bin:$PATH
```

**Install it.** From here on you don't need the repository. `setup` checks first whether the cluster has what chorister needs, says what is missing, and changes nothing in that case. `chorister setup --dry-run` shows what it would do.

```bash
chorister setup --image chorister:dev
```

**Two people.** Whoever asks for a promotion can't approve it, so you need two. Usually they come from your identity provider; here each gets a certificate:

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

**An application** with one domain and a sandbox for Dana, who develops. Olga approves:

```bash
chorister admin app create shop --owners platform@example.com --domains pay
chorister admin member add --app shop --domain pay --identity dana@example.com --role developer
chorister admin member add --app shop --domain pay --identity olga@example.com --role org-admin
chorister sandbox create --app shop --domain pay --name dana --owner dana@example.com
chorister wait --for Ready --type sandbox --name dana
sleep 5    # until Dana's membership works in the new sandbox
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

**The evidence**: that nobody changed the audit log, and what was checked in the cluster:

```bash
kubectl -n cho-monitoring port-forward service/loki 3100 > /dev/null &
sleep 3
CHORISTER_LOKI_URL=http://localhost:3100 chorister admin audit verify
kill $!
chorister admin compliance report --app shop
```

**Take it away again.** Deleting an application takes its sandboxes, memberships and promotion requests along, also with `kubectl delete`. `--dry-run` lists them first. If it has a database in production, chorister first makes a last backup of that, which takes about half a minute for a small one. Without a bucket for backups an administrator has to give up the data first: the refusal says how. `uninstall` refuses while anything is left, and keeps the audit log. Evidence about the application can still be collected from it, see [An application that was deleted](#an-application-that-was-deleted):

```bash
chorister admin app delete shop --confirm
kubectl wait --for=delete choapplication/shop -n cho-system --timeout=2m
kubectl wait --for=delete namespace/shop-pay namespace/shop-pay-sandbox-dana --timeout=2m
chorister uninstall --confirm
```

chorister needs Kubernetes 1.33 or later. When a namespace is deleted there, its pods go first and its network policies last. Older versions have no such order, so a pod that takes long to stop could be open to everybody. `chorister setup` and the controller refuse to start on an older cluster. Leave the feature gate `OrderedNamespaceDeletion` on: chorister can't see whether somebody turned it off.

Nobody has tried chorister with IPv6 yet. If the pods of your cluster have IPv6 addresses, `chorister setup` says so and goes on. Then try over IPv6 what should be closed, before you rely on it.

---

## Getting a database back

A database in production that is gone, with its volume, namespace and application, can begin again with what is in the bucket (`spec.databaseBackups` of the ChoCluster). You need the path of its backup. After a deletion the audit log has it (`lastBackup` in the event `DomainNamespaceDeleted`), and so does part 1 of the evidence. While the database is there, its status has it, so write it down:

```bash
path=$(kubectl get chodatabase main -n shop-pay -o jsonpath='{.status.lastBackup.path}')
```

If nobody did: in the bucket, each time the database was made has a folder of its own, `sgbackups.stackgres.io/shop-pay/pay-main/<time>/16`. The path is `s3://<bucket>/` and the latest of them. Make the application and a sandbox with the ChoDatabase and its computes as before, under the same names, and add the path. The sandbox itself stays empty. Production gets the data when the promotion is approved, and the approvers see the path:

```bash
kubectl patch chodatabase main -n shop-pay-sandbox-dana --type merge -p "{\"spec\":{\"restoreFrom\":\"$path\"}}"
chorister promote --app shop --domain pay --sandbox dana
```

After the approval, this says from which backup, and since when it runs:

```bash
kubectl get chodatabase main -n shop-pay -o jsonpath='{.status.restored}'
```

It comes back as it was at the last change that reached the bucket, not at a time of your choice, and with a new password. chorister puts a backup only where that database has no data, and takes only one of the same application, domain and database.

---

## Audit Logging

The controller writes structured audit events to [Loki](https://grafana.com/oss/loki/) and waits until Loki has each one. If that fails, reconciliation stops, so that nothing changes without a record. The one exception: the `ChoCluster` controller keeps deploying and repairing Loki itself.

### Configuration

| Flag | Default | Description |
|---|---|---|
| `--audit-sink` | `auto` | `auto` (the Loki the ChoCluster runs), `loki` (the one at `--loki-url`), or `none` (discard, for trying chorister out; `noop` means the same). Anything else is refused at startup |
| `--loki-url` | `$LOKI_URL` | Loki base URL. Required for `loki`; with `auto` it replaces the detected address |

### While Loki isn't there yet

chorister deploys Loki, so at first there is none. With `--audit-sink=auto`, the controller looks for it again every minute and as events come in, at `http://loki.<monitoring-namespace>.svc:3100`. Until Loki has taken a first event, events go to the controller's standard output (its logs go to standard error), and the newest 128 KB are kept in the cluster and delivered as soon as Loki is up. After that first delivery, a missing Loki stops reconciliation, also after a restart.

With `--audit-sink=loki`, a missing Loki stops reconciliation from the start.

### Without a log

`--audit-sink=none` throws the events away, but only in a cluster where chorister never wrote into a log. The next start with a log says from when to when there was none (event `AuditLogOff`), and part 1 of the evidence shows that time.

Once there is a log, `none` is the same as a log that is down: what has to be closed is closed, everything else waits, and the events get into the log later. Otherwise whoever may edit chorister's Deployment could switch the log off for a minute, change what they like, and nobody would ever know. The same goes for `--loki-url` with another Loki: it has to have the last event that chorister wrote.

To go on without the log on purpose, set `spec.withoutAuditLog: true` in the ChoCluster. Then `none` throws events away, except those about the ChoCluster, which say who allowed it, and another Loki may be empty. As soon as there is a log, it gets `AuditLogOff` with the times, or `AuditLogMoved` with both addresses. Take the setting out again afterwards.

That there was a log is in ConfigMap `cho-system/chorister-audit-head` and in `status.auditLogSince` of the ChoCluster, both with a seal. If only the ConfigMap is gone, chorister starts to number again, and the log says so (`AuditLogBegunAgain`).

### Where the events go

The condition `AuditReady` on `ChoApplication` and `ChoCluster` says so. Every minute the controller sends Loki a test line, in a stream of its own (`job="chorister-audit-check"`), so the answer is current even when nothing has changed for hours:

| Status | Reason | Meaning |
|---|---|---|
| `True` | `Loki` | Loki takes events |
| `False` | `StdoutOnly` | No Loki has taken an event yet |
| `False` | `Disabled` | `--audit-sink=none`, and there was no log before or the ChoCluster allows it |
| `False` | `Unavailable` | Loki took events before and doesn't now, or chorister was started without the log it had. The next change will wait |
| `False` | `AuditWriteFailed` | An event could not be written, a change is waiting |

If the controller stops, the condition stays as it was. So the controller also keeps the time of the last check that worked, as `checked` in ConfigMap `cho-system/chorister-audit-head`, and the check `audit-log-stored` in `chorister admin compliance report` is Unknown when that is more than 5 minutes ago.

There is no health check for Loki: Kubernetes would restart the controller for as long as Loki is down, and the controller is what repairs it.

### How long events are kept

Loki deletes logs after `observability.retention.logs` (14 days by default). Audit events have their own period: the longest `policy.auditRetention` of all applications, and at least 2 years. It only ever grows, so deleting an application doesn't delete the evidence about it. To shorten it, lower the annotation `chorister.dev/audit-retention` on ConfigMap `loki-config` in the monitoring namespace.

### Where Loki keeps its data

- With `cloudProvider: aws` or `gcp`, in the bucket `cho-observability-<cluster>-logs`. chorister creates neither the bucket nor the access to it: create it, and `-metrics` for Mimir, and let the `default` service account of the monitoring namespace use it (IRSA, EKS Pod Identity or GKE Workload Identity). Without access Loki doesn't start.
- Otherwise, and on Azure, on its disk: PersistentVolumeClaim `loki-data`, 10 GiB from the cluster's default StorageClass. Without a default one, Loki waits. chorister never changes or deletes the claim, so enlarge it there if you need more.

With a bucket Loki still uses the claim, because events stay on the disk for up to two hours first. There is one Loki. While it restarts, reconciliation waits for it.

A Loki that began on its disk stays there when a `cloudProvider` is added later. Loki doesn't move its data, so the audit log would seem empty. To switch anyway, delete ConfigMap `loki-config`, which also forgets the period above.

For the same reason `monitoringNamespace` can't change, nor a `cloudProvider` that is `aws` or `gcp`. To start with an empty log elsewhere, delete the ChoCluster, which is the last event in the old log, and create it anew with `withoutAuditLog: true`.

### Detecting changes

Every event has a number, a hash over its content and the hash of the event before it. The cluster keeps the number and hash of the last one in ConfigMap `cho-system/chorister-audit-head`. `chorister admin audit verify` reads the log back and fails if an event was changed, removed, swapped or added by hand. An event also counts as added by hand if the cluster doesn't know its number yet, if it carries the ID of another cluster, or if it has no hash although it is newer than the chain. Give each cluster a Loki of its own, since events of a second one fail the check.

Without `--since` the whole log is checked, and it has to start at event 1. Loki's retention removes old events, and nobody can tell that from someone removing them by hand. So the check fails when the start is missing, unless you say with `--accept-expired` that it was the retention. That accepts nothing but a missing start, and only in a log older than a day, because Loki keeps everything for at least that long. The output still names the missing events: check that they are as old as the retention period says. It also names the oldest event left, with its date and when Loki filed it. If that is from last week and the period is two years, it wasn't the retention. With `--since 30d` the check may start in the middle of the log, and the output says where it did. A period in which nothing happened is not a failure.

Upgrading from a version without hashes: events from before the upgrade are counted in the output, not verified. If the old controller still writes while the new one already runs, as in a blue-green upgrade, its events have no hash and the check reports them. That is correct, because nothing tells them from forged ones.

What it can't tell: whether someone who can change both Loki and the ConfigMap rewrote everything. Against that, limit who can write to `cho-system` and keep the last event's number and hash, which the command prints, outside the cluster.

### Who reaches it

Loki has no login, so the network decides. chorister writes the NetworkPolicy `loki` in the monitoring namespace: only the controller gets in. Grafana doesn't, because whoever may use Grafana could read the log through it. People read the log with `chorister admin audit` through `kubectl port-forward`, for which they need rights in that namespace. The policy `monitoring` opens Grafana, Mimir and Alloy to their own namespace only. To let somebody else in, for example an ingress to Grafana, add a policy of your own next to them. Changes to these two are undone. A controller that runs elsewhere than in `cho-system`, or without the label `control-plane: controller-manager`, needs a policy of its own too.

The admission rule `chorister-monitoring` keeps others from running a pod there under the label of a part of the stack. This still leaves a way in for whoever may create policies in the monitoring namespace, and for pods on the network of the node Loki runs on. `admin audit verify` finds events they add. The check `audit-log-access` in `chorister admin compliance report` reads the policies: it fails when chorister's is missing or changed, or when another one opens Loki too, and is Unknown when it can't tell. The condition `MonitoringClosed` of the ChoCluster names every policy and RoleBinding there that chorister didn't make, and the audit log has `MonitoringGuestFound`. It also asks the Cilium agents, like `chorister admin access`: it fails when they enforce nothing, and is Unknown when nobody can tell.

### The login of Grafana

Grafana asks for a login, and nobody can sign up. chorister makes the password of its administrator and keeps it in the Secret `grafana-login` of the monitoring namespace. Nobody gets rights to that Secret from chorister, so only those can read it who may read Secrets there, such as cluster administrators:

```bash
kubectl get secret grafana-login -n cho-monitoring -o jsonpath='{.data.password}' | base64 -d
kubectl port-forward -n cho-monitoring svc/grafana 3000   # then http://localhost:3000, user admin
```

The dashboard "Components" shows, for an application and a domain that you choose, how many pods answer the collector, and each metric that the components report themselves. Nobody collects CPU, memory or network traffic. **Whoever can log in sees the metrics of all applications and domains**, also of confidential and restricted ones, so don't put data about people into metrics.

For a new password, delete the Secret. Within seconds chorister makes another one and starts Grafana again, and the audit log says that it was deleted (`GrafanaLoginDeleted`). What people added in Grafana, such as users and their own dashboards, is gone after each start, because it has no volume.

### Examples

```bash
# Explicit Loki endpoint
manager --audit-sink=loki --loki-url=http://loki.cho-monitoring.svc:3100

# Auto-detect from ChoCluster observability config
manager --audit-sink=auto
```

---

## Who can reach what

`chorister admin access --app myproduct` compares what an application declares with what the network policies in the cluster allow, whoever wrote them. It covers the paths into, out of and between its domains and sandboxes:

| Verdict | Meaning |
|---|---|
| `declared-and-open` | As it should be |
| `declared-but-closed` | Declared, but a policy is missing or refuses it, or the domain is isolated |
| `OPEN-BUT-NOT-DECLARED` | Nobody declared it, and a policy allows it or none closes it |
| `unknown` | A policy says something this command can't interpret, or nothing shows that the policies are enforced |

What is closed and not declared gets no line. The command fails on `OPEN-BUT-NOT-DECLARED` and on `unknown`, so you can use it in a pipeline. It doesn't fail on `declared-but-closed`.

It also looks at paths nobody uses yet. A policy that lets in namespaces with the label `team=x` is reported even if there is no such namespace.

What it can't show:

- It reads policies and sends no traffic. Cilium can need half a minute to notice a new label on a namespace; the command counts it at once.
- The node a pod runs on always gets in, and so do pods on the network of that node. No policy applies to them. The command lists those pods, but doesn't count them as a failure unless they run in one of the application's namespaces.
- For ingress from the internet it checks the network, not the routes at the gateway.
- Whether Cilium enforces the policies depends on the settings each of its agents started with, not on what its ConfigMap or a CiliumNodeConfig says now. They are at the beginning of the agents' logs, which is gone after a while. So the controller looks every minute and keeps what it read, with its seal, in `status.cilium` of the ChoCluster, for as long as the agent runs. The command reads the logs itself. Where the beginning is gone, it goes by what the controller kept, and says so, because it can't check the seal. For an agent that started before chorister was there, both go by the ConfigMap, but only if nothing changed since the start and no other setting was in play. Otherwise the result is `unknown` until somebody restarts that agent.
- For a while after an agent of Cilium has started, paths can stay open that its policies close (seen: up to two minutes, after audit mode was switched off). So for five minutes after a start, the command and the compliance report say that it can't be told yet for that node. The condition `AccessAsDeclared` below doesn't wait: otherwise every node that joins would be a difference in the audit log of every application.
- What somebody changed inside a running agent, with a shell in its pod or on its node, shows nowhere outside of it (`cilium-dbg endpoint config` can turn off enforcement for one pod). Restarting the agents ends that.
- It knows the rules of Cilium. With another network plugin the result is always incomplete, and the command fails.

You need the right to read pods, namespaces, nodes and network policies in the whole cluster, and logs (`pods/log`) in the namespace of Cilium.

The controller makes the same comparison for every application about once a minute. The condition `AccessAsDeclared` of the ChoApplication says whether there is a difference, `status.access` has the reasons with some of the paths and since when, and the audit log gets `AccessDifferenceFound` and later `AccessDifferenceGone`, once for each reason. What can't be checked counts as a difference too, as `unknown`.

- A difference counts when two comparisons in a row find it, or two between the same places, so it takes one to two minutes. A policy that gets another name every minute counts too. chorister's own changes cause none that way. One that is over sooner isn't recorded as a difference; a network policy that somebody added is in the log as `ForeignNetworkPolicyFound` all the same.
- The event is about the reason, for example a policy. When the same policy opens more paths later, `status.access` shows them and the log has the change of the policy, but there is no second `AccessDifferenceFound`.
- Paths of an isolated domain are closed on purpose and are no difference.
- `status.access.checkedAt` is saved when something changes, and once an hour otherwise.

## Evidence for an audit

```bash
kubectl port-forward -n cho-monitoring svc/loki 3100:3100 &
export CHORISTER_LOKI_URL=http://localhost:3100
chorister admin evidence collect --app myproduct --since 90d --output myproduct.tar.gz
```

writes one bundle for somebody who has no access to the cluster. `SUMMARY.html` says in words what is in it. It is one file without scripts that opens in any browser, also without a network, and can be printed; `SUMMARY.md` is the same as plain text. Its first line says whether anything was found wrong. Part 1 lists that, the worst first, one line for each cause with when it began and where to look; then what was wrong and is over; then what the rules allow and somebody should look at all the same; then what could not be checked. What happened several times, such as a rule that somebody took away again and again, is one line too: how often, how long in all, the first and the last time, and what to look at. Part 8 then lists every single time with its events; it is only there if something did. Part 2 has the paths: first any that isn't as declared, each in its own line, then the ways between domains and to the world outside, then in one line for each reason what every program needs, such as looking up names. It explains the words in its tables. The other files hold what it is made from, as JSON: who can reach what, the network policies, promotions with who approved them, memberships, image scans, compliance checks and the audit log. `manifest.json` has the SHA-256 of every file, and says when, by whom and from which cluster the bundle was made. All times are UTC.

- **It holds personal data**: who asked, who approved, who has access. The files can only be read by the user who made them. The audit log in the bundle is that of the whole cluster, also with the events of other applications, because its chain can't be checked otherwise.
- `--since` is about the audit log. Everything else is as it is at that moment, not over the period.
- Part 1 of the summary has everything that is wrong at the time of collection, however long ago it began, and everything that was wrong for a while in the period. For that, the bundle also has the events from before the period that say how something still wrong at its start began. If the log doesn't reach back that far, the line has no beginning ("Until ...").
- Part 1 says what is known, not who is guilty. chorister puts a seal on what it checked or wrote itself, such as approvals. Something without one is not counted, and part 1 says when the key for the seals was made, because what was sealed with a lost key looks the same.
- Access that chorister gave is compared with its end and with the last event about it. Part 1 names access that goes on after its end, and access that the log doesn't know or has otherwise.
- Rights without a membership and components without a promotion are known from the controller. If it gave no sign of life for two hours, part 1 says so.
- What can't be read is named in the summary and the manifest, with the reason. The bundle is written all the same, but the command fails unless you add `--allow-partial`. A finding, such as an open path, is no failure of this command.
- **No passwords.** Secrets are never read. Values that may be secret are replaced by `***`, in the bundle and already in the audit log: environment variables, commands and arguments, HTTP headers, annotations and labels that people made up, logins and parameters in addresses, and the description of a change. Names stay. From other texts chorister takes out what looks like a password or a token, but it can't recognise every one: don't use one as a name or in a path. The checksum of a promoted change also covers the values that are left out, so whoever guesses a weak password could check the guess.
- Every request and approval in it is compared with the audit log: person, role, time, checksum, images and changed fields. One that the log doesn't know, or a request that is gone without an event, is under "What is wrong". What is older than the log is under "not checked". `verify` compares them again and fails on a difference.
- The command prints the digest of the manifest, which stands for the whole bundle. Give it to the auditor in another way than the bundle.

### An application that was deleted

The same command makes a bundle about an application that is gone, from the audit log alone. The summary says at the top who deleted it and when. It has what happened, what was wrong as far as chorister recorded it, who asked for and approved changes to production, and who had access from when to when. Who could reach what, the scans and the checks can't be shown any more, and the summary says that in each of these parts instead of calling them fine.

- Only the event `ApplicationDeleted` or `ApplicationGone` in a log without a gap shows a deletion. A name that nobody had is an error and gives no bundle.
- `ApplicationGone` means that somebody took the application away past chorister, for example by removing its finalizer while the webhooks were off. chorister notices that within a minute, or when it runs again. The summary says between which times it went and that nobody knows who did it. What was wrong then isn't called over, because the namespaces may still be there.
- `--since` has to reach back to before the deletion. The error says how many days that takes. The summary says so if the application is older than the period.
- It also works after `chorister uninstall`, while nobody deletes the namespaces `cho-system` and `cho-monitoring`. Nothing in the cluster says then where the log is, so say it: `--loki-url http://localhost:3100` with the port-forward above. `uninstall` prints the commands, also without `--confirm`. `admin audit` and `admin audit verify` have the same flag.
- `verify` looks for the deletion in the log of the bundle: the application, the person, the time and the number of the event. Exactly the files that need the live application may be missing.
- If a new application has the name, you get the bundle of the new one, and its summary names the old one with the number of the event. `--deletion NUMBER` collects the old one. `verify` fails on that bundle without `--allow-partial`, so that nobody takes it for evidence about the application that is there now.

You need the rights that `admin access` needs, and must be able to read chorister's own resources and ConfigMap `chorister-audit-head` in `cho-system`.

#### Cleaning up after an application that is gone

After `ApplicationGone` the namespaces of the application are still there, with everything in them, and chorister looks after them no more. To clean up, make the ChoApplication again under the same name, with all the domains it had. chorister takes the namespaces back. Then delete it in the ordinary way:

```bash
kubectl get namespace -o custom-columns='NAME:.metadata.name,OWNER:.metadata.annotations.chorister\.dev/owner' | grep 'ChoApplication/cho-system/shop$'
kubectl apply -f shop.yaml
kubectl wait --for=jsonpath='{.status.domainNamespaces.pay}' choapplication/shop -n cho-system --timeout=2m
chorister admin app delete shop --confirm
```

The first command lists what is left: `shop-pay` is the domain `pay`. A domain that the new application doesn't have keeps its namespace; then do it again with that domain. Don't delete the namespaces by hand: this way chorister makes a last backup of a database first, if there is a bucket, and the audit log says who deleted what.

### Checking a bundle

```bash
chorister admin evidence verify myproduct.tar.gz --digest sha256:5c4c...
```

This asks no cluster and no network. It fails if a file was changed, added, removed or swapped, if the summary says something else than the other files, or if the audit log has a gap or a changed event. The last part of the summary tells the reader how to do this. It also fails if the bundle says that something is missing, unless you add `--allow-partial`.

Without `--digest` or `--public-key` (below) the result is `Unverified` and the command fails: everybody can make a bundle that fits together. If you only want to know whether the files fit together, for example after copying them, add `--allow-unknown-origin`.

| It shows | It doesn't show |
|---|---|
| With `--digest`: this is the bundle whose digest you were given | With `--allow-unknown-origin`: who made it |
| With `--public-key`: whoever has the private key signed it | That whoever collected it is honest, or that the cluster told the truth |
| The audit log has no gap from its first event in the period to the last one the cluster knew of | What happened before the first event, and whether somebody removed an older log. The output names the time |
| The summary says what the files say | That everything is fine: findings are at the top of the summary |

To sign, make an Ed25519 key once, and give the public key to the auditor before the audit:

```bash
openssl genpkey -algorithm ed25519 -out collector.key
openssl pkey -in collector.key -pubout -out collector.pub
chorister admin evidence collect --app myproduct --sign-key collector.key --output myproduct.tar.gz
chorister admin evidence verify myproduct.tar.gz --public-key collector.pub
```

An auditor who doesn't trust chorister either can unpack the bundle and use `openssl pkeyutl -verify -pubin -inkey collector.pub -rawin -in manifest.json -sigfile manifest.json.sig`, and `sha256sum` for the files in the manifest. A bundle can only be checked by a version of chorister that writes the same format; the error names the version that made it.

## Encryption

chorister doesn't encrypt anything itself. For domains with `sensitivity: confidential` or `restricted` it checks that the platform does.

### Between nodes

Cilium can encrypt what pods send to pods on other nodes, for the whole cluster. The nodes need a kernel with WireGuard (Linux 5.6 or newer, nearly always there) and UDP port 51871 open between them. With Helm, using the version and values you installed Cilium with:

```bash
helm upgrade cilium cilium/cilium --version <version> -n kube-system --reuse-values \
  --set encryption.enabled=true --set encryption.type=wireguard
kubectl -n kube-system rollout restart daemonset/cilium
```

IPsec works too, see [Cilium's documentation](https://docs.cilium.io/en/stable/security/network/encryption/).

Every five minutes the controller asks each node what it runs. An application with a sensitive domain is `Ready` only while all of them encrypt:

| `TrafficEncrypted` | Reason | Meaning |
|---|---|---|
| `True` | `Encrypted` | Every node encrypts |
| `False` | `NotEncrypted` | At least one node says that it doesn't. The message names it |
| `Unknown` | `CannotTell` | A node has no Cilium agent that is ready, or this isn't Cilium |

This is a check, not a lock: traffic goes on when encryption is off. The check `traffic-encrypted` in `chorister admin compliance report` asks the nodes again, and fails when one doesn't encrypt.

What Cilium leaves in clear: traffic between pods on the same node, to and from a node itself and pods on its network, and what enters or leaves the cluster. If that isn't enough for your data, use TLS in the services as well.

### At rest

chorister can't see whether a disk is encrypted, so it goes by what its StorageClass says. Either the class asks its driver for it, which counts for the drivers of AWS EBS, Ceph (also with Rook), Longhorn, Alibaba Cloud disks, Scaleway and IBM Cloud VPC:

```yaml
parameters:
  encrypted: "true"
```

or you declare it. Google Cloud and Azure encrypt every managed disk and their classes don't mention it. Any other driver needs this too, also with `encrypted: "true"`: a driver that doesn't know the parameter ignores it without a word and makes a plain disk. Do this only if it's true, because chorister and the compliance report take your word for it:

```bash
kubectl annotate storageclass <name> storageclass.kubernetes.io/is-encrypted=true
```

If the parameter says `"false"`, or `"true"` with one of the drivers above, the annotation doesn't count. Making encrypted volumes and keeping their keys is up to the platform.

| Domain | A database, queue, cache with persistence, or block and file storage |
|---|---|
| `confidential`, `restricted`, and sandboxes of them | Isn't created until its class is known to encrypt. `Ready` is `False` with the reason `DiskNotEncrypted` |
| Others | Is created. The condition `DiskEncrypted` is `False` or `Unknown` when the class doesn't encrypt or doesn't say |

A cache or storage uses the `storageClass` in its spec. Without one, a sensitive domain gets the default class if that encrypts, else another one that does. Databases do the same in every domain.

A volume can't change its class. When a domain becomes sensitive while its data is on a plain disk, chorister says so, leaves what runs alone, and applies no further changes to it until the data has moved.

Not checked: object storage, backups, the volume of the audit log, and the disks of the nodes, where containers keep temporary files.

## Documentation

- [Architecture Decisions](ARCHITECTURE_DECISIONS.md) — canonical command surface, safety model, target architecture, CRD schemas, component stack
- [Security and Compliance](SECURITY_COMPLIANCE.md) — what each profile changes, what the compliance report checks and which controls that supports, and what isn't built
- [Implementation Status](STATUS.md) — the living, honest state of the implementation: what works end-to-end, known gaps, and open product decisions

---

## Status

chorister is in early development. See [ROADMAP.md](ROADMAP.md) for the implementation plan.
