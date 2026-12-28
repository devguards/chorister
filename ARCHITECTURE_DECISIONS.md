# Architecture Decisions

For people who work on chorister: why chorister is built like this, and what it is meant to become. Not all of it is built. To use it, begin with [the documentation](docs/README.md).

Foundational design choices for chorister — an opinionated infrastructure platform that runs as a K8s operator, with sandbox-first workflow, deterministic promotion, and compliance built in.

Unless marked as deferred or MVP-only, this document describes the target end-state architecture. It is the canonical source for command semantics and production safety guarantees.

**Core invariant: chorister is a K8s operator.** Users submit DSL as CRDs (or via CLI). The chorister controller reconciles CRDs directly into K8s-native resources, operator CRDs (StackGres, Cilium, etc.), and — only for cloud resources like object storage — kro ResourceGraphDefinitions. K8s is the control plane. etcd is the state store. The CLI is a thin client — it creates/updates CRDs and watches status.

---

## Table of Contents

1. [Overview & Core Philosophy](#1-overview--core-philosophy)
2. [Hierarchy: Application, Domain, Components](#2-hierarchy-application-domain-components)
3. [Platform Target: K8s-Only](#3-platform-target-k8s-only)
4. [Component Stack](#4-component-stack)
5. [State & Reconciliation Model](#5-state--reconciliation-model)
6. [Blueprint Artifact Format](#6-blueprint-artifact-format)
7. [DSL / Input Format](#7-dsl--input-format)
8. [Provider / Plugin Architecture](#8-provider--plugin-architecture)
9. [Resource Types & Compilation Targets](#9-resource-types--compilation-targets)
10. [Network & Security Model](#10-network--security-model)
11. [Identity & Access Control](#11-identity--access-control)
12. [Audit, Compliance & Approval Gates](#12-audit-compliance--approval-gates)
13. [Observability](#13-observability)
14. [Real-time Feedback](#14-real-time-feedback)
15. [Naming & Resource Identity](#15-naming--resource-identity)
16. [Secret Management](#16-secret-management)
17. [Platform Gaps & Deferred Decisions](#17-platform-gaps--deferred-decisions)
18. [Multi-cluster & Scaling Path](#18-multi-cluster--scaling-path)
19. [Implementation Timeline](#19-implementation-timeline)
20. [Stateful Resource Deletion Safety](#20-stateful-resource-deletion-safety)
21. [Controller Upgrade & CRD Versioning](#21-controller-upgrade--crd-versioning)
22. [Sandbox Lifecycle & FinOps Quotas](#22-sandbox-lifecycle--finops-quotas)
23. [Resource Sizing Model](#23-resource-sizing-model)

---

## 1. Overview & Core Philosophy

### Architecture

```
┌────────────────────────────────────────────────────────────┐
│  chorister CLI  (thin client)                              │
│  • Creates/updates chorister CRDs on cluster               │
│  • Watches status (K8s Watch API → TUI/UI)                 │
│  • No compilation logic — just CRD CRUD + watch            │
└───────────────────────┬────────────────────────────────────┘
                        │ kubectl apply (CRDs only)
                        ▼
┌────────────────────────────────────────────────────────────┐
│  K8s Cluster                                               │
│                                                            │
│  chorister controller (runs on cluster)                    │
│       │  • Reconciles CRDs → K8s resources directly         │
│       │  • Validates & enforces compliance guardrails        │
│       │  • Reconciles ChoDomainMembership → RoleBindings     │
│       │  • Reconciles ChoPromotionRequest → approval gates   │
│       │                                                     │
│       ├──► K8s native ── Deployment, Service, NetworkPolicy │
│       ├──► Operators ── StackGres, Cilium                   │
│       └──► kro ── cloud resources only (object storage)     │
└────────────────────────────────────────────────────────────┘
```

### What chorister does NOT build

- ❌ Cloud resource provisioning APIs (delegated to kro/Crossplane for object storage, etc.)
- ❌ Auth server (OIDC IdPs), security scanners (OPA/Trivy), CI/CD, observability UI (Grafana)

### Deployment model

Two components:

1. **chorister controller** — Deployment in `cho-system`. Watches CRDs, reconciles them directly into K8s resources and operator CRDs. For cloud resources (object storage), delegates to kro/Crossplane. Deploys the observability stack from the `ChoCluster`. It installs no operators: those belong to the platform team, and the status of the `ChoCluster` says what is missing.
2. **chorister CLI** — thin client. Creates CRDs, watches status. No compilation logic.

```bash
$ chorister setup   # installs ONLY: controller + CRDs into cho-system
                    # controller reads ChoCluster CRD → deploys the LGTM stack,
                    # and says in status.requirements which operators are missing
```

Why the controller doesn't install operators: an operator also needs its own kinds, rights and webhooks, and its project already has a way to install all that. An earlier version made only the Deployment, and none of them could work. So chorister looks whether what it uses is there and works, and says so.

Why the controller deploys the observability stack (not the CLI):
- Stack IS desired state — if a part of it gets deleted, the controller makes it again
- `chorister setup` is idempotent (just a CRD). Upgrades = update ChoCluster CRD
- CLI stays truly thin — no Helm, no templating

### Two environments: sandboxes + production

| Environment | Count | Who modifies | How |
|---|---|---|---|
| **Sandbox** | Many per domain | Developer (owner) | `chorister apply` directly |
| **Production** | One per domain | Controller only | **Only via approved ChoPromotionRequest** |

**Core safety invariant:** the components in production can only be modified by the controller after an approved `ChoPromotionRequest`. What the ChoApplication itself says (`consumes`, `supplies`, `links`, policies) closes ways as soon as somebody who may edit it writes it. What opens a way, or makes the protection or the approvals weaker, holds only after somebody else has approved it (`ChoOpeningRequest`). No `chorister apply` to prod. chorister-managed RBAC does not grant human write access to production namespaces. Any break-glass cluster-admin access outside chorister is outside this contract.

### CLI design: persona-based

```bash
# ─── PLATFORM ADMIN (org-admin) ── rare ──────────────────────────
$ chorister setup                    # bootstrap controller
$ chorister login                    # OIDC authentication
$ chorister admin app create         # create ChoApplication
$ chorister admin app set-policy     # update compliance/HA/promotion policy
$ chorister admin domain create      # create domain
$ chorister admin member add/remove/list
$ chorister admin compliance report

# ─── DOMAIN OWNER (domain-admin) ── weekly ───────────────────────
$ chorister approve/reject <id>      # approve/reject ChoPromotionRequest
$ chorister promote <domain>         # create ChoPromotionRequest
$ chorister requests                 # list pending promotions
$ chorister status <domain>          # domain health across envs

# ─── DEVELOPER ── daily, sandbox-scoped ──────────────────────────
$ chorister apply                    # apply DSL to sandbox (always sandbox)
$ chorister sandbox create/destroy/list
$ chorister diff                     # compare sandbox vs prod
$ chorister status / logs / export
```

| Safety rail | Enforcement |
|---|---|
| `chorister apply` always targets sandbox | CLI default. No `--env prod` flag exists. |
| Production only via `chorister promote` | Only the controller ServiceAccount writes production resources. |
| Promotion requires approval | Controller enforces the promotion policy of the ChoApplication. |
| Sandbox ownership | Developer can only modify their own sandboxes. |

**Server-side compilation** — single source of truth for compiler version, continuous reconciliation, validation with full cluster context, CLI stays simple.

---

## 2. Hierarchy: Application, Domain, Components

```
Organization (the cluster, implicit)
  └── Application (product + policy boundary)
       └── Domain (bounded context, one team, one K8s namespace)
            └── Components (compute, database, queue, cache, storage, network)
```

| Concept | Scope | Owner | Example |
|---|---|---|---|
| **Application** | Product + policy boundary | Engineering leadership | "mycompany" (startup) or "retail-banking" (enterprise) |
| **Domain** | Bounded context (DDD) | One team | "payments", "orders", "auth" |
| **Components** | Technical resources in a domain | Same team | `compute "api"`, `database "ledger"`, `queue "events"` |

### Application = policy boundary

Startup: one Application. Enterprise: 3-5 (different products with different compliance/HA needs).

Domains inherit all policy from their Application:

| Policy | Set at Application level |
|---|---|
| Compliance profile | `essential` / `standard` / `regulated` (what each changes: `SECURITY_COMPLIANCE.md`) |
| HA strategy | single-cluster, hot-cold, active-active |
| Promotion policy | required approvers, security scan gates, ticket refs |
| Resource quotas | default CPU/memory/storage per domain |
| Internet egress ceiling | approved external APIs |
| Internet ingress ceiling | approved IdPs, anonymous route policy |

### Domain = bounded context, NOT component

| ✅ Domain | ❌ Not a domain |
|---|---|
| payments, orders, auth, billing, inventory | api, worker, frontend, database |

### DSL example

```
application "myproduct" {
  domain "payments" {
    owners      = ["team-payments@company.com"]
    sensitivity = "confidential"

    consumes "auth"   { services = ["api"]; port = 8080 }
    consumes "orders" { services = ["api"]; port = 8080 }
    supplies          { services = ["api"]; port = 8080 }

    compute "api"     { image = "payments-api:latest"; replicas = 3 }
    compute "worker"  { image = "payments-worker:latest"; replicas = 2 }
    database "ledger" { engine = "postgres"; size = "medium"; ha = true }
    queue "events"    { type = "nats" }
    cache "sessions"  { size = "small" }
  }

  domain "auth" {
    owners      = ["team-identity@company.com"]
    sensitivity = "restricted"

    supplies { services = ["api"]; port = 8080 }

    compute "api"    { image = "auth-api:latest"; replicas = 3 }
    database "users" { engine = "postgres"; size = "medium"; ha = true }
    cache "tokens"   { size = "medium" }
  }
}
```

### `consumes` + `supplies` contract

Controller enforces during reconciliation:
1. **Supply/consume match** — a service, port or domain that the supplier doesn't declare stays closed, and the application's `Valid` condition says what to change. Its other paths stay open. The webhook refuses a spec with such a problem when it is created, and a change that adds one. Old problems never block a change, and an application can always take back what it supplies.
2. **No undeclared access** — NetworkPolicy blocks undeclared traffic
3. **Cycle detection** — cycles = reconciliation error
4. **Service and port enforcement** — only the declared port, only on the pods of the declared services. A service name is the name of a compute, database, cache or queue. The last three always have their own port, which the consumer names. In a database others can only read, unless `supplies.databases` says that they may write. A restricted domain can't supply a database, cache or queue, because those don't speak HTTP. Such a supply stays closed and `Valid` says so.

### Access policy levels

| Level | Enforced by | When |
|---|---|---|
| **Level 1** (service) | K8s NetworkPolicy | Always (minimum). |
| **Level 2** (HTTP only) | Cilium L7 CiliumNetworkPolicy | Always for `restricted` domains, and only for those. |

Level 2 replaces the Level 1 ingress policy for callers from other domains and applications. They reach the declared services on the declared port, and the proxy answers anything that isn't HTTP/1.1 or newer itself (400, or 426 for HTTP/1.0). The exception is a WebSocket: after the service accepts it, the proxy passes on any bytes both ways. Every method and path is allowed, because the spec has no field to name them. Traffic within the domain is not filtered. A `ChoNetwork` with ingress on the supplied port of a restricted domain is refused, because it would cancel the rule.

When a path closes, connections that are already open stop too. Cilium checks each packet, not only the first one of a connection. Seen with 1.18.4, directly and through the proxy: nothing more arrives in either direction, while the two ends are not told and wait for their own timeout. This is Cilium's behaviour; the NetworkPolicy API leaves it open, so another network plugin needs its own check.

### Data sensitivity classification

Domain-level, not per-resource. The domain IS the sensitivity boundary.

| Level | Controller enforces |
|---|---|
| `public` / `internal` (default) | Standard protections: NetworkPolicy, RBAC, audit. |
| `confidential` | + volumes only from a StorageClass that is known to encrypt. |
| `restricted` | + Level 2 access policy required, nothing comes in from the internet, ChoDomainMembership expiry enforced, access review reminders. |

> **Encryption at rest is required for sensitive data, not provided.** Disks and keys are the platform's. A confidential or restricted domain, and a sandbox of one, gets no database, queue, persistent cache or storage until the StorageClass is known to encrypt. Other domains get it with a warning in the condition `DiskEncrypted`. Backups and object storage aren't checked.

> **Encryption between nodes is checked, not set.** It is a setting of Cilium for the whole cluster (WireGuard or IPsec), so it stays the platform's. Every application is `Ready` only while every node encrypts, and no promotion into production begins before that. What is open or runs isn't stopped: a node that starts anew says nothing for a moment, and that must stop nobody. In a cluster with one node nothing goes from node to node, so nothing waits there. There are no certificates and no mTLS between pods: who may talk to whom is up to the network rules. See [docs/encryption.md](docs/encryption.md).

Application compliance profile sets the org baseline. Domain `sensitivity` can only escalate above it, never weaken it.

### Cross-application links via Gateway API

**Current behaviour.** A link goes straight from the pods of the consumer domain to the pods of the services the target supplies, on that one port. It opens only when both applications declare it:

- the consumer has a `links` entry with the target, its domain and port, and
- the target lists the application and domain in `supplies.consumers` of that domain.

Both applications live in the same namespace. If either side removes its half, the link closes. The condition `LinksReady` on the consumer says for each link whether it is open and, if not, what to change. A link counts as open only when the target has written its policy too. A link has no login, no rate limit and no circuit breaker, and no fields for them: nothing would enforce them without a gateway in between.

**Open question.** The rest of this section is the original design, with the internal gateway in between. No gateway is deployed today, and whether links should go through one is not decided (see `CHECKLIST.md`).

Cross-app traffic always routes through the internal gateway, never direct pod-to-pod.

| | `consumes` (intra-app) | `link` (cross-app) |
|---|---|---|
| Traffic path | Direct pod-to-pod (NetworkPolicy) | Through internal gateway |
| Auth | None enforced by infra | Gateway-enforced (JWT/API key) |
| Rate limiting | Not needed | Required (CiliumEnvoyConfig) |
| Access control | NetworkPolicy namespace selectors | ReferenceGrant (supplier explicitly allows consumer) |

Compiles to: HTTPRoute (consumer) + ReferenceGrant (supplier) + CiliumNetworkPolicy (L7 auth) + CiliumEnvoyConfig (rate limit + circuit breaker) + NetworkPolicy (blocks direct cross-app).

### K8s mapping

```
Application "myproduct"       → label: chorister.dev/application=myproduct
Domain "payments"              → Namespace: myproduct-payments
                                 Labels: chorister.dev/application=myproduct, chorister.dev/domain=payments
                                 NetworkPolicy: only declared consumes/supplies traffic
```

### ChoApplication CRD

```yaml
apiVersion: chorister.dev/v1alpha1
kind: ChoApplication
metadata:
  name: myproduct
  namespace: cho-system
spec:
  owners: ["cto@company.com"]
  policy:
    compliance: regulated      # essential | standard | regulated
    auditRetention: 2y
    ha:
      strategy: hot-cold
      clusters: { primary: gke-us-east1, failover: eks-us-east-1 }
    promotion:
      requiredApprovers: 1
      allowedRoles: [domain-admin, org-admin]
      requireSecurityScan: true
      requireTicketRef: false
    quotas:
      defaultPerDomain: { cpu: "16 cores", memory: "32Gi", storage: "100Gi" }
    network:
      egress:
        allowlist:
          - host: api.stripe.com
            port: 443
            criticality: high
            expectedLatency: 200ms
            alertOnErrorRate: 5%
          - host: hooks.slack.com
            port: 443
            criticality: low
      ingress:
        allowedIdPs:
          - issuer: "https://login.company.com"
            jwksUri: "https://login.company.com/.well-known/jwks.json"
        allowAnonymousRoutes: true
  domains:
    - name: payments
      owners: ["team-payments@company.com"]
      consumes: [{ domain: auth, services: ["api"], port: 8080 }]
      supplies: { services: ["api"], port: 8080 }
    - name: auth
      owners: ["team-identity@company.com"]
      supplies: { services: ["api"], port: 8080 }
  links:
    - name: capital-markets-data
      target: capital-markets     # its domain "pricing" must list {application: myproduct, domain: payments} in supplies.consumers
      targetDomain: pricing
      port: 8080
      consumers: ["payments"]
```

---

## 3. Platform Target: K8s-Only

chorister deploys everything on K8s. No Cloud SQL. No RDS. No Pub/Sub. Same manifests run on GKE, EKS, AKS, bare metal, your laptop.

| Reason | Detail |
|---|---|
| True portability | Same Blueprint runs anywhere K8s runs |
| Cost savings | StackGres is 3-5x cheaper than Cloud SQL |
| Solo dev scope | One compilation target, not N cloud APIs |
| No Crossplane trap | Cloud service abstraction needs hundreds of contributors |

**Rejected:** cloud-service compiler (N providers × M services), serverless containers (removes whole stack), wrap Terraform (BSL license, non-deterministic apply).

**Cloud-native exceptions** (cluster-level, trivially thin API):

| Exception | Why |
|---|---|
| Object storage (S3/GCS/Azure Blob) | 11 9's durability, zero ops |
| Container registry (GCR/ECR/ACR) | Zero ops, built-in scanning |

"I don't want to run Postgres on K8s" — chorister sets it up properly (Patroni auto-failover, PgBouncer, automated backups). If a team insists on Cloud SQL, they provision it outside chorister.

---

## 4. Component Stack

Opinionated choices — one per category, no menu:

| Category | Tool | Role |
|---|---|---|
| Cloud resource composition | kro (or Crossplane) | Cloud-only: object storage provisioning via cloud APIs. Not used for K8s-native or operator-managed resources. |
| PostgreSQL | StackGres | HA via Patroni, PgBouncer pooling, automated backups |
| Queues (standard) | NATS JetStream | Pub/sub, task queues, at-least-once delivery |
| Queues (streaming) | AutoMQ (Strimzi fallback) | Kafka-compatible, S3/GCS-backed |
| Cache | Dragonfly | Redis-compatible, multi-threaded |
| Networking | Cilium | CNI + kube-proxy replacement + Gateway API + NetworkPolicy + Hubble observability |
| TLS | Not decided for ingress | chorister makes and renews the certificate of its own webhooks itself. Nothing needs cert-manager |
| Policy | Admission policies of Kubernetes, and chorister's webhooks | K8s admission control |
| Runtime detection | Tetragon | eBPF syscall monitoring, file integrity (opt-in per compliance profile) |
| Observability | Grafana LGTM | Alloy + Mimir + Loki + Tempo → all on object storage |

`chorister setup` installs the controller. The controller deploys the observability stack from the `ChoCluster` and puts back what somebody deletes of it. The other tools in this table that aren't part of chorister's own Deployments (Cilium, StackGres, Tetragon, the Gateway API) are installed by the platform team, before or after; `chorister admin cluster requirements` prints what is missing and a command to install it.

### Direct reconcilers vs kro delegation

The controller uses **two reconciliation strategies** based on whether the target is reachable via the K8s API:

| Resource | Strategy | Why |
|---|---|---|
| Deployment, Service, Job, CronJob, HPA, PDB | Direct reconciler | Native K8s resources — no indirection needed |
| StackGres SGCluster, SGPoolingConfig, SGBackupConfig | Direct reconciler | Operator CRDs — K8s API reachable |
| NATS StatefulSet/operator CRDs | Direct reconciler | K8s API reachable |
| Dragonfly Deployment | Direct reconciler | K8s API reachable |
| NetworkPolicy, CiliumNetworkPolicy, CiliumEnvoyConfig | Direct reconciler | K8s API reachable |
| Gateway API HTTPRoute, ReferenceGrant | Direct reconciler | K8s API reachable |
| Tetragon TracingPolicyNamespaced | Direct reconciler | K8s API reachable |
| RBAC RoleBindings | Direct reconciler | K8s API reachable |
| **Object storage (S3/GCS/Azure Blob)** | **kro / Crossplane** | **Requires cloud provider APIs — controller should not embed cloud SDKs** |

**Decision boundary:** "Can the controller create this resource with a K8s API client?" Yes → direct reconciler. No (requires cloud provider API) → delegate to kro/Crossplane.

This keeps the controller free of cloud SDK dependencies while still managing the full stack. If a team needs a cloud-managed database (Cloud SQL, RDS), they provision it outside chorister.

---

## 5. State & Reconciliation Model

```
CLI creates/updates CRDs (desired state in etcd)
  → controller watches, validates, reconciles
    → creates K8s resources directly (Deployments, Services, operator CRDs, etc.)
    → for cloud resources only: creates kro RGDs (object storage provisioning)
  → controller writes audit event to Loki (synchronous)
  → controller updates CRD .status (CLI watches via K8s Watch API)
```

| Aspect | Handled by |
|---|---|
| Desired state | etcd (K8s CRDs) |
| K8s-native resources | chorister controller (direct reconciliation) |
| Operator-managed resources | chorister controller → operator CRDs (StackGres, Cilium, etc.) |
| Cloud resources | kro/Crossplane (object storage, container registry) |
| Watch/notify | K8s informers (HTTP/2 streaming, millisecond propagation) |

**Why direct reconcilers for most resources:** The controller already has a K8s client. Creating a Deployment or an SGCluster via the K8s API is a single API call. Routing through kro RGDs adds indirection (RGD → kro reconciler → K8s API) with no functional benefit for resources the controller can manage directly. Direct reconcilers are simpler to debug, test, and reason about.

**Why kro/Crossplane for cloud resources:** Object storage (S3/GCS/Azure Blob) requires cloud provider APIs. Embedding AWS/GCP/Azure SDKs in the controller would bloat the binary, add authentication complexity, and create a maintenance burden across provider versions. kro or Crossplane already solve this with provider plugins.

**Rejected:** kro for all resources (unnecessary indirection for K8s-native resources), own state file (Terraform's worst parts), cloud APIs as source of truth (slow, no diffs).

---

## 6. Blueprint Artifact Format

The controller reconciles each domain’s CRDs into K8s resources applied directly to the cluster. For cloud resources, kro RGDs are used:

```
k8s/                                  # direct reconciler output
  namespace.yaml
  networkpolicy.yaml
  deployment-api.yaml
  service-api.yaml
  sgcluster-main.yaml                 # StackGres operator CRD
  ciliumnetworkpolicy-egress.yaml
kro/                                  # cloud resources only
  rgd-storage-uploads.yaml            # kro RGD for object storage
```

All standard K8s manifests: `kubectl get` works, compiled state visible in CRD `.status`, exportable for GitOps via `chorister export`.

---

## 7. DSL / Input Format

| Format | Pros | Cons |
|---|---|---|
| YAML | No parser, universal | Verbose, no types |
| CUE | Typed, Go-native, constraints built-in | Learning curve |
| Custom DSL (HCL-like) | Clean syntax, full control | Build parser, no editor support |

Examples elsewhere in this document use HCL-like pseudo-syntax to illustrate the resource model. The committed decision is server-side compilation; the concrete authoring format for the first implementation remains open.

**Recommendation: CUE or YAML — decide Week 1.** Compiler sits between DSL and Blueprint; swapping DSL doesn't change anything downstream.

CUE guardrails example:

```cue
database: [Name=_]: {
    backups: "daily" | "hourly" | "continuous"  // cannot be empty
    _network: "private"                          // hidden, always private
}
```

---

## 8. Provider / Plugin Architecture

```go
type Provider interface {
    Name() string
    Compile(resource Resource, env Environment) ([]Manifest, error)
    Validate(resource Resource, env Environment) []ValidationError
    PreFlight(manifests []Manifest, env Environment) []PreFlightError
}
```

Day 1 provider: `k8s`. Runs inside the controller. Adding a resource type = implementing `Compile()` for that resource. User-facing CRD is always `ChoDatabase`, `ChoCompute`, etc.

---

## 9. Resource Types & Compilation Targets

6 resource types, each compiles to K8s manifests only.

| Resource type | Variant | K8s target |
|---|---|---|
| `compute` | long-running | Deployment + Service + HPA + PDB |
| `compute` | scale-to-zero | TBD (Knative / KEDA / GKE Autopilot) |
| `compute` | job | Job / CronJob |
| `compute` | GPU | Job or Deployment + `nvidia.com/gpu` limit |
| `database` | postgresql | StackGres SGCluster + SGPoolingConfig + SGBackupConfig |
| `queue` | standard | NATS JetStream |
| `queue` | streaming | AutoMQ (Strimzi fallback) |
| `storage` | object | S3 / GCS / Azure Blob |
| `storage` | block/file | PVC |
| `cache` | — | Dragonfly Deployment + Service |
| `network` | — | NetworkPolicy + HTTPRoute + CiliumNetworkPolicy |

**Database HA:** single `ha = true` flag. `false` → 1 instance. `true` → 2+ with Patroni auto-failover. Never expose replication topology.

**Encryption at rest:** the controller selects an encrypted StorageClass if there is one. Without one, confidential and restricted domains get no database and others get a warning. No option to disable.

---

## 10. Network & Security Model

### 3-zone trust model

| Zone | Default | Auth |
|---|---|---|
| Intra-domain (same namespace) | ✅ Allow | None |
| Cross-domain (intra-app) | ❌ Deny | `consumes`/`supplies` → NetworkPolicy |
| Internet ingress | ❌ Deny | JWT required (not enforced yet, so not published) |
| Internet egress | ❌ Deny | Application-level allowlist |
| DNS | ✅ Allow | The cluster's DNS server, for names of the cluster and approved hosts → CiliumNetworkPolicy |
| Cross-application | ❌ Deny | Bilateral `link` + `supplies.consumers` → NetworkPolicy (gateway undecided) |

### Egress: application ceiling, domain selection

Application sets the approved external APIs. Domains select a subset by name; the port comes from the approval. If a domain references an unapproved API → compile error (even in sandbox). An application without an allowlist approves nothing.

Adding a new external API requires **two independent flows**: (1) platform admin adds to application allowlist, and somebody else approves that, (2) domain promotes with the new egress declaration. Separate CRDs, separate approvals.

### Ingress: auth-required by default

If `from = "internet"`, JWT auth is mandatory unless every route is explicitly marked `auth = "none"`, which the Application has to allow with `allowAnonymousRoutes: true`. The IdP must be in the Application's `allowedIdPs`.

```
network "api-boundary" {
  ingress {
    from = "internet"; port = 443
    auth { jwt { jwks_uri = "..."; issuer = "..."; audience = ["..."] } }
    routes {
      "/api/*"           {}                             # auth required (default)
      "/api/admin/*"     { claims { role = "admin" } }  # auth + claim
      "/healthz"         { auth = "none" }              # explicit anonymous
      "/webhooks/stripe" { auth = "none", hmac = true } # webhook
    }
  }
}
```

Compiles to: Gateway API HTTPRoute + CiliumNetworkPolicy that lets in the gateway only.

**Not built yet: JWT, claims and HMAC.** Cilium's Gateway API has no setting for them. Until something checks them, only paths with `auth = "none"` are published, without wildcards, and `JWTEnforced` is False. A promotion tells its approvers which paths stay closed, and doesn't wait for them.

### Guardrails (compile errors)

- Internet ingress without auth block, unless every route has `auth = "none"`
- `auth = "none"` on any route without `allowAnonymousRoutes: true` in the Application
- Wildcard egress (`allow = ["*"]`)
- Egress to unapproved destinations

### Cilium as unified networking

Cilium replaces CNI + kube-proxy + gateway controller + NetworkPolicy enforcement + network observability in one DaemonSet. Native support on GKE ("Dataplane V2"), AKS ("Azure CNI Powered by Cilium"), and EKS (Helm install).

Cilium-specific CRDs used: CiliumNetworkPolicy (L7/JWT, FQDN egress), CiliumEnvoyConfig (rate limiting, circuit breaker).

### Egress health monitoring

Hubble captures per-FQDN egress metrics → Mimir stores → controller generates Grafana alerting rules from allowlist metadata (`criticality`, `expectedLatency`, `alertOnErrorRate`). Results in `ChoApplication.status.egressHealth`.

### Runtime threat detection (Tetragon)

| Compliance profile | Detection level | Overhead |
|---|---|---|
| `essential` + public/internal | Off (Hubble network monitoring only) | ~0% |
| `standard` | Network anomaly detection (Hubble alerting) | ~0% |
| `regulated` | Full Tetragon (syscall, file integrity, process exec) | ~1-2% CPU |
| Any profile + `restricted` | Full Tetragon | ~1-2% CPU |

Domains can opt-in explicitly: `runtimeDetection = "full"`.

Why Tetragon over Falco: same eBPF stack as Cilium, TracingPolicyNamespaced CRDs (policy-as-code; the kind without a namespace would be shared by all applications), events flow to same Loki pipeline.

---

## 11. Identity & Access Control

### 3-layer model

```
Layer 1: Authentication — OIDC IdP (external)
Layer 2: Authorization — ChoDomainMembership CRDs
Layer 3: Enforcement — K8s RBAC + NetworkPolicy
```

No user database. OIDC IdP = identity. etcd (CRDs) = authorization. K8s RBAC = enforcement.

### RBAC roles

| Role | Sandbox | Production |
|---|---|---|
| org-admin | admin (all sandboxes) | view |
| domain-admin | admin (all sandboxes) | view |
| developer | edit (own sandboxes only) | view |
| viewer | view | view |

Human roles are read-only in production namespaces. Platform-level administration happens through `cho-system` and other control-plane objects, not by writing workload resources in production namespaces.

### ChoDomainMembership CRD

```yaml
apiVersion: chorister.dev/v1alpha1
kind: ChoDomainMembership
metadata:
  name: alice-payments
  namespace: cho-system
spec:
  application: myproduct
  domain: payments
  identity: alice@company.com
  role: developer
  source: oidc-group          # "manual" | "oidc-group"
  oidcGroup: "team-payments"
  expiresAt: "2026-07-14T00:00:00Z"
```

Controller watches ChoDomainMembership → creates K8s RoleBindings.

### Automated access deprovisioning

| Mechanism | What it solves |
|---|---|
| **OIDC group sync** | Employee leaves IdP group → controller deletes membership + RoleBindings |
| **TTL/expiry** | Safety net if group sync fails |
| **Manual audit** | `chorister admin member audit` flags stale accounts |

For `restricted` domains or `regulated` applications, `expiresAt` is required on all memberships.

---

## 12. Audit, Compliance & Approval Gates

### Two audit logs

| Log | Records | Storage |
|---|---|---|
| chorister intent log | Who promoted, who approved, what DSL was compiled | Loki (object storage, default 2y retention) |
| K8s audit log | Actual API calls, resource mutations | K8s-native |

Intent log is **controller-driven and synchronous** — if Loki rejects the write, reconciliation fails. While chorister's webhooks run, no edit goes past it; an administrator can take them away, and that is an event too (`WebhooksMissing`). Only closing doesn't wait for the write: a person's access is taken away and undeclared network paths are closed first, and recorded as soon as Loki takes it.

### Security scanning: aggregate, don't build

| Layer | Tool | Integration |
|---|---|---|
| Policy-as-code | Pod Security levels, admission policies of Kubernetes, chorister's webhooks | K8s admission. Gatekeeper isn't used |
| Image scanning | Trivy / Grype | chorister reads scan results before promote |
| Continuous scanning | Controller, one image at a time | `standard`+: daily re-scan of deployed images → ChoVulnerabilityReport CRDs |
| Cluster hardening | kube-bench | Periodic CronJob. Results in ChoCluster.status.cisBenchmark (not built: nobody collects them) |

### ChoPromotionRequest

```yaml
apiVersion: chorister.dev/v1alpha1
kind: ChoPromotionRequest
metadata:
  name: payments-prod-042
  namespace: cho-system
spec:
  application: myproduct
  domain: payments
  sandbox: alice
  requestedBy: alice@company.com
  diff: |
    compute/api-server: replicas 2 → 3
    database/orders-db: tier small → medium
  externalRef: "JIRA-4521"
status:
  phase: Pending  # → Approved → Executing → Completed / Rejected / Failed
  approvals:
    - approver: bob@company.com
      role: domain-admin
      approvedAt: "2026-04-13T14:30:00Z"
```

How many approvals, and of which roles, is in `policy.promotion` of the ChoApplication. Sandboxes are free. A promotion always requires at least one approval, of somebody else than who asked. Not configurable — platform invariant.

### Incident response: service health baseline

chorister detects and responds to service degradation — not full incident management (use PagerDuty/Opsgenie for that).

| Signal | Controller action |
|---|---|
| Pod crash loops | Flag domain as Degraded, emit Grafana alert |
| Deployment stalled | Degraded + block further promotions |
| Database unhealthy | Flag, alert, trigger backup verification |
| Egress provider degraded | Flag in status.egressHealth, alert |
| New CVE in running image | Flag in status.vulnerabilities, alert |

Lifecycle: `chorister admin isolate` (close the network of the domain in both directions, freeze promotions) → investigate → `chorister promote --rollback` or fix forward → `chorister admin unisolate`.

---

## 13. Observability

Grafana LGTM on object storage. Not a chorister resource type — users interact with Grafana directly.

| Component | Role | Storage |
|---|---|---|
| Grafana Alloy | Collection agent | Stateless |
| Mimir | Metrics (Prometheus-compatible) | Volume, and object storage if there is one |
| Loki | Logs + audit events | Object storage |
| Tempo | Distributed tracing. Not built: nothing sends traces, so chorister doesn't run it | Object storage |
| Grafana | Dashboards + alerting | ConfigMap |

All backends share one object storage bucket. Default retention: 30d metrics, 14d logs, 7d traces (configurable).

---

## 14. Real-time Feedback

kro uses real K8s informers (HTTP/2 streaming, not polling) for cloud resources it manages. For directly-reconciled resources, the controller uses its own informers. Status changes propagate in milliseconds:

```
Operator updates resource.status = "Ready"
  → K8s Watch event → kro updates parent .status
  → CLI watching → TUI renders
```

```
$ chorister apply --domain payments --sandbox alice

  Namespace payments--alice          ✓ created (0.1s)
  Deployment api                     ✓ 1/1 ready (4.2s)
  SGCluster main-db                  ⏳ creating... (1m23s)
  NatsCluster events                 ✓ ready (2.1s)
  SGCluster main-db                  ✓ ready (5m12s)
  ✅ Sandbox alice ready!
```

---

## 15. Naming & Resource Identity

```
Resource:  {domain}--{resource-type}--{name}     # payments--compute--api
Namespace: {application}-{domain}                 # myproduct-payments; one owner, in annotation chorister.dev/owner
Sandbox:   {application}-{domain}-sandbox-{name}  # myproduct-payments-sandbox-alice
```

Production has no suffix. Sandboxes always have `-sandbox-{name}`. Names alone can still collide (a domain may be called `pay-sandbox-x`, two applications of one name can come past the webhook, which allows a name once in the cluster), so the annotation `chorister.dev/owner` on the namespace decides who may use it. chorister writes it when it creates the namespace. The first one has it, anybody else is refused, and so is a namespace without the annotation, whatever its labels say.

---

## 16. Secret Management

Blueprints declare typed secret slots. Each environment binds slots to a backend:

```yaml
secrets:
  - name: DATABASE_PASSWORD
    type: string
environments:
  production:
    secrets:
      DATABASE_PASSWORD:
        source: gcp-secret-manager
        ref: projects/myproject/secrets/payments-db-password/versions/latest
  sandbox:
    secrets:
      DATABASE_PASSWORD:
        source: k8s-secret
        ref: auto-generated
```

Backends: K8s Secrets (start here), GCP Secret Manager, AWS Secrets Manager, HashiCorp Vault.

---

## 17. Platform Gaps & Deferred Decisions

| Gap | Decision | Status |
|---|---|---|
| **DNS** | Wildcard DNS + Gateway API routing. Manual `*.company.com → <LB IP>` during setup. Who issues the certificates is open, so there is no HTTPS yet. | Open |
| **CI/CD** | Out of scope. `compute.source` is an image reference. chorister provides example CI configs. | Not MVP |
| **Backup/DR** | StackGres automated backups + Loki on object storage now. etcd backup + PVC snapshots post-MVP. | Partial |
| **GitOps** | Push-based for MVP (`chorister promote`). `chorister export` dumps compiled Blueprint for ArgoCD/Flux. | MVP |

---

## 18. Multi-cluster & Scaling Path

HA strategy is Application-level policy. `ha = true` on a component = HA within a cluster. `policy.ha.strategy` = HA across clusters.

| Strategy | Traffic | Data | Use case |
|---|---|---|---|
| single-cluster | All to one cluster | Local only | MVP, internal tools |
| hot-cold | Primary active, failover idle | Async replication | Production, RTO < 1h |
| active-active | Load balanced | Sync/conflict-resolution | Mission-critical |

**Growth path:** Phase 1 (MVP): single-cluster → Phase 2: hot-cold (same region, cross-cloud) → Phase 3: active-active → Phase 4: geographic distribution.

### Multi-cluster topology: Home Cluster + Remote Clients (Argo CD model)

One **home cluster** holds all chorister CRDs and runs the controller. The controller uses stored kubeconfig Secrets to reconcile workload resources onto remote clusters (sandbox clusters, production clusters, cell clusters). The CLI always talks to the home cluster.

```
┌─────────────────────────────────────────────────────────────┐
│  Home Cluster                                               │
│                                                             │
│  cho-system/                                                │
│    All chorister CRDs (ChoApplication, ChoCompute, etc.)    │
│    chorister controller                                     │
│    Secret: sandbox-pool-kubeconfig                          │
│    Secret: prod-cell-1-kubeconfig                           │
│                                                             │
│  Controller reconciles:                                     │
│    CRDs (home etcd) → resources on target cluster           │
│    using the appropriate remote K8s client                  │
└──────────┬──────────────────────────┬───────────────────────┘
           │ remote K8s API            │ remote K8s API
      ┌────▼──────┐              ┌─────▼──────┐
      │ Sandbox    │              │ Production │
      │ Cluster    │              │ Cluster    │
      └───────────┘              └────────────┘
```

### Why this model

| Criterion | Home + Remote Clients | Leader + Agent (pull) | Symmetric + Sync |
|---|---|---|---|
| Code change from single-cluster | **Small** — swap which `client.Client` applies workloads | Large — split every reconciler into plan + apply | Large — CRD replication + distributed coordination |
| New components | None | Agent binary per cluster | Sync layer |
| CLI change | Config file only | Config file only | User must pick cluster (confusing) |
| UX clarity | **One endpoint, always** | One endpoint | Ambiguous |
| Failure modes | Simple (home down = no new changes, workloads keep running) | Complex (sync lag, status propagation delay) | Complex (split-brain) |
| Existing precedent | Argo CD, Rancher, Crossplane | Flux, Argo Agent | K8s Federation v1 (deprecated) |

**Rejected alternatives:**
- **Leader + Agent (pull-based):** Requires splitting every reconciler into "plan" (leader) and "apply" (agent) halves, a new agent binary, and an intent/status sync protocol. Significant code change for marginal network security benefit.
- **Symmetric controllers + CRD sync:** Each cluster runs a full controller and holds its own CRDs. Users must know which cluster to target. Split-brain risk. kubectl-context confusion unsolved. Most code change for least clarity.

### How it works

1. **Cluster registry in ChoCluster.** Platform admin registers clusters with roles and kubeconfig Secrets:

    ```yaml
    apiVersion: chorister.dev/v1alpha1
    kind: ChoCluster
    metadata:
      name: cluster-config
    spec:
      clusters:
        - name: sandbox-pool
          role: sandbox
          secretRef: sandbox-pool-kubeconfig
        - name: prod-cell-1
          role: production
          secretRef: prod-cell-1-kubeconfig
        - name: prod-cell-2
          role: production
          secretRef: prod-cell-2-kubeconfig
    ```

2. **Controller uses a cluster-aware client factory.** Reconcilers read CRDs from the home cluster (always `r.Client`) and write workload resources to the target cluster's client. The target is derived from context: sandbox CRDs target the sandbox cluster, promoted production resources target the production cluster.

    ```go
    type ClusterClientFactory interface {
        ClientFor(clusterName string) client.Client  // remote cluster
        Local() client.Client                         // home cluster (CRDs)
    }
    ```

3. **CLI always talks to the home cluster.** `chorister login` stores the home cluster endpoint in `~/.config/chorister/config`. All chorister commands use this config, **never `~/.kube/config`**. kubectl continues to work independently for debugging any cluster.

    ```yaml
    # ~/.config/chorister/config
    current-context: production
    contexts:
      production:
        server: https://home-cluster-api:6443
        token: <from chorister login>
    ```

4. **Cell architecture falls out naturally.** Register additional production clusters as cells. The controller routes workloads to the appropriate cell based on Application policy or domain assignment.

### CLI decoupled from kubectl context

This is the key UX win. kubectl context and chorister endpoint are independent:

```bash
# kubectl points to sandbox cluster (for debugging)
$ kubectl config current-context
kind-sandbox-dev

# chorister always points to home cluster (set once via login)
$ chorister login https://home-api:6443
$ chorister apply --domain payments --sandbox alice   # hits home cluster
$ chorister promote payments                           # hits home cluster
$ chorister status payments                            # hits home cluster
```

No ambient state confusion. No risk of `chorister` accidentally targeting the wrong cluster because someone ran `kubectl config use-context`.

### SPOF mitigation

The home cluster being a single point of management (not a SPOF for workloads):
- If home is down, workloads on remote clusters **keep running** (K8s resources are already applied, operators continue reconciling).
- Only new applies/promotions are blocked — same as any control plane outage.
- Home cluster runs HA (multi-replica controller with leader election, which already exists).
- etcd backup of the home cluster captures all chorister state.

### Implementation approach

| Change | Scope | Phase |
|---|---|---|
| Add `clusters` field to ChoCluster spec | CRD schema | Phase 2 |
| `ClusterClientFactory` — builds remote clients from kubeconfig Secrets | New package (~100 LOC) | Phase 2 |
| Inject factory into reconcilers, use `ClientFor()` for workload writes | Reconciler plumbing | Phase 2 |
| `chorister login` stores endpoint in `~/.config/chorister/config` | CLI config | Phase 2 |
| CLI reads config file instead of `~/.kube/config` | CLI client.go | Phase 2 |
| Kubeconfig Secret rotation (watch + reconnect) | Controller lifecycle | Phase 2 |

MVP (Phase 1) remains single-cluster. The controller uses `r.Client` for everything. Phase 2 introduces the factory; single-cluster deployments are the degenerate case where the factory returns `r.Client` for all clusters.

---

## 19. Implementation Timeline

```
WEEK 1:
├── Decide: YAML vs CUE, Scale-to-zero engine
├── Define: chorister CRDs
├── Scaffold: Go project, controller, CLI skeleton
└── Setup: dev K8s cluster with StackGres + NATS + OIDC

WEEK 2:
├── Build: Controller core (watch CRDs, reconcile directly)
├── Build: K8s provider (compute → Deployment + Service + HPA)
├── Build: Controller audit (Loki writes on every reconciliation)
├── Build: CLI thin client (CRD CRUD + Watch API → TUI)
├── Build: ChoDomainMembership reconciler
└── Test: end-to-end compute flow

WEEK 3-4:
├── Build: database provider (→ StackGres)
├── Build: queue provider (→ NATS)
├── Build: network resource (→ NetworkPolicy + HTTPRoute + CiliumNetworkPolicy)
├── Build: Object storage → kro/Crossplane RGDs
└── Test: compute + database + network → working app

WEEK 5-6:
├── Build: Sandbox create/destroy
├── Build: Diff engine, Promote command
├── Build: Object storage provisioning
└── Test: full loop — sandbox → verify → diff → promote

WEEK 7-8:
├── Build: Guardrails (compile-time rejection)
├── Build: `chorister setup` (controller deploys the observability stack)
├── Build: ChoPromotionRequest approval flow
├── Polish: error messages, TUI, docs
└── Milestone: complete flow demo
```

---

## 20. Stateful Resource Deletion Safety

**Core safety invariant:** removing a stateful resource (database, queue, cache, storage) from the DSL and promoting must never cause immediate data loss. Stateful resources in production use an **archive lifecycle**, not soft-delete.

### Archive lifecycle

When a stateful resource is removed from the DSL, the controller does not delete it. It transitions the resource to `Archived` state.

```
Active → Archived (resource removed from DSL + promoted)
  → Archived for 30 days (left running with its data, but nothing new may use it)
    → Deletable (after retention period, explicit delete required)
```

| State | Data | Connections | Visible in status/UI | Billed/counted |
|---|---|---|---|---|
| `Active` | Read/write | Open | Yes, as active | Yes |
| `Archived` | Left as it is | Open, but a promotion that uses it fails | Yes, marked `archived` | Yes |
| `Deletable` | Left as it is | The same | Yes, marked `deletable` | Yes |
| `Deleted` | Gone (final backup snapshot retained) | N/A | No | No |

### Rules

1. **Promotion creates the archive.** Removing `database "ledger"` from the DSL and promoting transitions the production resource to `Archived`. The sandbox resource is deleted immediately (sandboxes are ephemeral).
2. **An archived resource blocks only what still uses it.** A promotion with a compute that names an archived database, queue or cache fails, before anybody approves, and says which compute and where. It counts as naming if an environment variable takes the credentials Secret, or if a variable, the command or the args hold its address. Two ways out: put the resource into the sandbox again, which brings it back with its data, or take out what refers to it. All other promotions of the domain go through. What chorister can't see, such as an address in a ConfigMap or in the image, doesn't stop a promotion, so the request (`status.content.archived`), `chorister approve` and the web page tell the approvers what is archived and how long it is kept at least.
3. **Bringing it back is a promotion.** One that has the resource again makes it `Active`, with its data and the new spec, also when it is `Deletable` already. It fails, before it copies anything, if the resource is being deleted or if there is no volume with its data: otherwise an empty database would start under the name of the old one.
4. **30-day retention is mandatory.** The controller enforces a minimum 30-day archive period before the resource becomes `Deletable`. Configurable upward at the Application level (`policy.archiveRetention`), never downward.
5. **Deletion is explicit.** After the retention period, the resource moves to `Deletable` but is NOT automatically deleted. A platform admin must run `chorister admin resource delete --archived <resource>` to finalize. This is an audited action.
6. **Final snapshot** (not built: until then a database with production data is only deleted after an administrator gave it up by name). On transition to `Deleted`, the controller takes a final backup snapshot (StackGres backup, NATS stream snapshot) to object storage. Snapshot retention follows the Application's `auditRetention` policy.
7. **Sandboxes are exempt.** Sandbox stateful resources are deleted immediately on sandbox destruction. No archive lifecycle — sandboxes are disposable by design.

### CRD status

```yaml
status:
  lifecycle: Archived          # Active | Archived | Deletable
  archivedAt: "2026-04-14T00:00:00Z"
  deletableAfter: "2026-05-14T00:00:00Z"
  finalSnapshotRef: "s3://backups/myproduct-payments/ledger/final-20260514.sql.gz"
```

### What this prevents

- Accidental `database "ledger"` removal deleting production data
- Renaming a resource (remove + add) silently dropping the old one
- Cascading failures from removing a dependency that other components still reference

**Rejected:** soft-delete (ambiguous — is it running or not?), immediate delete with confirmation prompt (CLI prompts are not safe for automation), garbage-collection timers (invisible countdown).

---

## 21. Controller Upgrade & CRD Versioning

### Controller upgrade: blue-green with version tags

Follows the Istio revision model. Two controller versions can coexist on the same cluster. Namespaces declare which controller version manages them.

```yaml
apiVersion: chorister.dev/v1alpha1
kind: ChoCluster
metadata:
  name: cluster-config
spec:
  controller:
    revisions:
      - name: "1-4"          # currently active
        tag: stable
      - name: "1-5"          # canary
        tag: canary
```

Namespaces are tagged with `chorister.dev/rev`:

```yaml
metadata:
  labels:
    chorister.dev/rev: "1-4"   # this namespace is managed by controller 1-4
```

### Upgrade procedure

**Not built yet:** `chorister admin upgrade` only records names in the ChoCluster. It neither deploys nor removes a controller, and it doesn't retag namespaces.

1. **Install new revision.** `chorister admin upgrade --revision 1-5` deploys the new controller alongside the old one. Both run simultaneously.
2. **Canary.** Retag one low-risk domain's namespace to `chorister.dev/rev: "1-5"`. The new controller picks it up; the old controller ignores it. Verify.
3. **Roll forward.** Retag remaining namespaces. `chorister admin upgrade --promote 1-5` retags all namespaces and sets the new revision as `stable`.
4. **Rollback.** If canary fails, retag namespace back. Old controller resumes. `chorister admin upgrade --rollback 1-5` removes the canary revision.
5. **Cleanup.** After all namespaces are on the new revision, remove the old controller deployment.

Each controller revision only reconciles namespaces matching its `chorister.dev/rev` label. Untagged namespaces default to the `stable` revision.

### CRD versioning

| Principle | Rule |
|---|---|
| **Backward compatible within a major** | New fields are additive with defaults. Existing fields are never removed or renamed within `v1alpha1` → `v1` lineage. |
| **Version bump = storage migration** | `v1alpha1` → `v1beta1` → `v1`. Each bump includes a conversion webhook. Old CRDs continue to work via conversion. |
| **No silent recompilation** | A controller upgrade that changes compiled output (e.g., different Deployment spec from the same DSL) must record the change in the audit log and show it in `chorister diff`. |
| **CRD schema validation** | Controller validates that its CRD schemas are compatible with existing resources on startup. Refuses to start if it would break existing CRDs, logs the incompatibility. |

### Compilation stability

The controller records a `compiledWithRevision` field in each resource's status. `chorister diff` shows when compiled output differs between the current controller and the running state, even if the DSL hasn't changed. This makes controller upgrades visible in the normal promotion flow.

---

## 22. Sandbox Lifecycle & FinOps Quotas

### Sandbox limits

Sandbox creation is governed by a **domain budget**, not a hard sandbox count. The budget is configurable at both Application and Domain level (domain overrides application default).

```yaml
apiVersion: chorister.dev/v1alpha1
kind: ChoApplication
metadata:
  name: myproduct
spec:
  policy:
    sandbox:
      defaultBudgetPerDomain: "$500/month"    # estimated cost ceiling for all sandboxes in a domain
      maxIdleDays: 7                            # auto-destroy after N days of no applies
      budgetAlertThreshold: 80                  # percent — warn domain owner
```

Domain-level override:

```yaml
domains:
  - name: payments
    sandbox:
      budget: "$1000/month"    # payments team gets a larger sandbox budget
      maxIdleDays: 14
```

### FinOps-based quotas

Rather than counting sandboxes or CPU cores, quotas are expressed as **estimated monthly cost**. The controller calculates sandbox cost from resource declarations:

| Resource | Cost model |
|---|---|
| `compute` | vCPU × hours + memory × hours (configurable rates in ChoCluster) |
| `database` | Instance size × hours + storage GB |
| `queue` | Instance count × hours |
| `cache` | Memory size × hours |

Platform admins set the per-unit rates in `ChoCluster.spec.finops.rates` to match their actual infrastructure costs (cloud bill, bare-metal amortization, etc.).

```yaml
apiVersion: chorister.dev/v1alpha1
kind: ChoCluster
metadata:
  name: cluster-config
spec:
  finops:
    rates:
      cpuPerHour: "$0.03"          # per vCPU-hour
      memoryGBPerHour: "$0.004"    # per GB-hour
      storageGBPerMonth: "$0.10"   # per GB-month
      postgresSmall: "$50/month"   # flat rate per size tier
      postgresMedium: "$150/month"
      postgresLarge: "$400/month"
```

### Behavior

| Event | Action |
|---|---|
| `chorister sandbox create` | Controller estimates cost of the sandbox spec. If domain total would exceed budget → reject with cost breakdown. |
| Budget at 80% (configurable) | Alert domain owner via status condition + Grafana alert. |
| Budget exceeded | Block new sandbox creation. Existing sandboxes continue running. |
| Sandbox idle > `maxIdleDays` | Controller destroys sandbox. Warns 24h before via status. |
| Domain owner requests increase | Update domain sandbox budget (requires org-admin if above application default). |

### Status visibility

```yaml
status:
  sandbox:
    activeSandboxes: 3
    estimatedMonthlyCost: "$340"
    budget: "$500/month"
    budgetUsagePercent: 68
```

This model lets a team with a $500 budget run one big sandbox or five small ones — their choice. It also sets the foundation for production FinOps reporting in later phases (same cost model, applied to production namespaces).

### What this prevents

- Runaway sandbox sprawl (forgotten sandboxes consuming cluster resources)
- Unfair resource distribution between teams
- Cost surprises from idle infrastructure

**Deferred:** production FinOps (cost attribution per domain, chargeback reports, showback dashboards). Same cost model, applied to production namespaces post-MVP.

---

## 23. Resource Sizing Model

A component has a `size`: small, medium or large. The sizes are fixed in chorister and the same in every cluster.

| | small | medium | large |
|---|---|---|---|
| Database: CPU, memory, volume | 1, 2 GB, 10 GB | 2, 4 GB, 50 GB | 4, 8 GB, 200 GB |
| Queue and cache: CPU, memory (requested) | 0.1, 128 MB | 0.25, 512 MB | 0.5, 1 GB |

- Without a size it is small. A size that doesn't exist is small too, and the condition `SpecEnforced` says so.
- A queue, a cache and a compute can have `resources` instead, for example `requests: {cpu: "6", memory: 24Gi}`. They replace the size. A compute has no sizes, only `resources`.
- `resources` of a database do nothing yet.
- The number of copies (`ha`, `replicas`) and the volumes of a queue (`storageSize`) and a cache (`persistence.size`) don't depend on the size.
- What a domain may use together is limited by `policy.quotas`, and what its sandboxes may cost by their budget.

### Why not a list of sizes per cluster

Earlier, `ChoCluster.spec.sizingTemplates` was meant to let the platform team define the sizes. chorister filled it in with values that weren't the ones used, and changing it did nothing. Who needs other values can write `resources`, so the list is gone. It can come back when somebody asks for it, but then as the only place where sizes are defined.

---

## Decision Summary

| # | Decision | Choice |
|---|---|---|
| 1 | Platform target | K8s-only. Exceptions: object storage, container registry. |
| 2 | Architecture | K8s operator. Controller reconciles CRDs directly into K8s resources. CLI is thin (CRD CRUD + watch). |
| 3 | State | K8s as control plane. etcd for state, direct reconcilers for K8s-reachable resources, kro/Crossplane for cloud resources only. |
| 4 | Hierarchy | Organization → Application → Domain → Components. Domain = DDD bounded context = namespace. |
| 5 | Resource types | 6: compute, database, queue, storage, cache, network. K8s manifests only. |
| 6 | DSL format | Not finalized yet. CUE or YAML for initial implementation; examples are illustrative only. |
| 7 | Blueprint | K8s manifests (direct reconciler output) + kro RGDs for cloud resources only. Exportable for GitOps. |
| 8 | Network | 3-zone trust. Intra-domain=free. Cross-domain=consumes/supplies. Internet=JWT. Cross-app=link agreed by both sides. Each needs a second person's approval. |
| 9 | Identity | OIDC + ChoDomainMembership → K8s RoleBindings. No user database. |
| 10 | Audit | Controller writes to Loki (synchronous) + K8s audit log. Each event is chained to the one before, so a change or a gap shows. |
| 11 | Approval | ChoPromotionRequest CRD. A promotion always requires approval. So does a link, and everything else in a ChoApplication that opens a way: ChoOpeningRequest CRD, which the controller makes itself. |
| 12 | Observability | Grafana LGTM (Alloy + Mimir + Loki + Tempo) on object storage. |
| 13 | Networking | Cilium (CNI + Gateway API + NetworkPolicy + Hubble). |
| 14 | Database | StackGres. Patroni HA, PgBouncer, automated backups. |
| 15 | Queue | NATS (standard) + AutoMQ/Strimzi (streaming). |
| 16 | Cache | Dragonfly (Redis-compatible). |
| 17 | Multi-cluster | Home Cluster + Remote Clients (Argo CD model). All CRDs on home cluster, controller uses remote K8s clients for workload clusters. CLI always targets home cluster (decoupled from kubectl context). Single cluster for MVP; factory introduced in Phase 2. |
| 18 | CI/CD | Out of scope. chorister promotes images, not code. |
| 19 | GitOps | Push-based MVP. Exportable Blueprints for ArgoCD/Flux. |
| 20 | Stateful deletion safety | Archive lifecycle: Archived → 30-day retention → explicit delete. No accidental data loss. |
| 21 | Controller upgrade | Blue-green with namespace version tags (Istio revision model). CRDs backward-compatible within major. |
| 22 | Sandbox lifecycle | FinOps-based quotas (estimated cost budget per domain). Auto-destroy idle sandboxes. |
| 23 | Resource sizing | Three fixed sizes, the same in every cluster. `resources` instead where they don't fit. |
