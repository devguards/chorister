# chorister Real-World Scenario Test Suite

## What This Is

This is the **scenario test suite** — bash-script-driven, end-to-end workflows that emulate how real personas use the platform.
It is distinct from the existing Go-based tests:

| Test layer | Location | What it tests | Runs via |
|---|---|---|---|
| **Unit / envtest** | `internal/.../*_test.go` | Individual controllers against a fake K8s API | `make test` |
| **API integration** | `test/e2e/` | K8s API object lifecycle on a real cluster | `make test-e2e` |
| **Scenario (this suite)** | `test/scenarios/` | Full CLI workflows with real stub apps | `make test-scenarios` |

**Why bash?** Each scenario should be readable as a story. It emulates exactly what a human or CI job would type.
The CLI binary (`bin/chorister`) is the subject under test. If a command is wrong, the scenario fails.

---

## Naming Proposals (Before Implementation)

The existing make targets need new names to distinguish the two Go-based test layers:

| Old name | New name | Why |
|---|---|---|
| `make test-e2e` / `make e2e` | `make test-api` / `make api-test` | Tests K8s API objects on a live cluster, not user-facing workflows |
| `make test-e2e-lite` | `make test-api-lite` | Same, but plain Kind |

> **AI agent note:** Renaming the Makefile targets and the `test/e2e/` directory is tracked as task **0-rename** below.
> Do NOT rename until confirmed with the user. Plan document describes the new structure; existing tests stay put for now.

---

## Which Ones Pass

On a Kind cluster with Cilium 1.18, chorister running in it under its own account with the webhooks and all admission
rules on, all but 08 and 13 pass, and 03, 04, 05, 09, 12, 14, 15 and 16 also at the same time. `CHECKLIST.md` says what is
missing. A tick below means that the check is written, and but for 13 also that it passes.

Last run on 2026-12-25 on a new cluster, one scenario at a time. Cilium 1.18.4 with its defaults, the Gateway API and
chorister were installed with the commands of the README and of `chorister setup`:

| 01 | 02 | 03 | 04 | 05 | 09 | 10 | 12 | 14 | 15 | 16 | 17 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 26 of 26 | 18 of 18 | 16 of 16 | 8 of 8 | 8 of 8 | 7 of 7 | 20 of 20 | 17 of 17 | 19 of 19 | 9 of 9 | 12 of 12 | 15 of 15 |

Later on the same day, on another cluster that also had StackGres 1.19.8, one at a time: 06 with 16 of 16, 07 with 15 of 15, 08 with 9 of 11
and two that couldn't be checked there, and 02, 03, 12 and 17 once more with the numbers above.

In the evening of that day on the same cluster, through `run-all.sh` with one `--scenario` after another: 01, 04, 05, 06, 09, 10, 14
and 16 with the numbers above, 11 with 18 of 18, and 15 with 10 of 10. 16 failed there first. With StackGres its databases run, and what was left
in its sandboxes took the room that its cache needed. Now it empties the sandboxes. On a busy machine Kind also failed to
start the pod that makes a volume, which it tries again only after two minutes, so 16 waits for up to three.

On a cluster that you want to keep, `run-all.sh` needs `--skip-setup --skip-teardown`. Without the second it deletes the cluster at the end.

With other work on the same machine, one round of probes can take longer than the 20 seconds a path has to
open or close. The checks then wait for one more round. Answers get slow too, through Envoy and past it alike: the
slowest of 28 took 1.1 s at a load of 20 to 50 on 4 cores, 2.6 s at 75 to 115 and 21 s at 200. If one that has to
come takes longer than 2 s, every path gets 10 s from the next round on. Also those that have to be closed, because
an open path that is as slow would look closed. Scenario 04 then takes up to 5 minutes instead of 2.

The audit log gets alarms from 04, 09, 12, 14 and 17 that are true and belong to them: `UnexplainedPodsFound` for the pods `api` and `db`
in each namespace, because the scenario starts them itself and no component owns them, and for `broken` in 12. There is no `UnexplainedPodsGone` for those
that go with their application.

Don't run 03 beside other applications in which `approver@scenario.test` is a member: it then asks for approval
before its own membership counts.

**Ways need an approval.** What an application declares opens in production only after somebody else has approved it. `open_ways <namespace> <application>`
(`lib/chorister.sh`) waits for the request and approves it as `approver@scenario.test`, whom another administrator than the author makes `org-admin`. 04, 05, 09, 12, 14 and
17 call it after each change that opens something. `opening_waits` only waits for the request: until the approval everything in it has to be closed.
None of the six has run on a cluster since they do that. The numbers above are from before.

Components come into production with `into_production` (`lib/chorister.sh`): through a sandbox and a promotion that
somebody else approves. chorister does nothing with one that came another way. What else only chorister may do in
production, such as starting a pod, the scenarios do with `chorister_kctl` (`lib/kubectl.sh`). That works for cluster
administrators only.

## Cluster Requirements Per Scenario

| Requirement | Scenarios that need it |
|---|---|
| Kind cluster with Cilium | All |
| Cilium's Gateway API | 05, 12, 14 |
| StackGres | 06, 07 |
| Tetragon | 08 (security events) |

Scenarios can share a single cluster if run sequentially, or use **separate named Kind clusters** for full parallelism.
The setup scripts in each scenario folder accept a `--cluster-name` flag for this purpose.

---

## Stub Applications

Scenario 07 uses the application in `test/scenarios/apps/`. The others run busybox.

### `echo-api` (Go HTTP server)
A minimal HTTP server that:
- Reads `DATABASE_URL`, `REDIS_URL`, `NATS_URL` from environment
- From the start: tries each until it answers, and logs that
- `GET /healthz` → 200 if all configured backends are reachable
- `GET /status` → JSON with connection state per backend
- `GET /env` → JSON dump of non-secret env vars (for debugging)
- `POST /write-db` → inserts a row; proves DB write works
- `POST /publish` → publishes a NATS message; proves queue works
- `POST /cache-set` → sets a Redis key; proves cache works
- `GET /read-db` → reads back the last inserted row
- `GET /subscribe` → pulls one pending NATS message

It is built for `linux/amd64` and `linux/arm64` and loaded into Kind by the setup script, and has no shell.

---

## Scenario Index

| # | Scenario | Parallelizable | Cilium required | Personas exercised |
|---|---|---|---|---|
| [01](#01-platform-bootstrap) | Platform Bootstrap | ✅ | **Yes** | Platform admin |
| [02](#02-developer-sandbox-workflow) | Developer Sandbox Workflow | ✅ | **Yes** | Developer |
| [03](#03-sandbox-to-production-promotion) | Sandbox → Production Promotion | ✅ | **Yes** | Developer + Domain admin |
| [04](#04-network-isolation-and-cross-domain-traffic) | Network Isolation | ✅ | **Yes** | Platform admin + Developer |
| [05](#05-internet-ingress-with-jwt-auth) | Internet Ingress with JWT Auth | ✅ | **Yes** | Developer + Platform admin |
| [06](#06-stateful-resource-archive-safety) | Stateful Resource Archive Safety | ✅ | **Yes** | Developer + Platform admin |
| [07](#07-full-stack-stub-app-health-check) | Full Stack Stub App Health Check | ✅ | **Yes** | Developer |
| [08](#08-security-events-and-vulnerability-reports) | Security Events & Vuln Reports | ✅ | **Yes** | Platform admin |
| [09](#09-cross-application-link) | Cross-Application Link | ✅ | **Yes** | Developer + Platform admin |
| [10](#10-domain-membership-rbac-and-expiry) | Domain Membership & RBAC | ✅ | **Yes** | Platform admin + Developer |
| [11](#11-sandbox-finops-budget-enforcement) | Sandbox FinOps Budget Enforcement | ✅ | **Yes** | Platform admin + Developer |
| [12](#12-incident-response-isolate-and-recover) | Incident Response: Isolate & Recover | ✅ | **Yes** | Platform admin |
| [14](#14-the-ways-in-and-out-of-the-cluster) | The Ways In and Out of the Cluster | ✅ | **Yes** | Developer + Platform admin |
| [15](#15-who-reaches-the-audit-log) | Who Reaches the Audit Log | ✅ | **Yes** | Auditor |
| [16](#16-sensitive-data-only-on-encrypted-disks) | Sensitive Data Only on Encrypted Disks | ✅ | **Yes** | Platform admin |
| [17](#17-the-audit-log-is-down) | The Audit Log Is Down | ❌ alone: the outage is for the whole cluster | **Yes** | Platform admin |

---

## Task Checklist for AI Agents

Each task is self-contained. Work one task at a time. Mark `[x]` when done.

### Pre-work

- [ ] **0-rename** — (Optional, confirm with user first) Rename `make test-e2e` → `make test-api`, `make e2e` → `make api-test` in `Makefile`. Update `test/e2e/` directory references if renamed. Do NOT rename until user confirms.
- [x] **0-plan** — This document.

### Shared Infrastructure

- [x] **infra-setup-script** — `test/scenarios/setup-scenario-cluster.sh`
  - Wraps `hack/setup-test-cluster.sh`
  - Accepts `--cluster-name`, `--with-stackgres`, `--with-nats`, `--with-tetragon` flags
  - Builds and loads `echo-api` and `security-trigger` images into the cluster
  - Installs the chorister controller + CRDs via `make deploy`
  - Idempotent (safe to re-run)

- [x] **infra-teardown-script** — `test/scenarios/teardown-scenario-cluster.sh`
  - Deletes the named Kind cluster
  - Safe to call even if cluster doesn't exist

- [x] **infra-makefile-targets** — Add to `Makefile`:
  ```makefile
  .PHONY: test-scenarios
  test-scenarios: build ## Run all scenario tests (sequential, single cluster)
      bash test/scenarios/run-all.sh

  .PHONY: test-scenario
  test-scenario: build ## Run a single scenario: make test-scenario SCENARIO=02
      bash test/scenarios/$(SCENARIO)-*/run.sh
  ```

- [x] **stub-app-echo-api** — `test/scenarios/apps/echo-api/`
  - `main.go`: HTTP server as described in Stub Applications section
  - `Dockerfile`: multi-arch, statically linked, < 10 MB
  - `k8s/deployment.yaml`: sample Deployment manifest for testing (not used directly — scenarios use ChoCompute CRDs)

- [x] **stub-app-security-trigger** — `test/scenarios/apps/security-trigger/`
  - `main.go`: security event trigger server
  - `Dockerfile`: same constraints
  - Accepts all triggers via POST endpoints

- [x] **infra-run-all** — `test/scenarios/run-all.sh`
  - Runs each scenario's `run.sh` sequentially
  - Reports pass/fail per scenario
  - Returns non-zero exit if any scenario fails
  - Accepts `--parallel` flag to run scenarios in separate clusters concurrently

### Scenario 01: Platform Bootstrap

**Location:** `test/scenarios/01-platform-bootstrap/`

- [x] **01-run** — `run.sh` setup + all assertions. On an existing cluster: `run.sh --context NAME`. Setup keeps the
  image that runs there. `SCENARIO_IMAGE` names another one that the nodes can get.

- [x] **01-assert-setup** — `chorister setup` with the image, and once more without:
  - The controller runs that image, and the second setup changes nothing
  - Somebody deletes an admission rule: `--dry-run` says so and changes nothing, `setup` brings it back
  - The `ChoCluster` says that chorister, its kinds, webhooks and rules are ready

- [x] **01-assert-app-create** — `chorister admin app create`:
  - The application gets ready, and `chorister admin app list` and `chorister status` show it with both domains
  - In each domain a policy closes both directions for every pod, and an administrator can't delete it

- [x] **01-assert-cli-version** — `chorister version` prints version string, non-empty.

**Assertions file:** `test/scenarios/01-platform-bootstrap/assert.sh`

---

### Scenario 02: Developer Sandbox Workflow

**Location:** `test/scenarios/02-developer-sandbox/`

- [x] **02-run** — `run.sh` setup + all assertions

- [x] **02-setup** — An application with one domain (`payments`), in which alice is a developer. What a developer does is done as alice, with
  no other rights.

- [x] **02-assert-sandbox-create** — `chorister sandbox create`: the namespace is there, closed, and `chorister sandbox list` shows it.

- [x] **02-assert-apply** — `chorister apply` of a file with a `ChoCompute`, a `ChoCache`, a `ChoQueue` and a `ChoNetwork`.
  - `chorister wait` as alice until each of the first three is ready
  - The program answers behind its Service, and a Secret has the address of the cache and of the queue
  - `chorister status payments` shows the sandbox

- [x] **02-assert-apply-again** — The changed file is applied over the first one (4 updated), and the new version of the program answers.

- [x] **02-assert-sandbox-destroy** — `chorister sandbox destroy`: the namespace goes, and the list doesn't have it any more.

Databases are in scenario 06, because they need StackGres.

---

### Scenario 03: Sandbox → Production Promotion

**Location:** `test/scenarios/03-sandbox-to-production/`

- [x] **03-run** — `run.sh`

- [x] **03-setup** — Pre-create `ChoApplication` with `payments` domain (1 required approver).

- [x] **03-assert-sandbox-and-apply** — Create sandbox, apply `echo-api` compute + database.

- [x] **03-assert-diff-before-promote** — `chorister diff --domain payments --sandbox alice`
  - Assert output contains resources as "Added" (sandbox has them, production doesn't)

- [x] **03-assert-promote-creates-request** — `chorister promote --domain payments --sandbox alice`
  - Assert `ChoPromotionRequest` is created in `cho-system`
  - `chorister requests --domain payments` shows the request in `Pending`

- [x] **03-assert-unapproved-does-not-modify-prod** — Before approval:
  - Assert production namespace does NOT contain the compute Deployment
  - Assert production namespace does NOT contain the database Secret

- [x] **03-assert-approve-promotes** — `chorister approve <request-id>`
  - Assert `ChoPromotionRequest` phase transitions to `Approved` then `Executing` then `Completed`
  - Assert compute Deployment appears in production namespace
  - Assert database credentials Secret appears in production namespace

- [x] **03-assert-diff-after-promote** — `chorister diff --domain payments --sandbox alice`
  - Assert output shows no differences (or "up to date")

- [x] **03-assert-rollback** — `chorister promote --domain payments --rollback`
  - Assert rollback `ChoPromotionRequest` is created

---

### Scenario 04: Network Isolation and Cross-Domain Traffic

**Location:** `test/scenarios/04-network-isolation/`

**Requires:** Cilium in cluster.

Run it against a cluster that has Cilium, the admission policies (`config/admission`) and a running controller (about a minute, removes what it made):
```bash
test/scenarios/04-network-isolation/run.sh --context kind-NAME [--image busybox:1.36]
```
It exits with 0 when everything is as declared, 3 when the only undeclared open paths are the ones
`CHECKLIST.md` already lists, and 1 for anything else, also when it couldn't look.

How it checks (`lib/traffic.sh`): each namespace gets the pods `api` and `db`. Every pod tries every other pod on
TCP and UDP 8080 and 9090, plus the API server. `expected-*.txt` lists the open paths; everything else has to be
closed. A path that wasn't tried, or a pod that nobody could reach, is a failure and not "closed".
`lib/traffic_test.sh` checks that judgement without a cluster, as part of `make test`.

- [x] **04-setup** — One application, `payments` consumes `auth` and `vault` (restricted), `web` declares nothing.
  Also a sandbox, where an egress policy to everywhere is refused, and a namespace chorister doesn't know.
- [x] **04-declared** — Only the declared paths are open, `expected-declared.txt`
- [x] **04-restricted** — Text that isn't HTTP is refused by the proxy in front of `vault`, but arrives from within `vault`
- [x] **04-removed** — After `consumes` is removed its paths are closed, `expected-removed.txt`
- [x] **04-open-connections** — Two connections that were open at that moment (direct, and through the proxy) carry
  nothing more in either direction. A third one, whose path stays, goes on.

Not covered: traffic to the internet (the API server and the unknown namespace stand in for it), DNS, IPv6, more than one node.

---

### Scenario 05: Internet Ingress with JWT Auth

**Location:** `test/scenarios/05-ingress-jwt/`

**Requires:** Cilium with its Gateway API. On an existing cluster: `run.sh --context NAME`.

Nothing in chorister can check a login yet. The scenario tests what has to hold until then. When a gateway can check
a JWT, a path that asks for one has to answer 401 without a token and with a wrong one, and 200 with a right one.

- [x] **05-refused** — A ChoNetwork with a path that asks for a login and that names none, or an identity provider the application
  doesn't allow, is refused
- [x] **05-anonymous** — A path with `auth: none` answers through the gateway. The component is a ChoCompute with the
  Service that chorister makes
- [x] **05-login** — A path that asks for a login is open to nobody (404), with a token or without
- [x] **05-status** — `JWTEnforced` and `Ready` are False
- [ ] **05-valid-jwt** — A right token gets in and a wrong one doesn't

---

### Scenario 06: Stateful Resource Archive Safety

**Location:** `test/scenarios/06-archive-safety/`

**Requires:** StackGres, and 1 CPU on a node that no other pod asked for (a database asks for that much). On an existing cluster:
`run.sh --context NAME [--image busybox:1.36]`.

- [x] **06-sandbox-delete** — A database taken out of a sandbox goes with its data. Nothing is archived there.
- [x] **06-production** — A promotion brings the database and a program that uses it. The Secret with the login is there, and it takes data.
- [x] **06-dependent-refused** — A promotion without the database, but with the program that uses it, is refused and changes nothing.
- [x] **06-archived** — A promotion without both keeps the database: `Archived`, for 30 days at least, with its data.
- [x] **06-archived-blocks** — A program that uses the archived database can't be promoted.
- [x] **06-delete-refused** — Neither `chorister admin resource delete` nor `kubectl delete` removes it before its time.

Not tried here: that it can be deleted after its time, with a last backup.

---

### Scenario 07: Full Stack Stub App Health Check

**Location:** `test/scenarios/07-full-stack/`

**Requires:** StackGres, 1 CPU that no other pod asked for, and the image of `apps/echo-api` on the nodes. `setup-scenario-cluster.sh`
builds and loads it. On an existing cluster: `run.sh --context NAME [--image chorister-scenario/echo-api:dev]`.

**This is the integration smoke test: does everything actually work together?**

- [x] **07-apply** — One file with a database, a queue, a cache and a program that finds them by their Secrets. All four get ready.
- [x] **07-connected** — `GET /status` of the program: it is logged in to all three.
- [x] **07-stores** — What it writes to the database comes back, a message through the queue arrives, and the cache takes what it writes.
- [x] **07-cli** — `chorister status`, `logs` and `sandbox list` show the sandbox and what the program wrote.

---

### Scenario 08: Security Events and Vulnerability Reports

**Location:** `test/scenarios/08-security/`

**Requires:** A controller that reaches the registry of the images and `mirror.gcr.io`, where trivy gets its database, and Tetragon for the
last two checks. On an existing cluster: `run.sh --context NAME [--image busybox:1.36]`. Tetragon needs a kernel with kprobes
(`CONFIG_KPROBES`). On a cluster without Tetragon those two say `[NOT CHECKED HERE]` and `run.sh` ends with 3, which is neither passed nor failed.

The application is `regulated`.

- [x] **08-clean** — A program in an image without known critical vulnerabilities is promoted.
- [x] **08-refused** — One in `alpine:3.16.1` (CVE-2022-37434, critical) is refused, the request says why, the report names it, and
  production runs what it ran before.
- [x] **08-scanned** — What runs in production is scanned, and again when `chorister admin scan` asks for it.
- [x] **08-without-tetragon** — On a cluster without Tetragon the application isn't `Ready`, and says that the policy for it is missing.
- [ ] **08-tetragon** — With the policy that chorister wrote, Tetragon writes down which programs run in production and who
  opens the file with the users. Written, but not run yet: no machine so far had such a kernel.

---

### Scenario 09: Cross-Application Link

**Location:** `test/scenarios/09-cross-app-link/`

**Requires:** Cilium in cluster. Runs and checks like scenario 04.

- [x] **09-setup** — `retail` (`payments`, `web`) links to `pricing` of `capital`. Another team has an application
  that is also called `capital`, with a domain of its own.
- [x] **09-no-consent** — `capital` hasn't agreed: closed, `expected-no-consent.txt`
- [ ] **09-not-approved** — `capital` names retail's `payments` in `supplies.consumers`, so both declare the link, and nobody has approved that yet:
  closed. Not run yet
- [x] **09-consent** — Somebody approves it: open for that domain only, `expected-consent.txt`
- [x] **09-withdrawn** — Consent withdrawn, which needs nobody: closed again, and a connection that was open is cut
- [x] **09-same-name** — The other `capital` can't add the domain `pricing`: the webhook refuses it. It never gets a
  path, and deleting it leaves the real `pricing` namespace alone

---

### Scenario 10: Domain Membership, RBAC, and Expiry

**Location:** `test/scenarios/10-domain-membership/`

- [x] **10-run** — `run.sh`

- [x] **10-setup** — `chorister admin app create` with the domain `payments`, then `chorister admin domain set-sensitivity --level restricted`.

- [x] **10-assert-expiry-required** — `chorister admin member add` for alice without `--expires-at` is refused, and says why. Alice may read nothing.

- [x] **10-assert-member** — With `--expires-at` it is accepted. `kubectl auth can-i --as alice`: she may read pods in production, not make
  Deployments, not read Secrets. `chorister admin member list` has her.

- [x] **10-assert-expiry** — bob gets a membership that ends in twenty seconds. He may read, then he may not, and his RoleBinding is gone, while
  alice still may. The list has him only with `--include-expired`, and `chorister admin member audit` names him.

- [x] **10-assert-member-remove** — `chorister admin member remove` for alice: she may not read any more and has no RoleBinding.

---

### Scenario 11: Sandbox FinOps Budget Enforcement

**Location:** `test/scenarios/11-finops-budget/`

- [x] **11-run** — `run.sh`

- [x] **11-setup** — An application without a budget. The rate for a CPU is the one in the `ChoCluster` "default". Only if
  that has none, it gets one while the scenario runs. The `ChoCluster` is never made, replaced or deleted.

- [x] **11-assert-costs** — A sandbox with a small compute and one with a medium database. `chorister sandbox list` shows
  what each costs in a month.

- [x] **11-assert-budget** — A budget that is enough for the cheap one only. A third sandbox gets no namespace, and its
  condition `BudgetExceeded` says how much is spent and allowed. What ran before goes on. Without the dear one there is room for it.

- [x] **11-assert-no-alert-yet** — `budgetAlertThreshold` does nothing yet, and the condition `SpecEnforced` says so.

- [x] **11-assert-idle-warning** — With `maxIdleDays: 1` the condition `IdleWarning` says when the sandbox goes. That it
  goes isn't tried here: it needs a day of warning.

---

### Scenario 12: Incident Response — Isolate and Recover

**Location:** `test/scenarios/12-incident-response/`

**Requires:** Cilium with its Gateway API, the CLI (`go build -o bin/chorister ./cmd/chorister`) and python3 on this machine. On an existing
cluster: `run.sh --context NAME`.

`payments` has every kind of path: a domain that consumes it, a link in, a link out, internet ingress and egress.
Everything is tried with real requests.

- [x] Before: the declared paths are open, and nothing else.
- [x] A pod of `payments` never gets ready: the application's status says `DomainHealthy-payments` is False.
- [x] `chorister admin isolate --domain payments`: every path in and out is closed, DNS included. Connections that were
  open carry nothing any more. The pods of the domain still reach each other. A promotion is refused.
- [x] `chorister admin unisolate --domain payments`: exactly the declared paths are open again, and promotions can be requested.
- [x] No false alarm: the audit log has no `ForeignNetworkPolicyFound`, and `NetworkIsolated` is True for production and for
  the sandbox. Needs the monitoring stack of a ChoCluster.

---

### Scenario 14: The Ways In and Out of the Cluster

**Location:** `test/scenarios/14-internet-edges/`

**Requires:** Cilium with its Gateway API, and python3 on the machine that runs the script.

```bash
test/scenarios/14-internet-edges/run.sh --context kind-NAME [--image busybox:1.36]
```
About a minute. It exits with 0 when everything is as declared and with 1 otherwise, and removes what it made.
Servers on this machine stand in for a partner on the internet; pods must reach it, at the default route of the node
or at `SCENARIO_OUTSIDE_IP`. A namespace chorister doesn't know does the same requests and must succeed.

- [x] **14-declared** — One ChoNetwork. In: only its public path, and only through the gateway. Out: only the approved
  host on the approved port. DNS: names of the cluster and approved hosts; another server on port 53 is closed
- [x] **14-pairs** — No pod gets in past the gateway, `expected-pairs.txt` (see scenario 04)
- [x] **14-status** — `JWTEnforced` is False
- [x] **14-ingress-removed** — The way in closes, the way out stays
- [x] **14-approval-withdrawn** — The way out closes when the application no longer approves the host, the way in stays
- [x] **14-anonymous-forbidden** — The way in closes when the application no longer allows paths without a login
- [x] **14-deleted** — Deleting the ChoNetwork closes both and leaves no rule of it, also with `--cascade=foreground`,
  where Kubernetes deletes the rules itself, and with `--cascade=orphan`, where it is told to leave them

Not covered: a real gateway address and TLS, real hosts on the internet, IPv6, connections that are open when a path closes.

---

### Scenario 15: Who Reaches the Audit Log

**Location:** `test/scenarios/15-audit-log-access/`

```bash
# Needs the controller running in the cluster and a ChoCluster whose monitoring stack is up
test/scenarios/15-audit-log-access/run.sh --context kind-NAME [--image busybox:1.36]
```

- [x] **15-outside** — A pod outside reaches no part of the monitoring stack, and can't read or write the audit log
- [x] **15-neighbour** — A pod in the monitoring namespace reaches the other parts, not Loki
- [x] **15-grafana** — Grafana can't read or write the audit log, and refuses the login of its image
- [x] **15-allowed** — The controller and `admin audit verify` through `kubectl port-forward` still get in
- [x] **15-repaired** — A policy that somebody changed is closed again

---

### Scenario 16: Sensitive Data Only on Encrypted Disks

**Location:** `test/scenarios/16-encrypted-disks/`

```bash
# Needs the controller running in the cluster and a default StorageClass that makes volumes
test/scenarios/16-encrypted-disks/run.sh --context kind-NAME
```

- [x] **16-refused** — In a confidential domain and a sandbox of it, nothing is made for a database, cache, queue or storage
- [x] **16-warned** — An ordinary domain gets them, with a warning
- [x] **16-declared** — Once a StorageClass is declared encrypted, volumes are made from it. A spec that names another class stays refused
- [x] **16-existing** — A domain that becomes confidential with data on a plain disk says so, and what runs goes on

Not covered: whether a disk really is encrypted, and databases that run, because there is no StackGres.

### Scenario 17: The Audit Log Is Down

**Location:** `test/scenarios/17-audit-outage/`

```bash
# Needs Cilium with its Gateway API, the controller running in the cluster, a ChoCluster whose monitoring stack
# is up, and python3 here. Takes 3 minutes, and nothing else may run: the outage is for the whole cluster
test/scenarios/17-audit-outage/run.sh --context kind-NAME [--image busybox:1.36]
```

The controller is cut off from Loki by a network policy, so its attempts hang. The paths and rights are looked at all
the time, each next to one that has to work.

- [x] **17-closes** — Closed while the log is down: an isolated domain, a withdrawn link, a removed and a shortened membership, a deleted sandbox and application, and a policy that somebody opened
- [x] **17-waits** — Not open for a moment: a new link, a new host, a new membership, a domain that is no longer isolated, and a promotion that is approved
- [x] **17-killed** — The controller is killed in the middle and forgets nothing
- [x] **17-back** — The log is back: what waited only for it opens, the new link and the new host open once somebody approved them (this order is not run yet), each change has one event with the name of who made it, and `admin audit verify` passes

Not covered: a Loki that loses its data, and an outage that begins while a promotion is copying.

---

## File/Folder Structure

```
test/scenarios/
├── SCENARIOS.md                    ← this file
├── run-all.sh                      ← runs all scenarios (sequential or parallel)
├── setup-scenario-cluster.sh       ← cluster setup with optional operators
├── teardown-scenario-cluster.sh    ← cluster teardown
├── lib/
│   ├── assert.sh                   ← shared assertion helpers (assert_eq, assert_contains, wait_for, etc.)
│   ├── chorister.sh                ← thin wrappers for CLI calls with logging
│   └── kubectl.sh                  ← kubectl helpers (wait_for_deployment, pod_exec, etc.)
├── apps/
│   ├── echo-api/
│   │   ├── main.go
│   │   └── Dockerfile
│   └── security-trigger/
│       ├── main.go
│       └── Dockerfile
├── 01-platform-bootstrap/
│   ├── run.sh
│   └── assert.sh
├── 02-developer-sandbox/
│   ├── run.sh
│   └── assert.sh
├── 03-sandbox-to-production/
│   ├── run.sh
│   └── assert.sh
├── 04-network-isolation/
│   ├── run.sh
│   └── assert.sh
├── 05-ingress-jwt/
│   ├── run.sh
│   └── assert.sh
├── 06-archive-safety/
│   ├── run.sh
│   └── assert.sh
├── 07-full-stack/
│   ├── run.sh
│   └── assert.sh
├── 08-security/
│   ├── run.sh
│   └── assert.sh
├── 09-cross-app-link/
│   ├── run.sh
│   └── assert.sh
├── 10-domain-membership/
│   ├── run.sh
│   └── assert.sh
├── 11-finops-budget/
│   ├── run.sh
│   └── assert.sh
└── 12-incident-response/
    ├── run.sh
    └── assert.sh
```

---

## Agent Implementation Guidelines

When implementing any task above, follow these rules:

### Bash Script Standards
- Every `run.sh` begins with `set -euo pipefail`.
- Every `run.sh` sources `../lib/assert.sh`, `../lib/chorister.sh`, `../lib/kubectl.sh`.
- Every `run.sh` accepts `--cluster-name` (default: `chorister-scenario-NN`) and `--skip-setup` (for fast reruns).
- Every `run.sh` exits 0 on full pass, non-zero on any assertion failure.
- Print `[PASS] <description>` or `[FAIL] <description>` for each assertion.

### CLI Usage — Current Actual Commands
The CLI binary is at `bin/chorister`. Always use the exact flags shown here (verified from `cmd/chorister/main.go`):

```bash
chorister version
chorister setup [--dry-run]
chorister login

chorister apply --domain <d> --sandbox <s> --file <f>

chorister sandbox create --domain <d> --name <n> --owner <o>
chorister sandbox destroy --domain <d> --name <n>
chorister sandbox list [--domain <d>] [--app <a>] [--output json|yaml|table]
chorister sandbox status                             # (subcommand exists, check implementation)

chorister diff --domain <d> --sandbox <s> [--app <a>] [--output ...]
chorister status [<domain>] [--app <a>] [--output ...]
chorister promote --domain <d> --sandbox <s> [--app <a>]
chorister promote --domain <d> --rollback [--app <a>]
chorister approve <promotion-id> [--confirm]
chorister reject <promotion-id>
chorister requests [--domain <d>] [--app <a>] [--status pending|approved|rejected|all] [--output ...]

chorister logs [component] --domain <d> --sandbox <s> [--app <a>]
chorister events [--domain <d>] [--app <a>]
chorister get <resource-type> [name] [--domain <d>] [--app <a>] [--output ...]
chorister wait --domain <d> [--sandbox <s>] [--app <a>] [--timeout <duration>]
chorister export [--domain <d>] [--app <a>] [--output ...]

chorister admin app list [--output ...]
chorister admin app get <name> [--output ...]
chorister admin app create <name>                    # --owners, --compliance, --domains flags
chorister admin app delete <name> [--dry-run] [--confirm]
chorister admin app set-policy <name>               # --compliance, --approvers, etc.

chorister admin domain list [--app <a>] [--output ...]
chorister admin domain get <name> --app <a> [--output ...]
chorister admin domain create <name>                # adds domain to app spec
chorister admin domain delete <name> --app <a> [--dry-run] [--confirm]

chorister admin member add --app <a> --domain <d> --identity <e> --role <r> [--expires-at <rfc3339>] [--source manual|oidc-group]
chorister admin member list [--app <a>] [--domain <d>] [--role <r>] [--include-expired] [--output ...]
chorister admin member remove --app <a> --domain <d> --identity <e> [--confirm]
chorister admin member audit --app <a> [--output ...]

chorister admin cluster                             # cluster management subcommands
chorister admin compliance                          # compliance report subcommands
chorister admin audit                               # audit log subcommands
chorister admin finops                              # finops subcommands
chorister admin quotas                              # quota subcommands
chorister admin vulnerabilities --domain <d>
chorister admin scan --domain <d>
chorister admin isolate --domain <d> [--app <a>]
chorister admin unisolate --domain <d> [--app <a>]
chorister admin resource delete --archived <name> [--domain <d>] [--force]
chorister admin upgrade
chorister admin export-config
```

> **Note:** The CLI has more commands than shown in the architecture doc. Use the list above (derived from actual code) as ground truth for scripts.
> All commands are fully implemented — no stubs or placeholders.

### CLI Command Status
All CLI commands listed above are fully implemented. There are no stubs or placeholder commands.
The scenario scripts use the `chorister` CLI directly for all operations.

### CRD YAML for Common Resources
Store reusable CRD YAML fixtures in each scenario folder under `fixtures/`.
Name them `cho-<kind>-<name>.yaml`. Example: `fixtures/cho-compute-echo-api.yaml`.

### Wait Patterns
Use exponential backoff, not `sleep`. The shared `lib/kubectl.sh` should provide:
```bash
wait_for_condition <namespace> <resource> <name> <jsonpath> <expected-value> [timeout=120s]
wait_for_deployment_ready <namespace> <name> [timeout=120s]
wait_for_pod_running <namespace> <label-selector> [timeout=120s]
```

### Parallel Execution
When `run-all.sh --parallel` is used:
- Each scenario gets a unique cluster name: `chorister-scenario-NN`
- Clusters are created/destroyed within each scenario's `run.sh`
- `run-all.sh` waits for all background jobs, collects exit codes

### Test Isolation
- Each scenario creates its own `ChoApplication` with a unique app name (e.g., `scen01-myapp`).
- Do NOT assume shared state between scenarios.
- Do NOT hardcode cluster IPs or node names.

---

## Priority Order for Implementation

Implement in this order to unlock the most scenarios fastest:

1. **infra-setup-script** + **infra-makefile-targets** — Foundation for all scenarios
2. **stub-app-echo-api** — Required by 02, 03, 04, 07, 09, 12
3. **01-platform-bootstrap** — Validates basic controller + CLI health
4. **02-developer-sandbox** — Core developer workflow
5. **03-sandbox-to-production** — Validates promotion pipeline
6. **07-full-stack** — Proves the stack actually works end-to-end
7. **10-domain-membership** — RBAC validation (many CLI commands are live)
8. **04-network-isolation** — Cilium-dependent
9. **06-archive-safety** — Stateful resource safety
10. **11-finops-budget** — FinOps quotas
11. **stub-app-security-trigger** + **08-security** — Tetragon-dependent
12. **05-ingress-jwt** — Gateway API dependent, **09-cross-app-link** — Cilium-dependent
13. **12-incident-response** — Cilium + full stack required
