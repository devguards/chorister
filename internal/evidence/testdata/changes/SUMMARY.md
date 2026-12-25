# Evidence for the application bank

**2 things are wrong now.** 1 thing is allowed, but should be looked at. 9 things could not be checked. Part 1 has the list.

Were only declared links open?

- When this was collected: **not known for everything**. Nothing was found open that nobody declared, but part 1 has what could not be checked.
- In the period: chorister recorded nothing else, but nobody can say it for the time when the rules that let only chorister change the network were not all in force.

Links between domains that were declared or taken back in the period: 2 links, 1 of them taken back or changed. The table of links in part 2 says by whom and when.

Collected at 2026-12-25 14:54:22 by ada@example.com. All times are UTC.

- What happened: from 2026-09-26 14:54:22 to 2026-12-25 14:54:22.
- The application was made at 2026-12-25 14:53:55, so there is nothing about it from before.
- Everything else: as it was at the time of collection, not over the whole period.
- Cluster: `04438444-4ebf-4937-9ab9-ee4468c85c7e`. Made by chorister dev.
- **This bundle holds personal data**: names and addresses of people who asked, approved or have access. Pass it on with care.

An application is divided into domains, and nothing gets from one to another unless it is declared. A sandbox is a copy of a domain for trying things out. A pod is a running program. A network policy is a rule that opens or closes paths between pods, and a RoleBinding gives somebody rights.

Part 1 is the result. The other parts are for looking things up, and each says which file it is from.

In names of places, `bank-x` is the domain x of this application, `bank-x-sandbox-y` is its sandbox y, and what follows a slash is one program there. Other names are other parts of the cluster or outside it.

## 1. What is wrong, and what could not be checked

Wrong now, the worst first:

- **Check failed: Rules and webhooks installed that let only chorister change network policies, people's access and production components**: ValidatingAdmissionPolicy chorister-network-policies is missing; ValidatingAdmissionPolicyBinding chorister-network-policies is missing; ValidatingAdmissionPolicy chorister-rights is missing; and 23 more, see there (see part 6, admission-rules-installed)
- **Check failed: Audit events stored in Loki, with a retention set**: auditRetention is not set in the application policy (see part 6, audit-log-stored)

Allowed, but look at it:

- **Whoever approved a change to production also wrote it**: olga@example.com in request bank-payments-second for domain payments, which dana@example.com asked for. The application asked for 1 approval. No other approver saw the change. Let somebody who didn't write it look at what it did in production, which part 3 lists. To rule this out, let the application ask for 2 approvals (requiredApprovers) (see part 3, event 24)

Not checked, so it may be right or wrong:

- **Access**: whether these nodes enforce the network policies, because no agent of Cilium is ready there: no nodes found (see part 2)
- **Access**: which pods Cilium manages: its list of endpoints can't be read (see part 2)
- **Check without a result: Network of all domain namespaces closed by default, and the policies enforced**: whether these nodes enforce the network policies, because no agent of Cilium is ready there: no nodes found; which pods Cilium manages: its list of endpoints can't be read (see part 6, network-default-deny)
- **Check without a result: Encryption at rest for persistent storage**: database bank-payments/ledger (no volume found) (see part 6, volumes-encrypted)
- **Check without a result: Backups of each database in production work, with a complete one of the last two days**: bank-payments/ledger (It has no backup yet) (see part 6, databases-backed-up)
- **Check without a result: CIS Kubernetes Benchmark (kube-bench)**: No benchmark result was collected: chorister starts this check of the cluster's own settings, but doesn't read the result yet. Read ChoCluster status.cisBenchmark: "" (see part 6, kube-bench-result)
- **Check without a result: Images in production scanned every day, without critical vulnerabilities**: the controller hasn't said whether it scans images (no condition VulnerabilityScanningReady); domain payments: runs images that no report is about: registry.example.com/api:3@sha256:333333333333; domain reports: runs images that no report is about: registry.example.com/web:2@sha256:222222222222 (see part 6, images-scanned)
- **Check without a result: Only the controller reaches the audit log**: cho-monitoring (namespaces "cho-monitoring" not found) (see part 6, audit-log-access)
- **There is no audit log before 2026-12-25 14:53:59**: the period begins at 2026-09-26 14:54:22, but chorister began the log then. Either it was new in this cluster, or the old log was removed (see part 7)

## 2. Who can reach what

From `access.json`.

Every path that is open or declared, into, out of and inside the application. What is not in this table is closed. This is what the network policies allow. It says nothing about who used a path.

| From | To | Port | Open | Declared by |
|---|---|---|---|---|
| bank-payments (all pods) | bank-payments (all pods) | any port | yes, as declared | same domain |
| bank-payments (other pods) | kube-system/kube-dns | TCP 53, UDP 53 (only lookups of names in cluster.local) | yes, as declared | dns |
| bank-payments-sandbox-dana (all pods) | bank-payments-sandbox-dana (all pods) | any port | yes, as declared | same sandbox |
| bank-payments-sandbox-dana (all pods) | kube-system/kube-dns | TCP 53, UDP 53 (only lookups of names in cluster.local) | yes, as declared | dns |
| bank-payments-sandbox-dana/StackGresBackup (none runs now) (pods labelled app=StackGresBackup, io.cilium.k8s.policy.serviceaccount=payments-ledger-backup) | the Kubernetes API server | TCP 39323 | yes, as declared | ChoDatabase, which needs the API server to run |
| bank-payments-sandbox-dana/StackGresBackup (none runs now) (pods labelled app=StackGresBackup, io.cilium.k8s.policy.serviceaccount=payments-ledger-patroni) | the Kubernetes API server | TCP 39323 | yes, as declared | ChoDatabase, which needs the API server to run |
| bank-payments-sandbox-dana/StackGresCluster (none runs now) (pods labelled app=StackGresCluster, io.cilium.k8s.policy.serviceaccount=payments-ledger-backup) | the Kubernetes API server | TCP 39323 | yes, as declared | ChoDatabase, which needs the API server to run |
| bank-payments-sandbox-dana/StackGresCluster (none runs now) (pods labelled app=StackGresCluster, io.cilium.k8s.policy.serviceaccount=payments-ledger-patroni) | the Kubernetes API server | TCP 39323 | yes, as declared | ChoDatabase, which needs the API server to run |
| bank-payments/StackGresBackup (none runs now) (pods labelled app=StackGresBackup, io.cilium.k8s.policy.serviceaccount=payments-ledger-backup) | kube-system/kube-dns | TCP 53, UDP 53 (only lookups of names in cluster.local) | yes, as declared | dns |
| bank-payments/StackGresBackup (none runs now) (pods labelled app=StackGresBackup, io.cilium.k8s.policy.serviceaccount=payments-ledger-backup) | the Kubernetes API server | TCP 39323 | yes, as declared | ChoDatabase, which needs the API server to run |
| bank-payments/StackGresBackup (none runs now) (pods labelled app=StackGresBackup, io.cilium.k8s.policy.serviceaccount=payments-ledger-patroni) | kube-system/kube-dns | TCP 53, UDP 53 (only lookups of names in cluster.local) | yes, as declared | dns |
| bank-payments/StackGresBackup (none runs now) (pods labelled app=StackGresBackup, io.cilium.k8s.policy.serviceaccount=payments-ledger-patroni) | the Kubernetes API server | TCP 39323 | yes, as declared | ChoDatabase, which needs the API server to run |
| bank-payments/StackGresCluster (none runs now) (pods labelled app=StackGresCluster, io.cilium.k8s.policy.serviceaccount=payments-ledger-backup) | kube-system/kube-dns | TCP 53, UDP 53 (only lookups of names in cluster.local; lookups of s3.example.com) | yes, as declared | dns |
| bank-payments/StackGresCluster (none runs now) (pods labelled app=StackGresCluster, io.cilium.k8s.policy.serviceaccount=payments-ledger-backup) | s3.example.com | TCP 443 | yes, as declared | databaseBackups of the ChoCluster |
| bank-payments/StackGresCluster (none runs now) (pods labelled app=StackGresCluster, io.cilium.k8s.policy.serviceaccount=payments-ledger-backup) | the Kubernetes API server | TCP 39323 | yes, as declared | ChoDatabase, which needs the API server to run |
| bank-payments/StackGresCluster (none runs now) (pods labelled app=StackGresCluster, io.cilium.k8s.policy.serviceaccount=payments-ledger-patroni) | kube-system/kube-dns | TCP 53, UDP 53 (only lookups of names in cluster.local; lookups of s3.example.com) | yes, as declared | dns |
| bank-payments/StackGresCluster (none runs now) (pods labelled app=StackGresCluster, io.cilium.k8s.policy.serviceaccount=payments-ledger-patroni) | s3.example.com | TCP 443 | yes, as declared | databaseBackups of the ChoCluster |
| bank-payments/StackGresCluster (none runs now) (pods labelled app=StackGresCluster, io.cilium.k8s.policy.serviceaccount=payments-ledger-patroni) | the Kubernetes API server | TCP 39323 | yes, as declared | ChoDatabase, which needs the API server to run |
| bank-payments/payments-ledger | kube-system/kube-dns | TCP 53, UDP 53 (only lookups of names in cluster.local) | yes, as declared | dns |
| bank-reports (all pods) | bank-payments/payments-ledger | TCP 6432 | yes, as declared | consumes of all programs of domain reports, supplies of domain payments: ChoDatabase ledger, port 5432 of its Service, login bank.reports to ledger (read) |
| bank-reports (all pods) | bank-reports (all pods) | any port | yes, as declared | same domain |
| bank-reports (all pods) | kube-system/kube-dns | TCP 53, UDP 53 (only lookups of names in cluster.local) | yes, as declared | dns |
| bank-reports-sandbox-erin (all pods) | bank-reports-sandbox-erin (all pods) | any port | yes, as declared | same sandbox |
| bank-reports-sandbox-erin (all pods) | kube-system/kube-dns | TCP 53, UDP 53 (only lookups of names in cluster.local) | yes, as declared | dns |

To know when reading this:

- The node a pod runs on always gets in, because Kubernetes checks the health of pods from there. So does whoever has access to that node.
- A host outside the cluster is recognised by its address. Other hosts on the same address can be reached too.
- Cilium counts with the settings that its agents started with. What somebody changed inside a running agent, from its pod or its node, can't be seen here. It ends when the agent restarts.
- Ingress from the internet also needs a route at the gateway. This compares what the network lets through.

### Links declared or taken back in the period

**Nobody has to approve a link.** Whoever has the right to change an application can declare one or take it back alone, and chorister follows within seconds. Both sides of a link between two domains of this application are in the same object, so one person can ask and offer. A link between two applications needs a change in both, which can be the same person too. Whoever has this right can also change how many approvals a promotion needs. chorister gives it to nobody: an administrator of the cluster does, and this bundle doesn't show to whom. A way to the world outside the cluster also needs a ChoNetwork in production, and that takes a promotion.

From `audit-log.json` alone, so links that are gone today are here too. A link is there while both sides declare it: one domain asks for something, and the other one offers it.

| From | To | Declared | Taken back | Open at most |
|---|---|---|---|---|
| bank-reports (all programs) | bank-payments: database ledger (may read), port 5432 | by ada@example.com at 2026-12-25 14:53:55 (event 1) | no | since 2026-12-25 14:53:59. Login to the database made at 2026-12-25 14:54:21 (event 30) |
| bank-reports/web | bank-payments: api, port 8080 | by ada@example.com at 2026-12-25 14:54:17 (event 28) | by olga@example.com at 2026-12-25 14:54:19 (event 29) | from 2026-12-25 14:54:17 to 2026-12-25 14:54:19 |

What the log can't tell:

- The moment when a link opened or closed. chorister opens one only after the event is written, and only when what it leads to is there, so "Open at most" is the longest it can have been. It closes one before it writes the event, usually seconds after somebody took it back. It compares every minute. If twice in a row a link isn't as declared, there is an event, and the line names it.
- What was declared for a moment only. If somebody changes an application twice before chorister looks, the log has what it said in the end, and names of the others in events of their own. chorister opened nothing for what was in between.
- Anything before 2026-12-25 14:53:59, when the log begins.

## 3. Who approved changes to production

From `promotions.json`.

What runs in production changes only by a promotion: somebody asks to copy a sandbox there, and others approve. Links between domains need no approval, see part 2. These are all requests that still exist, also older ones. Requests that were deleted are only in the audit log.

The application now asks for 1 approval, by somebody with one of these roles: org-admin. Nobody can approve their own request.

Each request is compared with the audit log: who asked, who approved in which role, the checksum of the change and its images. The number of the event stands behind each decision. Where there is none, the top says why. Images are named with the beginning of their checksum.

| Asked at | Domain | Asked by | Decided | State | What | Request |
|---|---|---|---|---|---|---|
| 2026-12-25 14:54:07 | payments | dana@example.com (event 10) | approved by olga@example.com (org-admin) at 2026-12-25 14:54:09 (event 11) | Completed | ChoCompute/api registry.example.com/api:1@sha256:111111111111; ChoDatabase/ledger | bank-payments-first |
| 2026-12-25 14:54:12 | reports | erin@example.com (event 16) | approved by olga@example.com (org-admin) at 2026-12-25 14:54:12 (event 17) | Completed | ChoCompute/web registry.example.com/web:2@sha256:222222222222 | bank-reports-first |
| 2026-12-25 14:54:14 | payments | dana@example.com (event 23) | approved by olga@example.com (org-admin) at 2026-12-25 14:54:15 (event 24) | Completed | ChoCompute/api registry.example.com/api:3@sha256:333333333333; ChoDatabase/ledger | bank-payments-second |

Who changed what these requests copy, in the sandbox, since it was made or since the last promotion from it that was complete when they were asked for. A change counts even if it was undone again, so a request can name somebody whose change it no longer has. "unknown" is somebody whom chorister didn't see, because its webhooks were off.

- bank-payments-first: dana@example.com made ChoCompute/api, made ChoDatabase/ledger (events 8 and 9)
- bank-reports-first: erin@example.com made ChoCompute/web (event 15)
- bank-payments-second: dana@example.com changed ChoCompute/api (image, replicas) (event 21); olga@example.com changed ChoDatabase/ledger (size) (event 22); approved by olga@example.com, who changed it too, and by nobody else

Other programs could change what these people wrote before it was stored, with these mutating webhooks or policies: mutating-webhook-configuration (5 events from 8 to 22). chorister can't tell whether they did, so what they changed has the name of the person here.

What these requests change in production if they are carried out, as they show it to those who decide. They also show the values of variables, commands and labels, which are left out here.

- bank-payments-first: ChoDatabase/ledger begins with the backup s3://backups/sgbackups.stackgres.io/bank-payments/payments-ledger/1759302000/16
- bank-payments-first adds ChoCompute/api: image: "registry.example.com/api:1@sha256:111111111111"; port: 8080; replicas: 1; variant: "long-running"
- bank-payments-first adds ChoDatabase/ledger: restoreFrom: "s3://backups/sgbackups.stackgres.io/bank-payments/payments-ledger/1759302000/16"; engine: "postgres"; size: "small"
- bank-reports-first adds ChoCompute/web: image: "registry.example.com/web:2@sha256:222222222222"; port: 8080; replicas: 1; variant: "long-running"
- bank-payments-second changes ChoCompute/api: image: "registry.example.com/api:1@sha256:111111111111" -&gt; "registry.example.com/api:3@sha256:333333333333"; replicas: 1 -&gt; 3
- bank-payments-second changes ChoDatabase/ledger: size: "small" -&gt; "medium"
- the approvers of bank-payments-second were warned: ChoDatabase ledger gets the size medium instead of small. The database is away for about half a minute while it starts again

## 4. Who has access

From `memberships.json`.

Access that was given through chorister. Administrators of the cluster can do everything and are not in this list.

| Who | Domain | Role | State | Since | Until | Last event |
|---|---|---|---|---|---|---|
| dana@example.com | payments | developer | Active | 2026-12-25 14:54:02 | - | Granted, ada@example.com (event 2) |
| olga@example.com | payments | org-admin | Active | 2026-12-25 14:54:05 | - | Granted, ada@example.com (event 6) |
| erin@example.com | reports | developer | Active | 2026-12-25 14:54:04 | - | Granted, ada@example.com (event 4) |
| olga@example.com | reports | org-admin | Active | 2026-12-25 14:54:05 | - | Granted, ada@example.com (event 7) |

Other programs could change what these people wrote before it was stored, with these mutating webhooks or policies: mutating-webhook-configuration (4 events from 2 to 7). chorister can't tell whether they did, so what they changed has the name of the person here.

## 5. Scans for vulnerabilities

From `scans.json`.

| Scanned at | Domain | Reason | Images | Scanner | Result |
|---|---|---|---|---|---|
| 2026-12-25 14:54:09 | payments | promotion | registry.example.com/api:1@sha256:111111111111 | signature-scanner | no critical ones |
| 2026-12-25 14:54:12 | reports | promotion | registry.example.com/web:2@sha256:222222222222 | signature-scanner | no critical ones |
| 2026-12-25 14:54:15 | payments | promotion | registry.example.com/api:3@sha256:333333333333 | signature-scanner | no critical ones |

## 6. Checks

From `compliance.json`.

The application has the compliance level "standard", which decides which checks there are.

A check supports the controls named with it; it doesn't satisfy them. It looks at the parts of this cluster that its evidence names, at one moment. Which controls a check supports is chorister's own judgement. Whether a control is met is for an auditor to decide, who also needs evidence about people and processes. Frameworks: SOC 2 (2017 Trust Services Criteria); ISO/IEC 27001:2022, Annex A; CIS Kubernetes Benchmark v2.0.1.

| Check | What it is about | Result | Supports | What was looked at |
|---|---|---|---|---|
| pod-security-restricted | Pod Security level "restricted" enforced on all domain namespaces | Pass | SOC 2 CC7.1; ISO 27001 A.8.9; CIS K8s 5.2.1, 5.2.2, 5.2.3, 5.2.4, 5.2.5, 5.2.6, 5.2.7, 5.2.8, 5.2.9, 5.2.10, 5.2.11, 5.2.12, 5.6.2 | Read the enforced Pod Security level of each domain namespace and which version of its rules; pods created before it was set, and exemptions in the settings of the API server, were not looked at. ok: bank-payments; bank-reports |
| network-default-deny | Network of all domain namespaces closed by default, and the policies enforced | **Unknown** | SOC 2 CC6.1, CC6.6; ISO 27001 A.8.20, A.8.22; CIS K8s 5.3.2 | Read the NetworkPolicies and Cilium policies that apply to each domain namespace in this cluster, and whether the Cilium agents enforce them. No traffic was sent. could not check: whether these nodes enforce the network policies, because no agent of Cilium is ready there: no nodes found; which pods Cilium manages: its list of endpoints can't be read |
| admission-rules-installed | Rules and webhooks installed that let only chorister change network policies, people's access and production components | **Fail** | SOC 2 CC6.1, CC6.3, CC8.1; ISO 27001 A.5.18, A.8.9, A.8.32 | Compared the admission policies, their bindings, the webhook configurations and the kinds of chorister in this cluster with those chorister ships. Whether they were missing or others before is in the audit log: AdmissionRulesMissing, WebhooksMissing, SchemasMissing. failed: ValidatingAdmissionPolicy chorister-network-policies is missing; ValidatingAdmissionPolicyBinding chorister-network-policies is missing; ValidatingAdmissionPolicy chorister-rights is missing; ValidatingAdmissionPolicyBinding chorister-rights is missing; ValidatingAdmissionPolicy chorister-namespaces is missing; ValidatingAdmissionPolicyBinding chorister-namespaces is missing; ValidatingAdmissionPolicy chorister-promotions is missing; ValidatingAdmissionPolicyBinding chorister-promotions is missing; ValidatingAdmissionPolicy chorister-components is missing; ValidatingAdmissionPolicyBinding chorister-components is missing; ValidatingAdmissionPolicy chorister-volumes is missing; ValidatingAdmissionPolicyBinding chorister-volumes is missing; ValidatingAdmissionPolicy chorister-parts is missing; ValidatingAdmissionPolicyBinding chorister-parts is missing; ValidatingAdmissionPolicy chorister-services is missing; ValidatingAdmissionPolicyBinding chorister-services is missing; ValidatingAdmissionPolicy chorister-connections is missing; ValidatingAdmissionPolicyBinding chorister-connections is missing; ValidatingAdmissionPolicy chorister-own-namespace is missing; ValidatingAdmissionPolicyBinding chorister-own-namespace is missing; ValidatingAdmissionPolicy chorister-schemas is missing; ValidatingAdmissionPolicyBinding chorister-schemas is missing; ValidatingAdmissionPolicy chorister-monitoring is missing; ValidatingAdmissionPolicyBinding chorister-monitoring is missing; MutatingWebhookConfiguration chorister-mutating-webhook-configuration is missing; ValidatingWebhookConfiguration chorister-validating-webhook-configuration is missing |
| only-admins-bypass-rules | Only cluster administrators have rights that lead past the admission rules, no other people | Pass | SOC 2 CC6.1, CC6.3; ISO 27001 A.5.18, A.8.3 | Read all cluster roles and who has them, and the roles in the namespaces of accounts that the rules let through. Not seen here: who is in a group, who has a certificate of an administrator or of a part of Kubernetes, who has access to a node, and rights that don't come from RBAC. Administrators, who can switch the rules off: group system:masters through ClusterRoleBinding cluster-admin (cluster-admin). ok: nobody else |
| volumes-encrypted | Encryption at rest for persistent storage | **Unknown** | SOC 2 CC6.1; ISO 27001 A.8.24 | Read the volume claims in each domain namespace, the volume bound to each and the StorageClass it was made from, and whether every database, queue, cache and storage that keeps data has a volume. If an administrator declared with the annotation storageclass.kubernetes.io/is-encrypted that a class encrypts, that was believed. Backups, buckets and the disks themselves were not looked at. could not check: database bank-payments/ledger (no volume found) |
| databases-backed-up | Backups of each database in production work, with a complete one of the last two days | **Unknown** | SOC 2 A1.2; ISO 27001 A.8.13 | Read what chorister noted in the status of each database in the domain namespaces when StackGres reported a backup as complete. The bucket wasn't looked at, and no backup was restored for this. could not check: bank-payments/ledger (It has no backup yet) |
| kube-bench-result | CIS Kubernetes Benchmark (kube-bench) | **Unknown** | SOC 2 CC7.1; ISO 27001 A.8.9 | No benchmark result was collected: chorister starts this check of the cluster's own settings, but doesn't read the result yet. Read ChoCluster status.cisBenchmark: "" |
| traffic-encrypted | Encryption between nodes for confidential and restricted domains | NotApplicable | SOC 2 CC6.7; ISO 27001 A.8.20, A.8.24 | Read the sensitivity of each domain: none is confidential or restricted |
| spec-enforced | No setting in use that chorister doesn't act on | NotApplicable | none | Compared what the application, its memberships and the resources in its domain namespaces set with the list of settings that chorister knows it doesn't act on; whether the others have an effect was not looked at here |
| images-scanned | Images in production scanned every day, without critical vulnerabilities | **Unknown** | SOC 2 CC7.1; ISO 27001 A.8.8 | Read the conditions VulnerabilityScanningReady and NoCriticalVulnerabilities, the report of the last scan of each domain, and the images of the pods and ChoComputes in its namespace in this cluster. Images are compared by address: where the node doesn't say which digest it runs behind a tag, that tag can have changed since the scan. Compliance standard also asks for a scan before every promotion. could not check: the controller hasn't said whether it scans images (no condition VulnerabilityScanningReady); domain payments: runs images that no report is about: registry.example.com/api:3@sha256:333333333333; domain reports: runs images that no report is about: registry.example.com/web:2@sha256:222222222222 |
| audit-log-stored | Audit events stored in Loki, with a retention set | **Fail** | SOC 2 CC7.2; ISO 27001 A.8.15 | Read the application's condition AuditReady, the time of the controller's last check and the application's policy; how long the log store really keeps events was not checked. failed: auditRetention is not set in the application policy. ok: Loki took a line at 2026-12-25T14:54:21Z |
| audit-log-access | Only the controller reaches the audit log | **Unknown** | SOC 2 CC6.1; ISO 27001 A.8.3, A.8.15 | Read the network policies of the Loki that the ChoCluster runs, and whether the Cilium agents enforce them. No traffic was sent. Whoever may create pods or policies in its namespace, or pods on the network of its node, can still write to it: "chorister admin audit verify" finds events added that way, and wasn't run here. could not check: cho-monitoring (namespaces "cho-monitoring" not found) |

## 7. What happened

From `audit-log.json`.

chorister numbers its events and puts into each a checksum of the one before, so that a change or a gap shows. 30 events have an intact checksum.

No event of the period is missing or was changed, up to the last one the cluster knows of.

Only events about this application and about the whole cluster are shown. The file has those of other applications too, because the check needs all of them. It also has all details of each event, such as what was declared or found; the table only has the most important ones.

| Nr | Time | What | Who | Domain | Object | Details |
|---|---|---|---|---|---|---|
| 1 | 2026-12-25 14:53:59 | Application created | ada@example.com | - | ChoApplication/bank | mutating webhooks: mutating-webhook-configuration |
| 2 | 2026-12-25 14:54:03 | Membership granted | ada@example.com | payments | ChoDomainMembership/dana-payments | identity: dana@example.com. mutating webhooks: mutating-webhook-configuration. role: developer |
| 3 | 2026-12-25 14:54:04 | Sandbox created | ada@example.com | payments | ChoSandbox/bank-payments-dana | mutating webhooks: mutating-webhook-configuration. name: dana. owner: dana@example.com |
| 4 | 2026-12-25 14:54:04 | Membership granted | ada@example.com | reports | ChoDomainMembership/erin-reports | identity: erin@example.com. mutating webhooks: mutating-webhook-configuration. role: developer |
| 5 | 2026-12-25 14:54:04 | Sandbox created | ada@example.com | reports | ChoSandbox/bank-reports-erin | mutating webhooks: mutating-webhook-configuration. name: erin. owner: erin@example.com |
| 6 | 2026-12-25 14:54:05 | Membership granted | ada@example.com | payments | ChoDomainMembership/olga-payments | identity: olga@example.com. mutating webhooks: mutating-webhook-configuration. role: org-admin |
| 7 | 2026-12-25 14:54:05 | Membership granted | ada@example.com | reports | ChoDomainMembership/olga-reports | identity: olga@example.com. mutating webhooks: mutating-webhook-configuration. role: org-admin |
| 8 | 2026-12-25 14:54:07 | Sandbox component created | dana@example.com | payments | ChoCompute/api | mutating webhooks: mutating-webhook-configuration. sandbox: dana |
| 9 | 2026-12-25 14:54:07 | Sandbox component created | dana@example.com | payments | ChoDatabase/ledger | mutating webhooks: mutating-webhook-configuration. sandbox: dana |
| 10 | 2026-12-25 14:54:07 | Promotion requested | dana@example.com | payments | ChoPromotionRequest/bank-payments-first | resources: ChoCompute/api registry.example.com/api:1@sha256:111111111111, ChoDatabase/ledger. restores: ChoDatabase/ledger begins with the backup s3://backups/sgbackups.stackgres.io/bank-payments/payments-ledger/1759302000/1.... sandbox: dana |
| 11 | 2026-12-25 14:54:09 | Promotion approval given | olga@example.com | payments | ChoPromotionRequest/bank-payments-first | resources: ChoCompute/api registry.example.com/api:1@sha256:111111111111, ChoDatabase/ledger. restores: ChoDatabase/ledger begins with the backup s3://backups/sgbackups.stackgres.io/bank-payments/payments-ledger/1759302000/1.... role: org-admin. more in the file |
| 12 | 2026-12-25 14:54:09 | Promotion approved | system:chorister-controller | payments | ChoPromotionRequest/bank-payments-first | message: 1 of 1 required approvals received, by the rules in generation 1 of application bank. resources: ChoCompute/api registry.example.com/api:1@sha256:111111111111, ChoDatabase/ledger. more in the file |
| 13 | 2026-12-25 14:54:10 | Promotion executing | system:chorister-controller | payments | ChoPromotionRequest/bank-payments-first | message: Started copying sandbox resources to production namespace, by the rules in generation 1 of application bank. resources: ChoCompute/api registry.example.com/api:1@sha256:111111111111, ChoDatabase/ledger. more in the file |
| 14 | 2026-12-25 14:54:10 | Promotion completed | system:chorister-controller | payments | ChoPromotionRequest/bank-payments-first | message: The promoted resources run in production. resources: ChoCompute/api registry.example.com/api:1@sha256:111111111111, ChoDatabase/ledger. more in the file |
| 15 | 2026-12-25 14:54:12 | Sandbox component created | erin@example.com | reports | ChoCompute/web | mutating webhooks: mutating-webhook-configuration. sandbox: erin |
| 16 | 2026-12-25 14:54:12 | Promotion requested | erin@example.com | reports | ChoPromotionRequest/bank-reports-first | resources: ChoCompute/web registry.example.com/web:2@sha256:222222222222. sandbox: erin. ways: may reach ledger in domain payments, port 5432: all programs of domain reports |
| 17 | 2026-12-25 14:54:12 | Promotion approval given | olga@example.com | reports | ChoPromotionRequest/bank-reports-first | resources: ChoCompute/web registry.example.com/web:2@sha256:222222222222. role: org-admin. rules: rules in generation 1 of application bank. ways: may reach ledger in domain payments, port 5432: all programs of domain reports |
| 18 | 2026-12-25 14:54:12 | Promotion approved | system:chorister-controller | reports | ChoPromotionRequest/bank-reports-first | message: 1 of 1 required approvals received, by the rules in generation 1 of application bank. resources: ChoCompute/web registry.example.com/web:2@sha256:222222222222. sandbox: erin. more in the file |
| 19 | 2026-12-25 14:54:12 | Promotion executing | system:chorister-controller | reports | ChoPromotionRequest/bank-reports-first | message: Started copying sandbox resources to production namespace, by the rules in generation 1 of application bank. resources: ChoCompute/web registry.example.com/web:2@sha256:222222222222. sandbox: erin. more in the file |
| 20 | 2026-12-25 14:54:13 | Promotion completed | system:chorister-controller | reports | ChoPromotionRequest/bank-reports-first | message: The promoted resources run in production. resources: ChoCompute/web registry.example.com/web:2@sha256:222222222222. sandbox: erin. ways: may reach ledger in domain payments, port 5432: all programs of domain reports |
| 21 | 2026-12-25 14:54:14 | Sandbox component changed | dana@example.com | payments | ChoCompute/api | changed fields: image, replicas. mutating webhooks: mutating-webhook-configuration. sandbox: dana |
| 22 | 2026-12-25 14:54:14 | Sandbox component changed | olga@example.com | payments | ChoDatabase/ledger | changed fields: size. mutating webhooks: mutating-webhook-configuration. sandbox: dana |
| 23 | 2026-12-25 14:54:14 | Promotion requested | dana@example.com | payments | ChoPromotionRequest/bank-payments-second | resources: ChoCompute/api registry.example.com/api:3@sha256:333333333333, ChoDatabase/ledger. sandbox: dana. warnings: ChoDatabase ledger gets the size medium instead of small. The database is away for about half a minute while it starts a... |
| 24 | 2026-12-25 14:54:15 | Promotion approval given | olga@example.com | payments | ChoPromotionRequest/bank-payments-second | resources: ChoCompute/api registry.example.com/api:3@sha256:333333333333, ChoDatabase/ledger. role: org-admin. rules: rules in generation 1 of application bank. more in the file |
| 25 | 2026-12-25 14:54:15 | Promotion approved | system:chorister-controller | payments | ChoPromotionRequest/bank-payments-second | message: 1 of 1 required approvals received, by the rules in generation 1 of application bank. resources: ChoCompute/api registry.example.com/api:3@sha256:333333333333, ChoDatabase/ledger. sandbox: dana. more in the file |
| 26 | 2026-12-25 14:54:15 | Promotion executing | system:chorister-controller | payments | ChoPromotionRequest/bank-payments-second | message: Started copying sandbox resources to production namespace, by the rules in generation 1 of application bank. resources: ChoCompute/api registry.example.com/api:3@sha256:333333333333, ChoDatabase/ledger. sandbox: dana. more in the file |
| 27 | 2026-12-25 14:54:15 | Promotion completed | system:chorister-controller | payments | ChoPromotionRequest/bank-payments-second | message: The promoted resources run in production. resources: ChoCompute/api registry.example.com/api:3@sha256:333333333333, ChoDatabase/ledger. sandbox: dana. more in the file |
| 28 | 2026-12-25 14:54:17 | Application changed | ada@example.com | - | ChoApplication/bank | changed: domains\[payments\], domains\[reports\]. changed fields: domains\[payments\]/supplies, domains\[reports\]/consumes. mutating webhooks: mutating-webhook-configuration |
| 29 | 2026-12-25 14:54:19 | Application changed | olga@example.com | - | ChoApplication/bank | changed: domains\[reports\], domains\[payments\]. changed fields: domains\[payments\]/supplies, domains\[reports\]/consumes. mutating webhooks: mutating-webhook-configuration |
| 30 | 2026-12-25 14:54:21 | Database login made | system:chorister-controller | payments | ChoApplication/bank | access: read. consumer: bank/reports. database: payments/ledger. promoted by: dana@example.com. promotion: bank-payments-second. user: bank.reports |

## 8. Every single time

Part 1 already has them all.

## 9. About this bundle

| File | What is in it |
|---|---|
| `application.json` | What the application declares, with its sandboxes and its openings to the internet |
| `access.json` | Who can reach what, compared with what is declared |
| `policies.json` | The network policies behind that: those of the application and for the whole cluster, and those of others that open a path to it |
| `promotions.json` | All requests to change production that still exist, with who asked and who approved |
| `memberships.json` | Who was given access to the application, with which role and until when |
| `scans.json` | Results of the scans of container images for known vulnerabilities |
| `compliance.json` | The checks of the application and the cluster, each with what was looked at |
| `audit-log.json` | The audit log of the period as it is stored, with the numbers and hashes that show gaps and changes. It covers every application in the cluster |
| `manifest.json` | The checksums of all other files, where the bundle is from, and what is missing |

This summary is made from those files and adds nothing.

What may be secret is not in here, and `***` stands in its place: the values of environment variables, of HTTP headers and of annotations and labels that people made up, commands with their arguments, logins and parameters in addresses, and the description that somebody wrote for a change. Secrets were not read. From all other texts chorister takes out what looks like a password or a token. It can't recognise every one: a password that somebody used as a name or in a path is in here. In the audit log this happened before each event was written. Lines that somebody else put there are as they wrote them, and the check of the log reports them.

What this bundle can't show: that the cluster told the truth, what administrators did past chorister unless an event says so, and anything from before the period.
