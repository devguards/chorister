# Evidence for the application store

**3 things are wrong now, and 3 more were for a while in the period.** 3 things could not be checked. Part 1 has the list.

Were only declared links open?

- When this was collected: **no**. outside (all pods) can reach store-auth (all pods), any port, since 2026-12-24 13:52:52, for 29 seconds so far. Part 2 has 1 path that is open and that nobody declared.
- In the period: **not all the time**. Part 1 names what was or could be open, and when. Beyond that nobody can say it for the time when the rules that let only chorister change the network were not all in force. The application was made at 2026-12-24 13:52:25. What was wrong or not known in the cluster before that is listed apart in part 8, because nothing of this application was there yet.

How often chorister looks: while it runs, it compares what is open with what is declared about once a minute, in a very large cluster less often, and records a difference that it finds twice in a row, so one that was over within two minutes can be missing here, unless it came from a network policy that somebody else made or changed: those it records at once.

What this bundle can't show: who used a path, whether the cluster told the truth, what administrators did past chorister unless an event says so, and anything from before the period. Nor who read a Secret (the login of a database, for instance) or used `kubectl exec`: look for that in the audit log of the Kubernetes API server, if it is on.

Links between domains that were opened or taken back in the period: 1 link (1 not taken back). The table of links in part 2 says by whom and when.

Approvals of what the application opens, given in the period: 1. None has a remark about the approver.

Approvals of promotions, given in the period: 1. **For 1 of them the events don't show whether chorister looked at who changed the sandbox**, as it does now. None has a remark about the approver.

Collected at 2026-12-24 13:53:22 by kubernetes-admin. All times are UTC.

- What happened: from 2026-09-25 13:53:22 to 2026-12-24 13:53:22.
- The application was made at 2026-12-24 13:52:25, so there is nothing about it from before. Entries from before are about the cluster.
- Everything else: as it was at the time of collection, not over the whole period.
- Cluster: `2c17e3b8-1872-4d8b-8b1d-d2b360ca1ed1`. Made by chorister dev.
- **This bundle holds personal data**: names and addresses of people who asked, approved or have access. Pass it on with care.

An application is divided into domains, and nothing gets from one to another unless it is declared. A sandbox is a closed place of one person for trying things out, and it begins empty. A pod is a running program. A network policy is a rule that opens or closes paths between pods, and a RoleBinding gives somebody rights.

Part 1 is the result. The other parts are for looking things up, and each says which file it is from.

In names of places, `store-x` is the domain x of this application, `store-x-sandbox-y` is its sandbox y, and what follows a slash is one program there. Other names are other parts of the cluster or outside it.

## 1. What is wrong, and what could not be checked

Wrong now, the worst first:

- **Open, but nobody declared it**: outside (all pods) can reach store-auth (all pods), any port. The reason: NetworkPolicy store-auth/emergency, which lets in namespace outside, any port. Since 2026-12-24 13:52:52 (see part 2, event 22)
- **Rights that no membership gives**: RoleBinding store-payments/helper in domain payments gives eve@example.com the role edit. Since 2026-12-24 13:52:59 (see event 26)
- **Check failed: Audit events stored in Loki, with a retention set**: auditRetention is not set in the application policy. Say in the application how long events have to stay (policy.auditRetention, such as 2y) (see part 6, audit-log-stored)

Wrong for a while in the period, and over, the worst first:

- From 2026-12-24 13:52:52 to 13:53:04: **A network policy that is not from chorister**: NetworkPolicy store-auth/tryout lets in namespace outside, any port (see events 23 and 27)
- From 2026-12-24 13:52:55 to 13:52:58: **The network rules of chorister were changed**: NetworkPolicy store-auth/default-deny and NetworkPolicy store-payments/default-deny in the domains auth and payments. chorister put this right at once. As it was changed, NetworkPolicy store-auth/default-deny lets in everybody, any port (see events 24 and 25)
- From 2026-12-24 13:52:46 to 13:53:09: **The rules that let only chorister change the network, access and production were not all in force**: chorister-network-policies and chorister-rights. An administrator could change things in that time without a record. Look at these in the namespaces of store: network policies, Ingresses and routes; Roles, RoleBindings, Secrets and pods with a service account. By itself, chorister only reports network policies, RoleBindings, components, their volumes and database clusters that differ there now, and namespaces that were deleted, not the rest, and not what was undone before it looked (see events 21 and 28)

Not checked, so a path may be open that nobody declared:

- **Check without a result: NetworkPolicy default-deny on all domain namespaces**: store-auth (policy emergency allows some ingress that chorister didn't declare) (see part 6, network-default-deny)

Not checked, so it may be right or wrong. This is not about open paths:

- **Whether somebody approved their own change to production**: the audit log of the period doesn't say who made ChoCompute/api in request store-payments-hccbq, which olga@example.com approved. Whoever approved may have made it. Ask them, and those who could change the sandbox then. The log of the Kubernetes API server can say it too, if it is turned on (see part 3)
- **Check without a result: CIS Kubernetes Benchmark (kube-bench)**: Read ChoCluster status.cisBenchmark: "kube-bench scheduled weekly, results not collected"; no benchmark result was collected (see part 6, kube-bench-result)

Declared, but closed. This gives nobody more access than declared, but something may not work:

- store-web (all pods) to kube-system/kube-dns, TCP 53, UDP 53. The reason: domain web of application store is isolated (see part 2)

Good to know:

- Programs on the network of a machine get past the network rules: each reaches every pod on its machine, also one of this application. There are now 7 in kube-system (see part 2)

1 thing was wrong or not known in the cluster before the application was made at 2026-12-24 13:52:25, and over by then. It was about the audit log, and doesn't count above, because nothing of this application was there yet. Part 8 has it.

## 2. Who can reach what

From `access.json`.

Every path that is open or declared, into, out of and inside the application. What is not in these tables is closed. This is what the network policies allow. It says nothing about who used a path.

### Not as declared

| From | To | Port | Open | Declared by |
|---|---|---|---|---|
| outside (all pods) | store-auth (all pods) | any port | **YES, NOT DECLARED** | - |
| store-web (all pods) | kube-system/kube-dns | TCP 53, UDP 53 | **no, though declared** | dns |

### From one domain to another

Also to and from the domains of other applications.

| From | To | Port | Declared by |
|---|---|---|---|
| store-payments (all pods) | store-auth/api | TCP 8080 | consumes of domain payments, supplies of domain auth |

### To and from the world outside

No such way is open as declared.

### What programs need from the cluster

chorister opens these by itself where programs need them.

| From | To | Port | Declared by |
|---|---|---|---|
| store-auth (all pods); store-payments (all pods); store-payments-sandbox-dana (all pods) | kube-system/kube-dns | TCP 53, UDP 53 (only lookups of names in cluster.local) | dns |

### Inside one domain or sandbox

Programs in the same domain, or in the same sandbox, may reach each other.

| From | To | Port | Declared by |
|---|---|---|---|
| store-auth (all pods); store-payments (all pods); store-web (all pods) | the same place | any port | same domain |
| store-payments-sandbox-dana (all pods) | the same place | any port | same sandbox |

What the last column means:

- **consumes** and **supplies**: a domain asks for something, and another one offers it. The way is open only if both do.
- **dns**: looking up the address that belongs to a name. kube-dns is the program of the cluster that answers.

These programs use the network of the machine they run on. No network policy applies to them, and each reaches every pod on that machine. Those in kube-system usually belong to the cluster itself. There are 7 in kube-system, and the file has their names.

To know when reading this:

- The node a pod runs on always gets in, because Kubernetes checks the health of pods from there. So does whoever has access to that node.
- A host outside the cluster is recognised by its address. Other hosts on the same address can be reached too.
- Ingress from the internet also needs a route at the gateway. This compares what the network lets through.

Domain web is isolated: somebody cut it off on purpose from everything outside it. Its own programs still reach each other, as the tables say. The audit log says who did it.

Whether the cluster of production encrypted what goes from node to node, by what its nodes told chorister. It asks them every five minutes at most, so what was over before it asked isn't here, and it only puts on record that a node couldn't be asked if that took 15 minutes:

- From 2026-09-25 13:53:22 to 2026-12-24 13:53:22: it isn't known: the audit log doesn't say it. Promotions of this application into production that began then: store-payments-hccbq (event 19)

Cilium encrypts what pods send to pods on other nodes. It doesn't encrypt between pods on the same node, to or from a node itself and pods on its network, or what enters or leaves the cluster.

### Links opened or taken back in the period

**A link opens only after somebody else approved it**, who has a role for that and changed nothing in the application since the last approval. Whoever has the right to change an application can declare one alone, and until the approval it is closed. Taking one back needs nobody, and chorister follows within seconds. Both sides of a link between two domains of this application are in the same object, so one request is about both. A link between two applications needs an approval in both, which can be of the same person.

Fewer approvals than before, another role that can approve and a less sensitive domain wait for approval in the same way.

What chorister can't tell: whether two accounts belong to one person, and who wrote what a service account declared, for example from Git. The right to change an application comes from an administrator of the cluster, not from chorister, and this bundle doesn't show who has it. A way to the world outside the cluster also needs a ChoNetwork in production, and that takes a promotion.

From `audit-log.json` alone, so links that are gone today are here too. A link is there while both sides declare it and that is approved: one domain asks for something, and the other one offers it.

| From | To | Declared | Approved | Taken back | Open at most |
|---|---|---|---|---|---|
| store-payments (all programs) | store-auth: api, port 8080 | by kubernetes-admin at 2026-12-24 13:52:25 (event 12) | by olga@example.com with request store-opens-7KQ2MZ4TXA of application store at 2026-12-24 13:53:14 (event 32) | no | since 2026-12-24 13:53:14 |

What the log can't tell:

- The moment when a link opened or closed. chorister opens one only after the event is written, and only when what it leads to is there, so "Open at most" is the longest it can have been. It closes one before it writes the event, usually seconds after somebody took it back. If the audit log took nothing then, or chorister didn't run, the event comes later, and the line has both times. It compares every minute. If twice in a row a link isn't as declared, there is an event, and the line names it.
- What was declared for a moment only. If somebody changes an application twice before chorister looks, or while the log takes nothing, the log has what it said in the end, what one of the changes took back, and names of the others in events of their own. chorister opened nothing for what was in between, and what was taken back stays closed until somebody approves it again.
- Anything before 2026-12-24 13:50:53, when the log begins.

## 3. Who approved changes to production

From `promotions.json`.

What runs in production changes only by a promotion: somebody asks to copy a sandbox there, and others approve. A link opens only after somebody else approved it too, see part 2. These are all requests that still exist, also older ones. Requests that were deleted are only in the audit log.

The application now asks for 1 approval, by somebody with one of these roles: org-admin. An approval takes a person who neither asked for the promotion nor is on record as having changed the sandbox since the last one from it: chorister refuses any other now.

Each request is compared with the audit log: who asked, who approved in which role, the checksum of the change and its images. The number of the event stands behind each decision. Where there is none, the top says why. Images are named with the beginning of their checksum.

| Asked at | Domain | Asked by | Changed the sandbox | Decided | State | What | Request |
|---|---|---|---|---|---|---|---|
| 2026-12-24 13:52:35 | payments | dana@example.com (event 16) | the request doesn't say, see its authors below | approved by olga@example.com (org-admin) at 2026-12-24 13:52:37 (event 17) | Completed | ChoCompute/api busybox:1.36@sha256:73aaf090f3d8 | store-payments-hccbq |

"Changed the sandbox" has everybody who did since it was made, or since the last promotion from it was complete, as the request itself names them. The authors named below for each request are the same people as the audit log has them, with what they did. A change counts even if it was undone again, so a request can name somebody whose change it no longer has. "unknown" is somebody whom chorister didn't see, because its webhooks were off.

### Request store-payments-hccbq

- Authors: the audit log of the period doesn't say who made ChoCompute/api

## 4. Who has access

From `memberships.json`.

Access that was given through chorister. Administrators of the cluster can do everything and are not in this list.

| Who | Domain | Role | State | Since | Until | Last event |
|---|---|---|---|---|---|---|
| dana@example.com | payments | developer | Active | 2026-12-24 13:52:25 | - | Granted, kubernetes-admin (event 14) |
| olga@example.com | payments | org-admin | Active | 2026-12-24 13:52:25 | - | Granted, kubernetes-admin (event 15) |

## 5. Scans for vulnerabilities

From `scans.json`.

The application was made at 2026-12-24 13:52:25. What was scanned before that belonged to an earlier application with this name.

| Scanned at | Domain | Reason | Images | Scanner | Result |
|---|---|---|---|---|---|
| 2026-12-24 12:30:46 | payments | promotion | busybox:1.36@sha256:73aaf090f3d8 | trivy | no critical ones (of an earlier application with this name) |
| 2026-12-24 13:48:48 | payments | promotion | busybox:1.36@sha256:73aaf090f3d8 | trivy | no critical ones (of an earlier application with this name) |
| 2026-12-24 13:52:38 | payments | promotion | busybox:1.36@sha256:73aaf090f3d8 | trivy | no critical ones |
| 2026-12-24 13:52:49 | payments | periodic | busybox:1.36@sha256:73aaf090f3d8 | trivy | no critical ones |

## 6. Checks

From `compliance.json`.

The application has the compliance level "standard", which decides which checks there are.

A check supports the controls named with it; it doesn't satisfy them. It looks at the parts of this cluster that its evidence names, at one moment. Which controls a check supports is chorister's own judgement. Whether a control is met is for an auditor to decide, who also needs evidence about people and processes. Frameworks: SOC 2 (2017 Trust Services Criteria); ISO/IEC 27001:2022, Annex A; CIS Kubernetes Benchmark v2.0.1.

| Check | What it is about | Result | Supports | What was looked at |
|---|---|---|---|---|
| pod-security-restricted | Pod Security level "restricted" enforced on all domain namespaces | Pass | SOC 2 CC7.1; ISO 27001 A.8.9; CIS K8s 5.2.1, 5.2.2, 5.2.3, 5.2.4, 5.2.5, 5.2.6, 5.2.7, 5.2.8, 5.2.9, 5.2.10, 5.2.11, 5.2.12, 5.6.2 | Read the enforced Pod Security level of each domain namespace; pods created before it was set were not looked at. ok: store-payments; store-auth; store-web |
| network-default-deny | NetworkPolicy default-deny on all domain namespaces | **Unknown** | SOC 2 CC6.1, CC6.6; ISO 27001 A.8.20, A.8.22; CIS K8s 5.3.2 | Read the NetworkPolicies and Cilium policies that apply to each domain namespace in this cluster. No traffic was sent. could not check: store-auth (policy emergency allows some ingress that chorister didn't declare). ok: store-payments; store-web |
| admission-rules-installed | Rules installed that let only chorister change network policies, people's access and production components | Pass | SOC 2 CC6.1, CC6.3, CC8.1; ISO 27001 A.5.18, A.8.9, A.8.32 | Compared the admission policies and bindings in this cluster with those chorister ships. Whether they were missing before is in the audit log: AdmissionRulesMissing. ok: all policies and bindings are there, unchanged |
| volumes-encrypted | Encryption at rest for persistent storage | NotApplicable | SOC 2 CC6.1; ISO 27001 A.8.24 | Read the volume claims in each domain namespace, the volume bound to each and the StorageClass it was made from; object storage and the disks themselves were not looked at |
| kube-bench-result | CIS Kubernetes Benchmark (kube-bench) | **Unknown** | SOC 2 CC7.1; ISO 27001 A.8.9 | Read ChoCluster status.cisBenchmark: "kube-bench scheduled weekly, results not collected"; no benchmark result was collected |
| traffic-encrypted | Encryption between nodes for confidential and restricted domains | NotApplicable | SOC 2 CC6.7; ISO 27001 A.8.20, A.8.24 | Read the sensitivity of each domain: none is confidential or restricted |
| spec-enforced | No setting in use that chorister doesn't act on | NotApplicable | none | Compared what the application, its memberships and the resources in its domain namespaces set with the list of settings that chorister knows it doesn't act on; whether the others have an effect was not looked at here |
| images-scanned | Images in production scanned every day, without critical vulnerabilities | Pass | SOC 2 CC7.1; ISO 27001 A.8.8 | Read from the conditions VulnerabilityScanningReady and NoCriticalVulnerabilities and the time of the last scans. Compliance standard also asks for a scan before every promotion. ok: Scanned 1 images with trivy, and again every day; nothing to scan, because there is no ChoCompute: store-auth, store-web |
| audit-log-stored | Audit events stored in Loki, with a retention set | **Fail** | SOC 2 CC7.2; ISO 27001 A.8.15 | Read the application's condition AuditReady, the time of the controller's last check and the application's policy; how long the log store really keeps events was not checked. failed: auditRetention is not set in the application policy. ok: Loki took a line at 2026-12-24T13:53:09Z |
| audit-log-access | Only the controller and Grafana reach the audit log | Pass | SOC 2 CC6.1; ISO 27001 A.8.3, A.8.15 | Read the network policies of the Loki that the ChoCluster runs. No traffic was sent. Whoever may create pods or policies in its namespace, or pods on the network of its node, can still write to it: "chorister admin audit verify" finds events added that way, and wasn't run here. ok: cho-monitoring (policy loki) |

## 7. What happened

From `audit-log.json`.

chorister numbers its events and puts into each a checksum of the one before, so that a change or a gap shows. 32 events have an intact checksum.

No event of the period is missing or was changed, up to the last one the cluster knows of.

Only events about this application and about the whole cluster are shown. The file has those of other applications too, because the check needs all of them. It also has all details of each event, such as what was declared or found; the table only has the most important ones, and says only once what all events of a promotion have in common.

Where it says "unknown", chorister sees that something changed, but not who did it. Only the audit log of the Kubernetes API server says that, if it is turned on.

Admission rules let only chorister change the network, access and production.

| Nr | Time | What | Who | Domain | Object | Details |
|---|---|---|---|---|---|---|
| 1 | 2026-12-24 13:50:53 | Cluster created | kubernetes-admin | - | ChoCluster/cluster | - |
| 2 | 2026-12-24 13:50:53 | Cluster changed | system:chorister-controller | - | ChoCluster/cluster | changed: sizingTemplates |
| 12 | 2026-12-24 13:52:25 | Application created | kubernetes-admin | - | ChoApplication/store | - |
| 13 | 2026-12-24 13:52:25 | Sandbox created | kubernetes-admin | payments | ChoSandbox/store-payments-h78b2 | name: dana. owner: dana@example.com |
| 14 | 2026-12-24 13:52:25 | Membership granted | kubernetes-admin | payments | ChoDomainMembership/store-payments-hqmhb | identity: dana@example.com. role: developer |
| 15 | 2026-12-24 13:52:25 | Membership granted | kubernetes-admin | payments | ChoDomainMembership/store-payments-p4bds | identity: olga@example.com. role: org-admin |
| 16 | 2026-12-24 13:52:35 | Promotion requested | dana@example.com | payments | ChoPromotionRequest/store-payments-hccbq | resources: ChoCompute/api busybox:1.36@sha256:73aaf090f3d8. sandbox: dana |
| 17 | 2026-12-24 13:52:37 | Promotion approval given | olga@example.com | payments | ChoPromotionRequest/store-payments-hccbq | role: org-admin |
| 18 | 2026-12-24 13:52:38 | Promotion approved | system:chorister-controller | payments | ChoPromotionRequest/store-payments-hccbq | message: 1 of 1 required approvals received |
| 19 | 2026-12-24 13:52:39 | Promotion executing | system:chorister-controller | payments | ChoPromotionRequest/store-payments-hccbq | message: Copying sandbox resources to production namespace |
| 20 | 2026-12-24 13:52:44 | Promotion completed | system:chorister-controller | payments | ChoPromotionRequest/store-payments-hccbq | message: The promoted resources run in production |
| 21 | 2026-12-24 13:52:46 | Admission rules missing | unknown | - | ChoCluster/cluster | problems: ValidatingAdmissionPolicyBinding chorister-network-policies is missing; ValidatingAdmissionPolicyBinding chorister-rights... |
| 22 | 2026-12-24 13:52:52 | Foreign network policy found | unknown | auth | ChoApplication/store | policy: NetworkPolicy store-auth/emergency |
| 23 | 2026-12-24 13:52:52 | Foreign network policy found | unknown | auth | ChoApplication/store | policy: NetworkPolicy store-auth/tryout |
| 24 | 2026-12-24 13:52:55 | Network rules changed | unknown | auth | ChoApplication/store | changed: NetworkPolicy store-auth/default-deny was changed. chorister put it back |
| 25 | 2026-12-24 13:52:58 | Network rules changed | unknown | payments | ChoApplication/store | changed: NetworkPolicy store-payments/default-deny was deleted. chorister put it back |
| 26 | 2026-12-24 13:52:59 | Foreign role binding found | unknown | payments | ChoApplication/store | binding: RoleBinding store-payments/helper |
| 27 | 2026-12-24 13:53:04 | Foreign network policy gone | unknown | auth | ChoApplication/store | policy: NetworkPolicy store-auth/tryout |
| 28 | 2026-12-24 13:53:09 | Admission rules restored | unknown | - | ChoCluster/cluster | - |
| 29 | 2026-12-24 13:53:09 | Domain isolated | kubernetes-admin | web | ChoApplication/store | - |
| 30 | 2026-12-24 13:53:11 | Opening requested | kubernetes-admin | - | ChoApplication/store | opens: everything in store/payments may reach api in store/auth on port 8080; other domains of store that declare it may reach api.... request: store-opens-7KQ2MZ4TXA |
| 31 | 2026-12-24 13:53:13 | Opening approved | olga@example.com | - | ChoApplication/store | request: store-opens-7KQ2MZ4TXA. role: org-admin |
| 32 | 2026-12-24 13:53:14 | Opening in force | system:chorister-controller | - | ChoApplication/store | approved by: olga@example.com. request: store-opens-7KQ2MZ4TXA. written by: kubernetes-admin |

## 8. Before the application was made

This was wrong or not known in the cluster, and over when the application was made at 2026-12-24 13:52:25. The audit log of this bundle has no earlier application with this name. What somebody did to the cluster then can still be there, and the other parts show how it is now. The worst first:

- **There is no audit log before 2026-12-24 13:50:53**: the period begins at 2026-09-25 13:53:22, but chorister began the log then. Either it was new in this cluster, or the old log was removed (see part 7)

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

This summary is made from those files and adds nothing. It is there twice: `SUMMARY.html` is for a browser, and `SUMMARY.md` is the same as plain text.

What may be secret is not in here, and `***` stands in its place: the values of environment variables, of HTTP headers and of annotations and labels that people made up, commands with their arguments, logins and parameters in addresses, and the description that somebody wrote for a change. Secrets were not read. From all other texts chorister takes out what looks like a password or a token. It can't recognise every one: a password that somebody used as a name or in a path is in here. In the audit log this happened before each event was written. Lines that somebody else put there are as they wrote them, and the check of the log reports them.

## 10. How to check that this bundle is genuine

This page alone proves nothing: whoever passes it on can change it. Checking takes the whole bundle, and one thing that you got in another way than the bundle, such as by phone, from whoever collected it: its digest, which is a checksum of everything in it, or the public key that belongs to its signature. Then one of these says whether it is genuine:

- With the digest: `chorister admin evidence verify BUNDLE --digest DIGEST`
- With the public key, if the bundle is signed: `chorister admin evidence verify BUNDLE --public-key FILE`

BUNDLE is the file or folder you were given. This needs no access to the cluster and no network. The check fails if a file was changed, added or removed, if this page says something else than the other files, or if an event in the audit log is missing or was changed. Get the program chorister from its makers and not from whoever gave you the bundle. It has to know format 35 of bundles, as the version named at the top does.

Without chorister: the SHA-256 checksum of `manifest.json` has to be the digest, and that file has the checksum of every other one. This shows that nobody changed the files since, but not that this page says what is in them.
