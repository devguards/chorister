# Evidence for the application bank

**3 things are wrong now.** 9 things could not be checked. Part 1 has the list.

Were only declared links open?

- When this was collected: **not known for everything**. Nothing was found open that nobody declared, but part 1 has what could not be checked.
- In the period: chorister recorded nothing else, but nobody can say it for the time when the rules that let only chorister change the network were not all in force, nor for the time when chorister didn't have all of its rights.

How often chorister looks: while it runs, it compares what is open with what is declared about once a minute, in a very large cluster less often, and records a difference that it finds twice in a row, so one that was over within two minutes can be missing here, unless it came from a network policy that somebody else made or changed: those it records at once.

What this bundle can't show: who used a path, whether the cluster told the truth, what administrators did past chorister unless an event says so, and anything from before the period. Nor who read a Secret (the login of a database, for instance) or used `kubectl exec`: look for that in the audit log of the Kubernetes API server, if it is on.

Links between domains that were opened or taken back in the period: 2 links (1 ended because somebody took it back or changed it; 1 not taken back). The table of links in part 2 says by whom and when.

**1 request waits for approval now**, and what is asked for is closed until then. Part 2 says what it is and who asked.

Approvals of what the application opens, given in the period: 2. None has a remark about the approver.

Approvals of promotions, given in the period: 3. chorister checked for each of them that whoever approved is a person, didn't ask for it and isn't on record as having changed the sandbox since the last promotion from it. None has a remark about the approver.

Collected at 2026-12-26 05:52:15 by ada@example.com. All times are UTC.

- What happened: from 2026-09-27 05:52:16 to 2026-12-26 05:52:16.
- The application was made at 2026-12-26 05:51:34, so there is nothing about it from before. Entries from before are about the cluster.
- Everything else: as it was at the time of collection, not over the whole period.
- Cluster: `5378d8fa-bfdc-49c6-a233-9a5f9b0fd3bd`. Made by chorister dev.
- **This bundle holds personal data**: names and addresses of people who asked, approved or have access. Pass it on with care.

An application is divided into domains, and nothing gets from one to another unless it is declared. A sandbox is a closed place of one person for trying things out, and it begins empty. A pod is a running program. A network policy is a rule that opens or closes paths between pods, and a RoleBinding gives somebody rights.

Part 1 is the result. The other parts are for looking things up, and each says which file it is from.

In names of places, `bank-x` is the domain x of this application, `bank-x-sandbox-y` is its sandbox y, and what follows a slash is one program there. Other names are other parts of the cluster or outside it.

## 1. What is wrong, and what could not be checked

Wrong now, the worst first:

- **Check failed: Rules and webhooks installed that let only chorister change network policies, people's access and production components**: ValidatingAdmissionPolicy chorister-network-policies is missing; ValidatingAdmissionPolicyBinding chorister-network-policies is missing; ValidatingAdmissionPolicy chorister-rights is missing; and 23 more, see there. One that somebody deleted stays away until an administrator runs "chorister setup" again (see part 6, admission-rules-installed)
- **Check failed: chorister has its rights in the cluster, and the API server reaches its webhooks**: chorister can't make passwords, and renew certificates (it may not create, delete, get, list, patch, update, watch secrets); chorister can't put back the rules and webhooks that keep others out (it may not create, get, list, update, watch customresourcedefinitions.apiextensions.k8s.io, mutatingwebhookconfigurations.admissionregistration.k8s.io, validatingwebhookconfigurations.admissionregistration.k8s.io and not get, list, update, watch validatingadmissionpolicies.admissionregistration.k8s.io, validatingadmissionpolicybindings.admissionregistration.k8s.io and not list mutatingadmissionpolicies.admissionregistration.k8s.io, mutatingadmissionpolicybindings.admissionregistration.k8s.io and not list, watch endpointslices.discovery.k8s.io); chorister can't have programs watched (it may not create, delete, get, list, patch, update, watch tracingpoliciesnamespaced.cilium.io); and 11 more, see there. An administrator gives the rights back with "chorister setup" (see part 6, chorister-can-work)
- **Check failed: Audit events stored in Loki, with a retention set**: auditRetention is not set in the application policy. Say in the application how long events have to stay (policy.auditRetention, such as 2y) (see part 6, audit-log-stored)

Not checked, so a path may be open that nobody declared:

- **Access**: whether these nodes enforce the network policies, because no agent of Cilium is ready there: no nodes found (see part 2)
- **Access**: which pods Cilium manages: its list of endpoints can't be read (see part 2)
- **Check without a result: Network of all domain namespaces closed by default, and the policies enforced**: whether these nodes enforce the network policies, because no agent of Cilium is ready there: no nodes found; which pods Cilium manages: its list of endpoints can't be read; bank-reports (policy database-allow-egress-to-payments-5432 allows some egress that chorister didn't declare) (see part 6, network-default-deny)

Not checked, so it may be right or wrong. This is not about open paths:

- **Check without a result: Encryption at rest for persistent storage**: database bank-payments/ledger (no volume found) (see part 6, volumes-encrypted)
- **Check without a result: Backups of each database in production work, with a complete one of the last two days, and later changes get into the bucket within minutes**: bank-payments/ledger (It has no backup yet) (see part 6, databases-backed-up)
- **Check without a result: CIS Kubernetes Benchmark (kube-bench)**: No benchmark result was collected: chorister starts this check of the cluster's own settings, but doesn't read the result yet. Read ChoCluster status.cisBenchmark: "" (see part 6, kube-bench-result)
- **Check without a result: Images in production scanned every day, without critical vulnerabilities**: the controller hasn't said whether it scans images (no condition VulnerabilityScanningReady); domain payments: runs images that no report is about: registry.example.com/api:3@sha256:333333333333; domain reports: runs images that no report is about: registry.example.com/web:2@sha256:222222222222 (see part 6, images-scanned)
- **Check without a result: Only the controller reaches the audit log**: cho-monitoring (namespaces "cho-monitoring" not found) (see part 6, audit-log-access)
- **There is no audit log before 2026-12-26 05:51:40**: the period begins at 2026-09-27 05:52:16, but chorister began the log then. Either it was new in this cluster, or the old log was removed (see part 7)

Declared, but closed. This gives nobody more access than declared, but something may not work:

- bank-reports (all pods) to bank-payments/payments-ledger, TCP 6432. The reason: chorister opens it when the database knows the login of the consumer (see part 2)

## 2. Who can reach what

From `access.json`.

Every path that is open or declared, into, out of and inside the application. What is not in these tables is closed. This is what the network policies allow. It says nothing about who used a path.

### Not as declared

| From | To | Port | Open | Declared by |
|---|---|---|---|---|
| bank-reports (all pods) | bank-payments/payments-ledger | TCP 6432 | **no, though declared** | consumes of all programs of domain reports, supplies of domain payments: ChoDatabase ledger, port 5432 of its Service, login bank.reports to ledger (read) |

### From one domain to another

No such way is open as declared.

### To and from the world outside

| From | To | Port | Declared by |
|---|---|---|---|
| the databases of bank-payments | s3.example.com | TCP 443 | databaseBackups of the ChoCluster |

### What programs need from the cluster

chorister opens these by itself where programs need them.

| From | To | Port | Declared by |
|---|---|---|---|
| bank-payments (other pods); bank-payments-sandbox-dana (all pods); what starts the backups of the databases in bank-payments; bank-payments/payments-ledger; bank-reports (all pods); bank-reports-sandbox-erin (all pods) | kube-system/kube-dns | TCP 53, UDP 53 (only lookups of names in cluster.local) | dns |
| what starts the backups of the databases in bank-payments-sandbox-dana; the databases of bank-payments-sandbox-dana; what starts the backups of the databases in bank-payments; the databases of bank-payments | the Kubernetes API server | TCP 36377 | ChoDatabase, which needs the API server to run |
| the databases of bank-payments | kube-system/kube-dns | TCP 53, UDP 53 (only lookups of names in cluster.local; lookups of s3.example.com) | dns |

### Inside one domain or sandbox

Programs in the same domain, or in the same sandbox, may reach each other.

| From | To | Port | Declared by |
|---|---|---|---|
| bank-payments (all pods); bank-reports (all pods) | the same place | any port | same domain |
| bank-payments-sandbox-dana (all pods); bank-reports-sandbox-erin (all pods) | the same place | any port | same sandbox |

What the last column means:

- **consumes** and **supplies**: a domain asks for something, and another one offers it. The way is open only if both do.
- **port 5432 of its Service**: programs call a database on port 5432. In front of the database stands a program that takes these calls on port 6432, and that is the port the network policies see. Both numbers are the same way in.
- **(read)**: the login that the programs of this domain have to that database. It may read all its tables and change nothing.
- **dns**: looking up the address that belongs to a name. kube-dns is the program of the cluster that answers.
- **ChoDatabase, which needs the API server to run**: what keeps a database running and starts its backups writes into the cluster how that goes, such as which copy of the database is the main one.
- **databaseBackups of the ChoCluster**: the setting for the whole cluster that says where backups of databases go.

To know when reading this:

- The node a pod runs on always gets in, because Kubernetes checks the health of pods from there. So does whoever has access to that node.
- A host outside the cluster is recognised by its address. Other hosts on the same address can be reached too.
- Cilium counts with the settings that its agents started with. What somebody changed inside a running agent, from its pod or its node, can't be seen here. It ends when the agent restarts.
- Ingress from the internet also needs a route at the gateway. This compares what the network lets through.

Whether the cluster of production encrypted what goes from node to node, by what its nodes told chorister. It asks them every five minutes at most, so what was over before it asked isn't here, and it only puts on record that a node couldn't be asked if that took 15 minutes:

- From 2026-09-27 05:52:16 to 2026-12-26 05:52:16: it isn't known: the audit log doesn't say it. Promotions of this application into production that began then: bank-payments-first (event 16), bank-reports-first (event 22), bank-payments-second (event 29)

Cilium encrypts what pods send to pods on other nodes. It doesn't encrypt between pods on the same node, to or from a node itself and pods on its network, or what enters or leaves the cluster.

### Links opened or taken back in the period

**A link opens only after somebody else approved it**, who has a role for that and changed nothing in the application since the last approval. Whoever has the right to change an application can declare one alone, and until the approval it is closed. Taking one back needs nobody, and chorister follows within seconds. Both sides of a link between two domains of this application are in the same object, so one request is about both. A link between two applications needs an approval in both, which can be of the same person.

Fewer approvals than before, another role that can approve and a less sensitive domain wait for approval in the same way.

What chorister can't tell: whether two accounts belong to one person, and who wrote what a service account declared, for example from Git. The right to change an application comes from an administrator of the cluster, not from chorister, and this bundle doesn't show who has it. A way to the world outside the cluster also needs a ChoNetwork in production, and that takes a promotion.

From `audit-log.json` alone, so links that are gone today are here too. A link is there while both sides declare it and that is approved: one domain asks for something, and the other one offers it.

| From | To | Declared | Approved | Taken back | Open at most |
|---|---|---|---|---|---|
| bank-reports (all programs) | bank-payments: database ledger (may read), port 5432 | by ada@example.com at 2026-12-26 05:51:34 (event 1) | by olga@example.com with request bank-opens-99de0b522b of application bank at 2026-12-26 05:51:56 (event 10) | no | since 2026-12-26 05:51:56. Login to the database made at 2026-12-26 05:52:15 (event 38) |
| bank-reports/web | bank-payments: api, port 8080 | by ada@example.com at 2026-12-26 05:52:07 (event 31) | by olga@example.com with request bank-opens-0eadc25ed1 of application bank at 2026-12-26 05:52:10 (event 34) | by olga@example.com at 2026-12-26 05:52:11 (event 35) | from 2026-12-26 05:52:10 to 2026-12-26 05:52:12 |

Waits for approval now, so it is closed:

- In application bank: web in bank/reports may reach api in bank/payments on port 8080. Request bank-opens-ba0d81e8bb, asked for by system:serviceaccount:argocd:argocd-application-controller at 2026-12-26 05:52:13 (event 37). Written by the service account system:serviceaccount:argocd:argocd-application-controller: chorister can't tell whether the approver wrote it. Nobody approved it yet

What the log can't tell:

- The moment when a link opened or closed. chorister opens one only after the event is written, and only when what it leads to is there, so "Open at most" is the longest it can have been. It closes one before it writes the event, usually seconds after somebody took it back. If the audit log took nothing then, or chorister didn't run, the event comes later, and the line has both times. It compares every minute. If twice in a row a link isn't as declared, there is an event, and the line names it.
- What was declared for a moment only. If somebody changes an application twice before chorister looks, or while the log takes nothing, the log has what it said in the end, what one of the changes took back, and names of the others in events of their own. chorister opened nothing for what was in between, and what was taken back stays closed until somebody approves it again.
- Anything before 2026-12-26 05:51:40, when the log begins.

## 3. Who approved changes to production

From `promotions.json`.

What runs in production changes only by a promotion: somebody asks to copy a sandbox there, and others approve. A link opens only after somebody else approved it too, see part 2. These are all requests that still exist, also older ones. Requests that were deleted are only in the audit log.

The application now asks for 1 approval, by somebody with one of these roles: org-admin. An approval takes a person who neither asked for the promotion nor is on record as having changed the sandbox since the last one from it: chorister refuses any other now.

Each request is compared with the audit log: who asked, who approved in which role, the checksum of the change and its images. The number of the event stands behind each decision. Where there is none, the top says why. Images are named with the beginning of their checksum.

| Asked at | Domain | Asked by | Changed the sandbox | Decided | State | What | Request |
|---|---|---|---|---|---|---|---|
| 2026-12-26 05:51:59 | payments | dana@example.com (event 13) | dana@example.com | approved by olga@example.com (org-admin) at 2026-12-26 05:51:59 (event 14) | Completed | ChoCompute/api registry.example.com/api:1@sha256:111111111111; ChoDatabase/ledger | bank-payments-first |
| 2026-12-26 05:52:02 | reports | erin@example.com (event 19) | erin@example.com | approved by olga@example.com (org-admin) at 2026-12-26 05:52:03 (event 20) | Completed | ChoCompute/web registry.example.com/web:2@sha256:222222222222 | bank-reports-first |
| 2026-12-26 05:52:05 | payments | dana@example.com (event 26) | dana@example.com, erin@example.com | approved by olga@example.com (org-admin) at 2026-12-26 05:52:05 (event 27) | Completed | ChoCompute/api registry.example.com/api:3@sha256:333333333333; ChoDatabase/ledger | bank-payments-second |

"Changed the sandbox" has everybody who did since it was made, or since the last promotion from it was complete, as the request itself names them. The authors named below for each request are the same people as the audit log has them, with what they did. A change counts even if it was undone again, so a request can name somebody whose change it no longer has. "unknown" is somebody whom chorister didn't see, because its webhooks were off.

Other programs could change what these people wrote before it was stored, with these mutating webhooks or policies: mutating-webhook-configuration (5 events from 11 to 25). chorister can't tell whether they did, so what they changed has the name of the person here.

What these requests change in production if they are carried out, as they show it to those who decide. They also show the values of variables, commands and labels, which are left out here.

### Request bank-payments-first

- Authors: dana@example.com made ChoCompute/api, made ChoDatabase/ledger (events 11 and 12)
- ChoDatabase/ledger begins with the backup s3://backups/sgbackups.stackgres.io/bank-payments/payments-ledger/1759302000/16
- Adds ChoCompute/api: image: "registry.example.com/api:1@sha256:111111111111"; port: 8080; replicas: 1; variant: "long-running"
- Adds ChoDatabase/ledger: restoreFrom: "s3://backups/sgbackups.stackgres.io/bank-payments/payments-ledger/1759302000/16"; engine: "postgres"; size: "small"

### Request bank-reports-first

- Authors: erin@example.com made ChoCompute/web (event 18)
- Adds ChoCompute/web: image: "registry.example.com/web:2@sha256:222222222222"; port: 8080; replicas: 1; variant: "long-running"

### Request bank-payments-second

- Authors: dana@example.com changed ChoCompute/api (image, replicas) (event 24); erin@example.com changed ChoDatabase/ledger (size) (event 25)
- Changes ChoCompute/api: image: "registry.example.com/api:1@sha256:111111111111" -&gt; "registry.example.com/api:3@sha256:333333333333"; replicas: 1 -&gt; 3
- Changes ChoDatabase/ledger: size: "small" -&gt; "medium"
- The approvers were warned: ChoDatabase ledger gets the size medium instead of small. The database is away for about half a minute while it starts again

## 4. Who has access

From `memberships.json`.

Access that was given through chorister. Administrators of the cluster can do everything and are not in this list.

| Who | Domain | Role | State | Since | Until | Last event |
|---|---|---|---|---|---|---|
| dana@example.com | payments | developer | Active | 2026-12-26 05:51:52 | - | Granted, ada@example.com (event 3) |
| olga@example.com | payments | org-admin | Active | 2026-12-26 05:51:54 | - | Granted, ivan@example.com (event 7) |
| erin@example.com | reports | developer | Active | 2026-12-26 05:51:53 | - | Granted, ada@example.com (event 5) |
| olga@example.com | reports | org-admin | Active | 2026-12-26 05:51:54 | - | Granted, ivan@example.com (event 8) |

Other programs could change what these people wrote before it was stored, with these mutating webhooks or policies: mutating-webhook-configuration (4 events from 3 to 8). chorister can't tell whether they did, so what they changed has the name of the person here.

## 5. Scans for vulnerabilities

From `scans.json`.

| Scanned at | Domain | Reason | Images | Scanner | Result |
|---|---|---|---|---|---|
| 2026-12-26 05:52:00 | payments | promotion | registry.example.com/api:1@sha256:111111111111 | signature-scanner | no critical ones |
| 2026-12-26 05:52:03 | reports | promotion | registry.example.com/web:2@sha256:222222222222 | signature-scanner | no critical ones |
| 2026-12-26 05:52:06 | payments | promotion | registry.example.com/api:3@sha256:333333333333 | signature-scanner | no critical ones |

## 6. Checks

From `compliance.json`.

The application has the compliance level "standard", which decides which checks there are.

A check supports the controls named with it; it doesn't satisfy them. It looks at the parts of this cluster that its evidence names, at one moment. Which controls a check supports is chorister's own judgement. Whether a control is met is for an auditor to decide, who also needs evidence about people and processes. Frameworks: SOC 2 (2017 Trust Services Criteria); ISO/IEC 27001:2022, Annex A; CIS Kubernetes Benchmark v2.0.1.

| Check | What it is about | Result | Supports | What was looked at |
|---|---|---|---|---|
| pod-security-restricted | Pod Security level "restricted" enforced on all domain namespaces | Pass | SOC 2 CC7.1; ISO 27001 A.8.9; CIS K8s 5.2.1, 5.2.2, 5.2.3, 5.2.4, 5.2.5, 5.2.6, 5.2.7, 5.2.8, 5.2.9, 5.2.10, 5.2.11, 5.2.12, 5.6.2 | Read the enforced Pod Security level of each domain namespace and which version of its rules; pods created before it was set, and exemptions in the settings of the API server, were not looked at. ok: bank-payments; bank-reports |
| network-default-deny | Network of all domain namespaces closed by default, and the policies enforced | **Unknown** | SOC 2 CC6.1, CC6.6; ISO 27001 A.8.20, A.8.22; CIS K8s 5.3.2 | Read the NetworkPolicies and Cilium policies that apply to each domain namespace in this cluster, and whether the Cilium agents enforce them. No traffic was sent. could not check: whether these nodes enforce the network policies, because no agent of Cilium is ready there: no nodes found; which pods Cilium manages: its list of endpoints can't be read; bank-reports (policy database-allow-egress-to-payments-5432 allows some egress that chorister didn't declare) |
| admission-rules-installed | Rules and webhooks installed that let only chorister change network policies, people's access and production components | **Fail** | SOC 2 CC6.1, CC6.3, CC8.1; ISO 27001 A.5.18, A.8.9, A.8.32 | Compared the admission policies, their bindings, the webhook configurations and the kinds of chorister in this cluster with those chorister ships. Whether they were missing or others before is in the audit log: AdmissionRulesMissing, WebhooksMissing, SchemasMissing. failed: ValidatingAdmissionPolicy chorister-network-policies is missing; ValidatingAdmissionPolicyBinding chorister-network-policies is missing; ValidatingAdmissionPolicy chorister-rights is missing; ValidatingAdmissionPolicyBinding chorister-rights is missing; ValidatingAdmissionPolicy chorister-namespaces is missing; ValidatingAdmissionPolicyBinding chorister-namespaces is missing; ValidatingAdmissionPolicy chorister-promotions is missing; ValidatingAdmissionPolicyBinding chorister-promotions is missing; ValidatingAdmissionPolicy chorister-components is missing; ValidatingAdmissionPolicyBinding chorister-components is missing; ValidatingAdmissionPolicy chorister-volumes is missing; ValidatingAdmissionPolicyBinding chorister-volumes is missing; ValidatingAdmissionPolicy chorister-parts is missing; ValidatingAdmissionPolicyBinding chorister-parts is missing; ValidatingAdmissionPolicy chorister-services is missing; ValidatingAdmissionPolicyBinding chorister-services is missing; ValidatingAdmissionPolicy chorister-connections is missing; ValidatingAdmissionPolicyBinding chorister-connections is missing; ValidatingAdmissionPolicy chorister-own-namespace is missing; ValidatingAdmissionPolicyBinding chorister-own-namespace is missing; ValidatingAdmissionPolicy chorister-schemas is missing; ValidatingAdmissionPolicyBinding chorister-schemas is missing; ValidatingAdmissionPolicy chorister-monitoring is missing; ValidatingAdmissionPolicyBinding chorister-monitoring is missing; MutatingWebhookConfiguration chorister-mutating-webhook-configuration is missing; ValidatingWebhookConfiguration chorister-validating-webhook-configuration is missing |
| chorister-can-work | chorister has its rights in the cluster, and the API server reaches its webhooks | **Fail** | SOC 2 CC6.1, CC7.2; ISO 27001 A.8.9 | Compared the ClusterRoles bound to the account of chorister, the Service of its webhooks and the EndpointSlices of that with those chorister ships. Whether they were others before is in the audit log: OwnRightsMissing, WebhookServiceMissing. failed: chorister can't make passwords, and renew certificates (it may not create, delete, get, list, patch, update, watch secrets); chorister can't put back the rules and webhooks that keep others out (it may not create, get, list, update, watch customresourcedefinitions.apiextensions.k8s.io, mutatingwebhookconfigurations.admissionregistration.k8s.io, validatingwebhookconfigurations.admissionregistration.k8s.io and not get, list, update, watch validatingadmissionpolicies.admissionregistration.k8s.io, validatingadmissionpolicybindings.admissionregistration.k8s.io and not list mutatingadmissionpolicies.admissionregistration.k8s.io, mutatingadmissionpolicybindings.admissionregistration.k8s.io and not list, watch endpointslices.discovery.k8s.io); chorister can't have programs watched (it may not create, delete, get, list, patch, update, watch tracingpoliciesnamespaced.cilium.io); chorister can't write settings and the end of the audit log (it may not create, delete, get, list, patch, update, watch configmaps); chorister can't make or delete the storage of components (it may not create, delete, get, list, patch, update, watch persistentvolumeclaims and not get persistentvolumes and not get, list, watch storageclasses.storage.k8s.io); chorister can't make names lead to components, or away from them (it may not create, delete, get, list, patch, update, watch gateways.gateway.networking.k8s.io, httproutes.gateway.networking.k8s.io, services); chorister can't see whether something else opens a path (it may not get endpoints and not get, list, watch ciliumclusterwidenetworkpolicies.cilium.io, nodes); chorister can't write down what it found, or what is on record (it may not create, delete, get, list, patch, update, watch choapplications.chorister.dev, chocaches.chorister.dev, choclusters.chorister.dev, chocomputes.chorister.dev, chodatabases.chorister.dev, chodomainmemberships.chorister.dev, chonetworks.chorister.dev, choopeningrequests.chorister.dev, chopromotionrequests.chorister.dev, choqueues.chorister.dev, chosandboxes.chorister.dev, chostorages.chorister.dev, chovulnerabilityreports.chorister.dev and not get, patch, update choapplications/status.chorister.dev, chocaches/status.chorister.dev, choclusters/status.chorister.dev, chocomputes/status.chorister.dev, chodatabases/status.chorister.dev, chodomainmemberships/status.chorister.dev, chonetworks/status.chorister.dev, choopeningrequests/status.chorister.dev, chopromotionrequests/status.chorister.dev, choqueues/status.chorister.dev, chosandboxes/status.chorister.dev, chostorages/status.chorister.dev, chovulnerabilityreports/status.chorister.dev and not update choapplications/finalizers.chorister.dev, chocaches/finalizers.chorister.dev, choclusters/finalizers.chorister.dev, chocomputes/finalizers.chorister.dev, chodatabases/finalizers.chorister.dev, chodomainmemberships/finalizers.chorister.dev, chonetworks/finalizers.chorister.dev, chopromotionrequests/finalizers.chorister.dev, choqueues/finalizers.chorister.dev, chosandboxes/finalizers.chorister.dev, chostorages/finalizers.chorister.dev); chorister can't close links, or open declared ones (it may not create, delete, get, list, patch, update, watch ciliumnetworkpolicies.cilium.io, networkpolicies.networking.k8s.io); chorister can't give people access, or take it away (it may not bind clusterroles.rbac.authorization.k8s.io and not create, delete, get, list, patch, update, watch rolebindings.rbac.authorization.k8s.io, roles.rbac.authorization.k8s.io); chorister can't make, back up or change databases (it may not create, delete, get, list, patch, update, watch sgclusters.stackgres.io, sginstanceprofiles.stackgres.io, sgobjectstorages.stackgres.io, sgscripts.stackgres.io and not create, delete, get, list, update, watch sgbackups.stackgres.io); chorister can't start, change or stop what runs (it may not create, delete, get, list, patch, update, watch cronjobs.batch, deployments.apps, horizontalpodautoscalers.autoscaling, jobs.batch, limitranges, poddisruptionbudgets.policy, resourcequotas, statefulsets.apps and not delete, get, list, watch pods and not get serviceaccounts and not list controllerrevisions.apps, events, replicasets.apps); chorister can't make or mark the namespaces of applications (it may not create, delete, get, list, patch, update, watch namespaces); the Service chorister-webhook-service is missing |
| only-admins-bypass-rules | Only cluster administrators have rights that lead past the admission rules, no other people | Pass | SOC 2 CC6.1, CC6.3; ISO 27001 A.5.18, A.8.3 | Read all cluster roles and who has them, and the roles in the namespaces of accounts that the rules let through. Not seen here: who is in a group, who has a certificate of an administrator or of a part of Kubernetes, who has access to a node, and rights that don't come from RBAC. Administrators, who can switch the rules off: group system:masters through ClusterRoleBinding cluster-admin (cluster-admin). ok: nobody else |
| volumes-encrypted | Encryption at rest for persistent storage | **Unknown** | SOC 2 CC6.1; ISO 27001 A.8.24 | Read the volume claims in each domain namespace, the volume bound to each and the StorageClass it was made from, and whether every database, queue, cache and storage that keeps data has a volume. If an administrator declared with the annotation storageclass.kubernetes.io/is-encrypted that a class encrypts, that was believed. Backups, buckets and the disks themselves were not looked at. could not check: database bank-payments/ledger (no volume found) |
| databases-backed-up | Backups of each database in production work, with a complete one of the last two days, and later changes get into the bucket within minutes | **Unknown** | SOC 2 A1.2; ISO 27001 A.8.13 | Read what chorister noted in the status of each database in the domain namespaces when StackGres reported a backup as complete, and when it looked whether that and which files with changes are in the bucket. No backup was restored for this. could not check: bank-payments/ledger (It has no backup yet) |
| kube-bench-result | CIS Kubernetes Benchmark (kube-bench) | **Unknown** | SOC 2 CC7.1; ISO 27001 A.8.9 | No benchmark result was collected: chorister starts this check of the cluster's own settings, but doesn't read the result yet. Read ChoCluster status.cisBenchmark: "" |
| traffic-encrypted | Encryption between nodes for confidential and restricted domains | NotApplicable | SOC 2 CC6.7; ISO 27001 A.8.20, A.8.24 | Read the sensitivity of each domain: none is confidential or restricted |
| spec-enforced | No setting in use that chorister doesn't act on | NotApplicable | none | Compared what the application, its memberships and the resources in its domain namespaces set with the list of settings that chorister knows it doesn't act on; whether the others have an effect was not looked at here |
| images-scanned | Images in production scanned every day, without critical vulnerabilities | **Unknown** | SOC 2 CC7.1; ISO 27001 A.8.8 | Read the conditions VulnerabilityScanningReady and NoCriticalVulnerabilities, the report of the last scan of each domain, and the images of the pods and ChoComputes in its namespace in this cluster. Images are compared by address: where the node doesn't say which digest it runs behind a tag, that tag can have changed since the scan. Compliance standard also asks for a scan before every promotion. could not check: the controller hasn't said whether it scans images (no condition VulnerabilityScanningReady); domain payments: runs images that no report is about: registry.example.com/api:3@sha256:333333333333; domain reports: runs images that no report is about: registry.example.com/web:2@sha256:222222222222 |
| audit-log-stored | Audit events stored in Loki, with a retention set | **Fail** | SOC 2 CC7.2; ISO 27001 A.8.15 | Read the application's condition AuditReady, the time of the controller's last check and the application's policy; how long the log store really keeps events was not checked. failed: auditRetention is not set in the application policy. ok: Loki took a line at 2026-12-26T05:52:15Z |
| audit-log-access | Only the controller reaches the audit log | **Unknown** | SOC 2 CC6.1; ISO 27001 A.8.3, A.8.15 | Read the network policies of the Loki that the ChoCluster runs, and whether the Cilium agents enforce them. No traffic was sent. Whoever may create pods or policies in its namespace, or pods on the network of its node, can still write to it: "chorister admin audit verify" finds events added that way, and wasn't run here. could not check: cho-monitoring (namespaces "cho-monitoring" not found) |

## 7. What happened

From `audit-log.json`.

chorister numbers its events and puts into each a checksum of the one before, so that a change or a gap shows. 39 events have an intact checksum.

No event of the period is missing or was changed, up to the last one the cluster knows of.

Only events about this application and about the whole cluster are shown. The file has those of other applications too, because the check needs all of them. It also has all details of each event, such as what was declared or found; the table only has the most important ones, and says only once what all events of a promotion have in common.

Other programs could change what these people wrote before it was stored, with these mutating webhooks or policies: mutating-webhook-configuration (15 events from 1 to 36). chorister can't tell whether they did, so what they changed has the name of the person here.

| Nr | Time | What | Who | Domain | Object | Details |
|---|---|---|---|---|---|---|
| 1 | 2026-12-26 05:51:39 | Application created | ada@example.com | - | ChoApplication/bank | - |
| 2 | 2026-12-26 05:51:41 | Opening requested | ada@example.com | - | ChoApplication/bank | opens: other domains of bank that declare it may reach ledger in bank/payments, on port 5432 if it is a ChoCompute. Those that declare.... request: bank-opens-99de0b522b |
| 3 | 2026-12-26 05:51:53 | Membership granted | ada@example.com | payments | ChoDomainMembership/dana-payments | identity: dana@example.com. role: developer |
| 4 | 2026-12-26 05:51:53 | Sandbox created | ada@example.com | payments | ChoSandbox/bank-payments-dana | name: dana. owner: dana@example.com |
| 5 | 2026-12-26 05:51:53 | Membership granted | ada@example.com | reports | ChoDomainMembership/erin-reports | identity: erin@example.com. role: developer |
| 6 | 2026-12-26 05:51:54 | Sandbox created | ada@example.com | reports | ChoSandbox/bank-reports-erin | name: erin. owner: erin@example.com |
| 7 | 2026-12-26 05:51:54 | Membership granted | ivan@example.com | payments | ChoDomainMembership/olga-payments | identity: olga@example.com. role: org-admin |
| 8 | 2026-12-26 05:51:54 | Membership granted | ivan@example.com | reports | ChoDomainMembership/olga-reports | identity: olga@example.com. role: org-admin |
| 9 | 2026-12-26 05:51:56 | Opening approved | olga@example.com | - | ChoApplication/bank | request: bank-opens-99de0b522b. role: org-admin |
| 10 | 2026-12-26 05:51:56 | Opening in force | system:chorister-controller | - | ChoApplication/bank | approved by: olga@example.com. request: bank-opens-99de0b522b. written by: ada@example.com |
| 11 | 2026-12-26 05:51:58 | Sandbox component created | dana@example.com | payments | ChoCompute/api | sandbox: dana |
| 12 | 2026-12-26 05:51:58 | Sandbox component created | dana@example.com | payments | ChoDatabase/ledger | sandbox: dana |
| 13 | 2026-12-26 05:51:59 | Promotion requested | dana@example.com | payments | ChoPromotionRequest/bank-payments-first | editors: dana@example.com. resources: ChoCompute/api registry.example.com/api:1@sha256:111111111111, ChoDatabase/ledger. more in the file |
| 14 | 2026-12-26 05:51:59 | Promotion approval given | olga@example.com | payments | ChoPromotionRequest/bank-payments-first | role: org-admin |
| 15 | 2026-12-26 05:52:00 | Promotion approved | system:chorister-controller | payments | ChoPromotionRequest/bank-payments-first | message: 1 of 1 required approvals received. sandbox: dana |
| 16 | 2026-12-26 05:52:00 | Promotion executing | system:chorister-controller | payments | ChoPromotionRequest/bank-payments-first | message: Started copying sandbox resources to production namespace |
| 17 | 2026-12-26 05:52:00 | Promotion completed | system:chorister-controller | payments | ChoPromotionRequest/bank-payments-first | message: The promoted resources run in production |
| 18 | 2026-12-26 05:52:02 | Sandbox component created | erin@example.com | reports | ChoCompute/web | sandbox: erin |
| 19 | 2026-12-26 05:52:02 | Promotion requested | erin@example.com | reports | ChoPromotionRequest/bank-reports-first | editors: erin@example.com. resources: ChoCompute/web registry.example.com/web:2@sha256:222222222222. sandbox: erin. ways: may reach ledger in domain payments, port 5432: all programs of domain reports |
| 20 | 2026-12-26 05:52:03 | Promotion approval given | olga@example.com | reports | ChoPromotionRequest/bank-reports-first | role: org-admin |
| 21 | 2026-12-26 05:52:03 | Promotion approved | system:chorister-controller | reports | ChoPromotionRequest/bank-reports-first | message: 1 of 1 required approvals received |
| 22 | 2026-12-26 05:52:03 | Promotion executing | system:chorister-controller | reports | ChoPromotionRequest/bank-reports-first | message: Started copying sandbox resources to production namespace |
| 23 | 2026-12-26 05:52:03 | Promotion completed | system:chorister-controller | reports | ChoPromotionRequest/bank-reports-first | message: The promoted resources run in production |
| 24 | 2026-12-26 05:52:05 | Sandbox component changed | dana@example.com | payments | ChoCompute/api | changed fields: image, replicas. sandbox: dana |
| 25 | 2026-12-26 05:52:05 | Sandbox component changed | erin@example.com | payments | ChoDatabase/ledger | changed fields: size. sandbox: dana |
| 26 | 2026-12-26 05:52:05 | Promotion requested | dana@example.com | payments | ChoPromotionRequest/bank-payments-second | editors: dana@example.com, erin@example.com. resources: ChoCompute/api registry.example.com/api:3@sha256:333333333333, ChoDatabase/ledger. sandbox: dana. more in the file |
| 27 | 2026-12-26 05:52:05 | Promotion approval given | olga@example.com | payments | ChoPromotionRequest/bank-payments-second | role: org-admin |
| 28 | 2026-12-26 05:52:06 | Promotion approved | system:chorister-controller | payments | ChoPromotionRequest/bank-payments-second | message: 1 of 1 required approvals received |
| 29 | 2026-12-26 05:52:06 | Promotion executing | system:chorister-controller | payments | ChoPromotionRequest/bank-payments-second | message: Started copying sandbox resources to production namespace |
| 30 | 2026-12-26 05:52:06 | Promotion completed | system:chorister-controller | payments | ChoPromotionRequest/bank-payments-second | message: The promoted resources run in production |
| 31 | 2026-12-26 05:52:08 | Application changed | ada@example.com | - | ChoApplication/bank | changed: domains\[payments\], domains\[reports\]. changed fields: domains\[payments\]/supplies, domains\[reports\]/consumes |
| 32 | 2026-12-26 05:52:08 | Opening requested | ada@example.com | - | ChoApplication/bank | opens: other domains of bank that declare it may reach ledger, and 2 more. request: bank-opens-0eadc25ed1 |
| 33 | 2026-12-26 05:52:10 | Opening approved | olga@example.com | - | ChoApplication/bank | request: bank-opens-0eadc25ed1. role: org-admin |
| 34 | 2026-12-26 05:52:10 | Opening in force | system:chorister-controller | - | ChoApplication/bank | approved by: olga@example.com. request: bank-opens-0eadc25ed1. written by: ada@example.com |
| 35 | 2026-12-26 05:52:12 | Application changed | olga@example.com | - | ChoApplication/bank | changed: domains\[reports\]. changed fields: domains\[reports\]/consumes |
| 36 | 2026-12-26 05:52:13 | Application changed | system:serviceaccount:argocd:argocd-application-controller | - | ChoApplication/bank | changed: domains\[reports\]. changed fields: domains\[reports\]/consumes |
| 37 | 2026-12-26 05:52:13 | Opening requested | system:serviceaccount:argocd:argocd-application-controller | - | ChoApplication/bank | opens: web in bank/reports may reach api in bank/payments on port 8080. remarks: Written by the service account system:serviceaccount:argocd:argocd-application-controller: chorister can't tell whether the.... request: bank-opens-ba0d81e8bb |
| 38 | 2026-12-26 05:52:15 | Database login made | system:chorister-controller | payments | ChoApplication/bank | access: read. consumer: bank/reports. database: payments/ledger. promoted by: dana@example.com. promotion: bank-payments-second. user: bank.reports |
| 39 | 2026-12-26 05:52:15 | Database first seen | system:chorister-controller | payments | ChoApplication/bank | database: payments/ledger. objects: SGCluster/payments-ledger (what StackGres filled in), and 2 more |

## 8. About this bundle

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

## 9. How to check that this bundle is genuine

This page alone proves nothing: whoever passes it on can change it. Checking takes the whole bundle, and one thing that you got in another way than the bundle, such as by phone, from whoever collected it: its digest, which is a checksum of everything in it, or the public key that belongs to its signature. Then one of these says whether it is genuine:

- With the digest: `chorister admin evidence verify BUNDLE --digest DIGEST`
- With the public key, if the bundle is signed: `chorister admin evidence verify BUNDLE --public-key FILE`

BUNDLE is the file or folder you were given. This needs no access to the cluster and no network. The check fails if a file was changed, added or removed, if this page says something else than the other files, or if an event in the audit log is missing or was changed. Get the program chorister from its makers and not from whoever gave you the bundle. It has to know format 36 of bundles, as the version named at the top does.

Without chorister: the SHA-256 checksum of `manifest.json` has to be the digest, and that file has the checksum of every other one. This shows that nobody changed the files since, but not that this page says what is in them.
