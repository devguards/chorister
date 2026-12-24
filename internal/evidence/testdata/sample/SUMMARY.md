# Evidence for the application store

Collected at 2026-12-24 12:56:20 by kubernetes-admin. All times are UTC.

- What happened: from 2026-09-25 12:56:21 to 2026-12-24 12:56:21.
- Everything else: as it was at the time of collection, not over the whole period.
- Cluster: `2c17e3b8-1872-4d8b-8b1d-d2b360ca1ed1`. Made by chorister dev.
- **This bundle holds personal data**: names and addresses of people who asked, approved or have access. Pass it on with care.

An application is divided into domains, and nothing gets from one to another unless it is declared. A sandbox is a copy of a domain for trying things out. A pod is a running program.

In names of places, `store-x` is the domain x of this application, `store-x-sandbox-y` is its sandbox y, and what follows a slash is one program there. Other names are other parts of the cluster or outside it.

## 1. What is wrong, and what could not be checked

**6 things were found wrong, 3 could not be checked.**

Wrong:

- **Open, but nobody declared it**: outside (all pods) can reach store-auth (all pods), any port. Allowed by NetworkPolicy store-auth/emergency
- Check failed. **Audit events stored in Loki, with a retention set**: Read the application's condition AuditReady, the time of the controller's last check and the application's policy; how long the log store really keeps events was not checked. failed: auditRetention is not set in the application policy. ok: Loki took a line at 2026-12-24T12:55:30Z
- **Rules were missing that let only chorister change the network, access and production** at 2026-12-24 12:29:41, see event 2 in the audit log. It ended at 2026-12-24 12:30:04, see event 5: problems=ValidatingAdmissionPolicy chorister-network-policies is missing; ValidatingAdmissionPolicyBinding chorister-network-policies is missing; ValidatingAdmissionPolicy chorister-role-bindings is missing; ValidatingAdmissionPolicyBinding chorister-role-bindings is missing; ValidatingAdmissionPoli... (more in the file)
- **Rules were missing that let only chorister change the network, access and production** at 2026-12-24 12:30:04, see event 4 in the audit log. It ended at 2026-12-24 12:30:04, see event 5: problems=ValidatingAdmissionPolicy chorister-network-policies is missing; ValidatingAdmissionPolicyBinding chorister-network-policies is missing; ValidatingAdmissionPolicy chorister-role-bindings is missing; ValidatingAdmissionPolicyBinding chorister-role-bindings is missing; ValidatingAdmissionPoli... (more in the file)
- **Rules were missing that let only chorister change the network, access and production** at 2026-12-24 12:32:02, see event 15 in the audit log. It ended at 2026-12-24 12:32:14, see event 17: problems=ValidatingAdmissionPolicyBinding chorister-network-policies is missing
- **Somebody added a network policy by hand** at 2026-12-24 12:32:08 in domain auth, see event 16 in the audit log. It had not ended when this was collected: appliesTo=store-auth, found={"spec":{"ingress":\[{"from":\[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"outside"}}}\]}\],"podSelector":{},"policyTypes":\["Ingress"\]}}, policy=NetworkPolicy store-auth/emergency

Not checked, so it may be right or wrong:

- Check without a result. **NetworkPolicy default-deny on all domain namespaces**: Read the NetworkPolicies and Cilium policies that apply to each domain namespace in this cluster. No traffic was sent. could not check: store-auth (policy emergency allows some ingress that chorister didn't declare). ok: store-payments; store-web
- Check without a result. **CIS Kubernetes Benchmark (kube-bench)**: Read ChoCluster status.cisBenchmark: "kube-bench scheduled weekly, results not collected"; no benchmark result was collected
- **There is no audit log before 2026-12-24 12:29:41**, though the period begins at 2026-09-25 12:56:21. chorister began it then: because it was new in this cluster, or because somebody removed the old one

Declared, but closed. This gives nobody more access than declared, but something may not work:

- store-web (all pods) to kube-system/kube-dns, TCP 53, UDP 53. domain web of application store is isolated

## 2. Who can reach what

From `access.json`.

Every path that is open or declared, into, out of and inside the application. What is not in this table is closed. This is what the network policies allow. It says nothing about who used a path.

| From | To | Port | Open | Declared by |
|---|---|---|---|---|
| outside (all pods) | store-auth (all pods) | any port | **YES, NOT DECLARED** | - |
| store-web (all pods) | kube-system/kube-dns | TCP 53, UDP 53 | **no, though declared** | dns |
| store-auth (all pods) | kube-system/kube-dns | TCP 53, UDP 53 (only lookups of names in cluster.local) | yes, as declared | dns |
| store-auth (all pods) | store-auth (all pods) | any port | yes, as declared | same domain |
| store-payments (all pods) | kube-system/kube-dns | TCP 53, UDP 53 (only lookups of names in cluster.local) | yes, as declared | dns |
| store-payments (all pods) | store-auth/api | TCP 8080 | yes, as declared | consumes of domain payments, supplies of domain auth |
| store-payments (all pods) | store-payments (all pods) | any port | yes, as declared | same domain |
| store-payments-sandbox-dana (all pods) | kube-system/kube-dns | TCP 53, UDP 53 (only lookups of names in cluster.local) | yes, as declared | dns |
| store-payments-sandbox-dana (all pods) | store-payments-sandbox-dana (all pods) | any port | yes, as declared | same sandbox |
| store-web (all pods) | store-web (all pods) | any port | yes, as declared | same domain |

These programs use the network of the machine they run on. No network policy applies to them, and each reaches every pod on that machine:

- kube-system/cilium-5h4kl on cho-net-control-plane
- kube-system/cilium-envoy-8pvv8 on cho-net-control-plane
- kube-system/cilium-operator-58fcd5848f-kk2jk on cho-net-control-plane
- kube-system/etcd-cho-net-control-plane on cho-net-control-plane
- kube-system/kube-apiserver-cho-net-control-plane on cho-net-control-plane
- kube-system/kube-controller-manager-cho-net-control-plane on cho-net-control-plane
- kube-system/kube-scheduler-cho-net-control-plane on cho-net-control-plane

To know when reading this:

- The node a pod runs on always gets in, because Kubernetes checks the health of pods from there. So does whoever has access to that node.
- A host outside the cluster is recognised by its address. Other hosts on the same address can be reached too.
- Ingress from the internet also needs a route at the gateway. This compares what the network lets through.

Domain web is isolated: somebody cut it off from everything on purpose. The audit log says who.

## 3. Who approved changes to production

From `promotions.json`.

Production changes only by a promotion: somebody asks to copy a sandbox there, and others approve. These are all requests that still exist, also older ones. Requests that were deleted are only in the audit log.

The application now asks for 1 approval, by somebody with one of these roles: org-admin. Nobody can approve their own request.

Each request is compared with the audit log: who asked, who approved in which role, the checksum of the change and its images. The number of the event stands behind each decision. Where there is none, the top says why.

| Asked at | Domain | Asked by | Decided | State | What | Request |
|---|---|---|---|---|---|---|
| 2026-12-24 12:30:35 | payments | dana@example.com (event 11) | approved by olga@example.com (org-admin) at 2026-12-24 12:30:37 (event 12) | Completed | ChoCompute/api busybox:1.36@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662 | store-payments-cwmzm |

## 4. Who has access

From `memberships.json`.

Access that was given through chorister. Administrators of the cluster can do everything and are not in this list.

| Who | Domain | Role | State | Since | Until |
|---|---|---|---|---|---|
| dana@example.com | payments | developer | Active | 2026-12-24 12:30:26 | - |
| olga@example.com | payments | org-admin | Active | 2026-12-24 12:30:26 | - |

## 5. Scans for vulnerabilities

From `scans.json`.

| Scanned at | Domain | Reason | Images | Scanner | Result |
|---|---|---|---|---|---|
| 2026-12-24 12:30:46 | payments | promotion | busybox:1.36@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662 | trivy | no critical ones |
| 2026-12-24 12:32:37 | payments | periodic | busybox:1.36@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662 | trivy | no critical ones |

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
| audit-log-stored | Audit events stored in Loki, with a retention set | **Fail** | SOC 2 CC7.2; ISO 27001 A.8.15 | Read the application's condition AuditReady, the time of the controller's last check and the application's policy; how long the log store really keeps events was not checked. failed: auditRetention is not set in the application policy. ok: Loki took a line at 2026-12-24T12:55:30Z |
| audit-log-access | Only the controller and Grafana reach the audit log | Pass | SOC 2 CC6.1; ISO 27001 A.8.3, A.8.15 | Read the network policies of the Loki that the ChoCluster runs. No traffic was sent. Whoever may create pods or policies in its namespace, or pods on the network of its node, can still write to it: "chorister admin audit verify" finds events added that way, and wasn't run here. ok: cho-monitoring (policy loki) |

## 7. What happened

From `audit-log.json`.

chorister numbers its events and puts into each a checksum of the one before, so that a change or a gap shows. 20 events have an intact checksum.

No event of the period is missing or was changed, up to the last one the cluster knows of.

Only events about this application and about the whole cluster are shown. The file has those of other applications too, because the check needs all of them.

Where it says "unknown", chorister sees that something changed, but not who did it. Only the audit log of the Kubernetes API server says that, if it is turned on.

| Nr | Time | What | Who | Domain | Object | Result | Details |
|---|---|---|---|---|---|---|---|
| 1 | 2026-12-24 12:29:41 | Cluster created | kubernetes-admin | - | ChoCluster/cluster | success | editedAt=2026-12-24T12:29:41Z, generation=1, spec={"observability":{"monitoringNamespace":"cho-monitoring","retention":{"metrics":"7d","logs":"90d","traces":"7d"}}}, specHash=245238c98b376b09fdccc78521117d4408bbc18f65c1ef71ad7c86069a4fd14c |
| 2 | 2026-12-24 12:29:41 | Admission rules missing | unknown | - | ChoCluster/cluster | success | problems=ValidatingAdmissionPolicy chorister-network-policies is missing; ValidatingAdmissionPolicyBinding chorister-network-policies is missing; ValidatingAdmissionPolicy chorister-role-bindings is missing; ValidatingAdmissionPolicyBinding chorister-role-bindings is missing; ValidatingAdmissionPoli... (more in the file) |
| 3 | 2026-12-24 12:29:41 | Cluster changed | system:chorister-controller | - | ChoCluster/cluster | success | changed=sizingTemplates, editedAt=2026-12-24T12:29:41Z, generation=2, previous.generation=1, spec={"sizingTemplates":{"cache":{"templates":{"large":{"cpu":"1","memory":"2Gi","storage":"0"},"medium":{"cpu":"250m","memory":"512Mi","storage":"0"},"small":{"cpu":"100m","memory":"128Mi","storage":"0"}}},... (more in the file) |
| 4 | 2026-12-24 12:30:04 | Admission rules missing | unknown | - | ChoCluster/cluster | success | previous.problems=ValidatingAdmissionPolicy chorister-network-policies is missing; ValidatingAdmissionPolicyBinding chorister-network-policies is missing; ValidatingAdmissionPolicy chorister-role-bindings is missing; ValidatingAdmissionPolicyBinding chorister-role-bindings is missing; ValidatingAdmi... (more in the file) |
| 5 | 2026-12-24 12:30:04 | Admission rules restored | unknown | - | ChoCluster/cluster | success | previous.problems=ValidatingAdmissionPolicy chorister-network-policies is missing; ValidatingAdmissionPolicyBinding chorister-network-policies is missing; ValidatingAdmissionPolicy chorister-role-bindings is missing; ValidatingAdmissionPolicyBinding chorister-role-bindings is missing; ValidatingAdmi... (more in the file) |
| 6 | 2026-12-24 12:30:10 | Application created | kubernetes-admin | - | ChoApplication/store | success | editedAt=2026-12-24T12:30:10Z, generation=1, spec={"owners":\["platform-admin@example.com"\],"policy":{"compliance":"standard","promotion":{"requiredApprovers":1,"allowedRoles":\["org-admin"\]}},"domains":\[{"name":"payments","sensitivity":"internal"},{"name":"auth","sensitivity":"internal"},{"name":"web... (more in the file) |
| 7 | 2026-12-24 12:30:26 | Sandbox created | kubernetes-admin | payments | ChoSandbox/store-payments-svfq6 | started | application=store, domain=payments, editedAt=2026-12-24T12:30:26Z, name=dana, owner=dana@example.com |
| 8 | 2026-12-24 12:30:26 | Membership granted | kubernetes-admin | payments | ChoDomainMembership/store-payments-pqzqh | started | application=store, domain=payments, editedAt=2026-12-24T12:30:26Z, identity=dana@example.com, role=developer, source=manual, state=Active |
| 9 | 2026-12-24 12:30:26 | Application changed | kubernetes-admin | - | ChoApplication/store | success | changed=domains\[auth\], domains\[payments\], editedAt=2026-12-24T12:30:26Z, generation=2, previous.generation=1, spec={"owners":\["platform-admin@example.com"\],"policy":{"compliance":"standard","promotion":{"requiredApprovers":1,"allowedRoles":\["org-admin"\]}},"domains":\[{"name":"payments","sensitivity":... (more in the file) |
| 10 | 2026-12-24 12:30:26 | Membership granted | kubernetes-admin | payments | ChoDomainMembership/store-payments-pfd9m | started | application=store, domain=payments, editedAt=2026-12-24T12:30:26Z, identity=olga@example.com, role=org-admin, source=manual, state=Active |
| 11 | 2026-12-24 12:30:36 | Promotion requested | dana@example.com | payments | ChoPromotionRequest/store-payments-cwmzm | success | contentHash=e0831af73740e096ea9da45595b8c8be70f0629aec7503838864e81c17ae018e, requestedAt=2026-12-24T12:30:35Z, requestedBy=dana@example.com, resources=ChoCompute/api busybox:1.36@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662, sandbox=dana |
| 12 | 2026-12-24 12:30:37 | Promotion approval given | olga@example.com | payments | ChoPromotionRequest/store-payments-cwmzm | success | approvedAt=2026-12-24T12:30:37Z, contentHash=e0831af73740e096ea9da45595b8c8be70f0629aec7503838864e81c17ae018e, resources=ChoCompute/api busybox:1.36@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662, role=org-admin |
| 13 | 2026-12-24 12:30:46 | Promotion approved | system:chorister-controller | payments | ChoPromotionRequest/store-payments-cwmzm | success | contentHash=e0831af73740e096ea9da45595b8c8be70f0629aec7503838864e81c17ae018e, message=1 of 1 required approvals received, reason=ApprovalsComplete, resources=ChoCompute/api busybox:1.36@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662, sandbox=dana |
| 14 | 2026-12-24 12:30:46 | Promotion executing | system:chorister-controller | payments | ChoPromotionRequest/store-payments-cwmzm | started | contentHash=e0831af73740e096ea9da45595b8c8be70f0629aec7503838864e81c17ae018e, message=Copying sandbox resources to production namespace, reason=CopyingManifests, resources=ChoCompute/api busybox:1.36@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662, sandbox=dana |
| 15 | 2026-12-24 12:32:02 | Admission rules missing | unknown | - | ChoCluster/cluster | success | problems=ValidatingAdmissionPolicyBinding chorister-network-policies is missing |
| 16 | 2026-12-24 12:32:08 | Foreign network policy found | unknown | auth | ChoApplication/store | success | appliesTo=store-auth, found={"spec":{"ingress":\[{"from":\[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"outside"}}}\]}\],"podSelector":{},"policyTypes":\["Ingress"\]}}, policy=NetworkPolicy store-auth/emergency |
| 17 | 2026-12-24 12:32:14 | Admission rules restored | unknown | - | ChoCluster/cluster | success | previous.problems=ValidatingAdmissionPolicyBinding chorister-network-policies is missing |
| 18 | 2026-12-24 12:32:14 | Domain isolated | kubernetes-admin | web | ChoApplication/store | success | editedAt=2026-12-24T12:32:14Z |
| 19 | 2026-12-24 12:32:27 | Promotion completed | system:chorister-controller | payments | ChoPromotionRequest/store-payments-cwmzm | success | contentHash=e0831af73740e096ea9da45595b8c8be70f0629aec7503838864e81c17ae018e, message=The promoted resources run in production, reason=PromotionComplete, resources=ChoCompute/api busybox:1.36@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662, sandbox=dana |
| 20 | 2026-12-24 12:55:30 | Unpromoted component found | unknown | payments | ChoApplication/store | success | appliesTo=store-payments, component=ChoCompute store-payments/api, found={"spec":{"application":"store","command":\["httpd","-f","-p","8080"\],"domain":"payments","env":\[{"name":"DB_PASSWORD","value":"hunter2-in-clear"}\],"image":"busybox:1.36@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b... (more in the file) |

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

This summary is made from those files and adds nothing.

What may be secret is not in here, and `***` stands in its place: the values of environment variables, of HTTP headers and of annotations and labels that people made up, commands with their arguments, logins and parameters in addresses, and the description that somebody wrote for a change. Secrets were not read. From all other texts chorister takes out what looks like a password or a token. It can't recognise every one: a password that somebody used as a name or in a path is in here. In the audit log this happened before each event was written. Lines that somebody else put there are as they wrote them, and the check of the log reports them.

What this bundle can't show: that the cluster told the truth, what administrators did past chorister unless an event says so, and anything from before the period.
