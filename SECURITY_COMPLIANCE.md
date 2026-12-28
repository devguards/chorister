# Security and Compliance

What chorister enforces, what its compliance report checks, and which controls of SOC 2, ISO/IEC 27001:2022 and the
CIS Kubernetes Benchmark each check supports.

**chorister makes nobody compliant.** A check supports a control, it doesn't satisfy it. Whether a control is met is for an
auditor to decide, who also needs evidence about people and processes that no cluster holds.

`STATUS.md` is the exact list of what works. Where this document says more than that one, that one is right.

1. [What a profile changes](#1-what-a-profile-changes)
2. [What is enforced for everybody](#2-what-is-enforced-for-everybody)
3. [Checks and the controls they support](#3-checks-and-the-controls-they-support)
4. [What isn't built](#4-what-isnt-built)
5. [What chorister doesn't look at](#5-what-chorister-doesnt-look-at)

## 1. What a profile changes

An application picks one word:

```yaml
spec:
  policy:
    compliance: regulated   # essential | standard | regulated
```

It is meant for internal tools (`essential`), production services (`standard`) and sensitive data (`regulated`). It selects what
the table says, not a level of a framework.

| | `essential` | `standard` | `regulated` |
|---|---|---|---|
| Least `sensitivity` a domain may have | `public` | `internal` | `confidential` |
| A promotion waits for a scan of its images, and critical findings stop it | with `requireSecurityScan` | always | always |
| Images in a promotion must have a digest | if the registry answers | always | always |
| What runs in production is scanned every day | no | yes | yes |
| Tetragon is asked to watch started programs and reads of `/etc/passwd` and `/etc/shadow` | restricted domains | restricted domains | all domains |
| A membership gives access only with an expiry date | restricted domains | restricted domains | all domains |
| Checks in the compliance report | 9 | 12 | 14 |

More depends on the `sensitivity` of a domain than on the profile: confidential and restricted domains get volumes only from a
StorageClass that is known to encrypt, and other domains reach a restricted one with HTTP only.

## 2. What is enforced for everybody

In every profile: the Pod Security level `restricted` on all namespaces of domains, network policies that close everything not
declared, promotions as the way into production, read-only access to production for people, and an audit log that changes wait for.
`STATUS.md` has the details and the limits.

**Admission enforcement:** Validating webhooks for `ChoApplication` and `ChoNetwork` enforce policy at creation/update time. The webhooks call `internal/validation/` functions including ingress auth requirements, egress allowlist validation, compliance escalation checks, and consumes/supplies consistency. Invalid resources are rejected before they enter the cluster.

ValidatingAdmissionPolicies protect what chorister made: network policies, who has rights, the labels of namespaces, what runs in production, and the collector of the metrics with the rest of the monitoring stack. `STATUS.md` says what each refuses.

**Break-glass:** these policies hold for cluster administrators too. In an emergency, an administrator who has to change a network policy by hand deletes the binding first, and puts it back afterwards:

```bash
kubectl get validatingadmissionpolicybinding chorister-network-policies -o yaml > binding.yaml
kubectl delete validatingadmissionpolicybinding chorister-network-policies
# ... the emergency change ...
kubectl create -f binding.yaml   # remove resourceVersion and uid from the file first; or run "chorister setup" again
```

If chorister doesn't answer and a way has to close, this works without it (tried on 2026-12-25 with the controller gone): delete the binding, then create a CiliumNetworkPolicy of your own with `egressDeny` or `ingressDeny`. A deny counts more than anything that chorister allows. Take it away again when chorister has closed the way itself.

The binding takes a few seconds to start and to stop working. Delete it, don't change it: a policy or a binding that is there with another content, also one set to `[Audit]`, chorister puts back at once, and the audit log says what was changed, with which program and when. A deleted one it leaves away until somebody installs it again, for example with `chorister setup`. The rules of a new version are put in place by its controller when it starts; until then those of the old one hold. While a binding is gone:

- the ChoCluster has the condition `AdmissionRulesInstalled=False` that names it, the audit log has `AdmissionRulesMissing` and later `AdmissionRulesRestored`, and the compliance report fails `admission-rules-installed`.
- chorister still puts back its own policies within seconds, so an emergency change has to be a policy of its own, not an edit of one of chorister's. The audit log says what was changed: `NetworkRulesChanged`. If the same comes again and again, it has the first five or six events at once and then one every ten minutes that says how often it was (`repeated`).
- a policy that chorister didn't write stays, but the application or sandbox has the condition `NetworkIsolated=False` that names it, the audit log has `ForeignNetworkPolicyFound` with its content and later `ForeignNetworkPolicyGone`, and `network-default-deny` doesn't pass.
- if paths are open because of it that nobody declared, the application has the condition `AccessAsDeclared=False` within two minutes, and the audit log has `AccessDifferenceFound` with the paths and later `AccessDifferenceGone`.

The other rules work the same way. To change production without a promotion, for instance, delete the binding `chorister-promotions` (chorister's own kinds) or `chorister-components` (pods, Deployments, their scale). Of components that were made or changed in the meantime, chorister starts nothing (`Ready=False`, `NotPromoted`), so in an emergency change the Deployment too. chorister leaves that as it is until the next promotion, and the audit log has it as `AlteredObjectFound`. They show in the condition `AsPromoted=False` of the application and as `UnpromotedComponentFound` in the audit log, until a promotion replaces or removes them. Pods and Deployments show in `PodsFromComponents=False` and as `UnexplainedPodsFound`, until they are gone. Components that somebody deleted show there too, as `PromotedComponentMissing`, until a promotion makes new ones or leaves them out, and a deleted namespace of a domain is `DomainNamespaceGone`. Part 1 of the evidence names both. To scale by hand, set a quota or resize a pod, delete `chorister-parts` (quotas, autoscalers, PodDisruptionBudgets) or `chorister-components` (`kubectl scale`, the size of a running pod). Quotas and autoscalers show in `LimitsFromChorister=False` and as `ForeignLimitFound` until somebody deletes them, which works with the rule on too. After a quota that kept pods from starting, Kubernetes can take a quarter of an hour to try again. A resized pod shows in `PodsFromComponents=False` until it is deleted. RoleBindings that somebody made while `chorister-rights` was off show in `RightsFromMemberships=False` and as `ForeignRoleBindingFound`, until somebody deletes them.

Only chorister deletes the namespace of a domain or a sandbox, when somebody deletes the sandbox or the application or takes the domain out of the application; the audit log names that person. If one is left over and nothing is there any more that chorister could delete it for, delete the binding `chorister-namespaces` first. Everything in the namespace goes with it, databases too. The audit log then has `AdmissionRulesMissing`, and `DomainNamespaceGone` if it was the namespace of a domain that is still declared; that of a sandbox gets no event.

To lead a name somewhere else in production, delete the binding `chorister-services`. chorister sees that the binding was gone. It puts back the ports and the selector of its own Services, but looks neither at the rest of them nor for Services that somebody added.

To get a shell in a production pod, or a port of it, delete the binding `chorister-connections`: without it, who has the rights of Kubernetes may use `kubectl exec`, `attach`, `port-forward` and the proxy of the API server. chorister sees that the binding was gone, but not what somebody did in a pod.

`chorister-own-namespace` protects chorister's own pod, its account and the end of the audit log. It lets cluster administrators through, so an emergency there doesn't need its binding gone. Give nobody else the Kubernetes role `edit` for the whole cluster, in `kube-system` or in the namespace of an operator: that is as good as administrator. It includes acting as the accounts there, which the rules let through, and one of those in `kube-system` may start a pod with chorister's own account. Reading or making Secrets there, approving certificates, or changing nodes, volumes on their disks, Services or custom resource definitions for the whole cluster leads past the rules too. The report names every person who has such rights, with the way, and fails (`only-admins-bypass-rules`). It also fails for an account of a domain or sandbox, and for a group that everybody is in. A user whose name begins with `system:` counts as a part of Kubernetes only through the binding that Kubernetes makes for it; otherwise the check is Unknown. Service accounts of operators are named, not judged. Who is in a group can't be seen. Look at it before each audit, because nobody is told when somebody gets them.

**Acting under the name of Kubernetes, an operator or chorister.** The API server lets an administrator act as anybody (`kubectl --as`), and the rules see only the name they then have. So a name alone should open as little as possible. What it still does:

| Acting as | lets an administrator do this in production | What chorister's audit log says |
|---|---|---|
| `namespace-controller` of `kube-system` | delete components and network rules, but only in a namespace that chorister is deleting anyway | the deletion of the namespace |
| `generic-garbage-collector` of `kube-system` | delete network rules that have an owner, such as the route of a ChoNetwork; delete the Secrets and settings of a component, if they have an owner of `chorister.dev` or `stackgres.io`, but not the login of a database or of a consumer, the address of a cache or a queue, the key of the backups, or an SGBackup | `NetworkRulesChanged` for network rules, nothing for the rest; chorister makes both again, a Secret with another password |
| another account of `kube-system`, or `system:kube-controller-manager` | make and change pods, Deployments and the like, also with the name of a component; and what the next line says | `UnexplainedPodsFound` for a pod that no component explains; `AlteredObjectFound` for a Deployment, Service or the like of a component that says something else than chorister wrote, which chorister puts back |
| `system:kube-scheduler` | write into the status of a pod in production, for instance why it has no node. Not its labels, annotations, finalizers or addresses | nothing |
| any service account that isn't the domain's own, as operators have | make pods without the name of a component, get into pods, take tokens, make roles for accounts of the same namespace, change Services; with the name of a pod added also change the Secrets, settings and SGCluster of a component | `ForeignRoleBindingFound` for a RoleBinding, `UnexplainedPodsFound` for a pod, nothing for the rest |
| a node (`system:nodes`) | take tokens of the service accounts in the namespace, change the status of pods | nothing |
| chorister, with the name of a pod added | everything that chorister may do, deleting a namespace included | `DomainNamespaceGone` for a namespace, not who it was; `PromotedComponentMissing` for a component, by `system:chorister-controller` with the detail `account` |

A mutating webhook that an administrator installs can change everything that anybody writes, also what chorister writes. chorister compares the answer of the API server with what it sent: `AlteredObjectFound` names the object in production, the fields, and what they said and say, and `ForeignNetworkPolicyFound` a network rule. chorister can't stop such a webhook: until somebody takes it away, production runs what it says. A webhook that changes only the pods shows as `UnexplainedPodsFound`, which names what differs: containers, environment, volumes, rights and names for DNS. What it does to labels, annotations, health checks, ports or the choice of the node is not compared.

`system:kube-controller-manager` counts as the first two as well, because some clusters run them under that name. Only the audit log of the Kubernetes API server says who really sent such a request (`user` beside `impersonatedUser`).

**The data itself.** Nobody but chorister deletes a volume claim (PersistentVolumeClaim) in production, and Kubernetes does it only while chorister deletes the namespace. An owner that somebody writes on a claim changes nothing: Kubernetes' deletion for it is refused as well. chorister takes such an owner off, also from the component and from what StackGres has for a database, and `AlteredObjectFound` says who wrote it as far as Kubernetes knows. Kubernetes' deletion of a component of production for its owner is refused too, and of what chorister made for a database in StackGres. The rule `chorister-declarations` refuses the same for the ChoCluster, applications, ChoNetworks, memberships, sandboxes, requests and vulnerability reports, and `ForeignOwnerFound` says who wrote an owner on one, except for a report. When the time of an archived component is over, chorister marks its claims with the annotation `chorister.dev/expired`, and then an administrator may delete them. Whoever deletes a queue, cache or storage then deletes its claims with it: chorister does that, after the event `ArchivedComponentDeleted` that names them is in the audit log. With an archived database it deletes the claims too, once the time is over and there is a last backup, and that event names them. If the SGCluster or StatefulSet of a database is lost, its claims are left with an owner that is gone, for which Kubernetes would delete them; chorister takes that owner off, in the archive too, and before it marks them. chorister puts the same mark on the claims that a cache leaves behind when a promotion gives it fewer instances or takes its disk away: they are kept for as long as an archived component, from that promotion on. A pod of a StackGres database may delete its own claim, to start that copy again; that StackGres does so comes from reading its source, not from running it. To delete another claim, delete the binding `chorister-volumes` first. If the claim of a component goes nevertheless, the audit log has `ProductionVolumeLost` with the claim, the component, the time and who deleted it, and `AsPromoted=False` names it until a promotion puts the component there again. That promotion doesn't bring the data back.

What StackGres made for an archived database goes a little later than the database, and chorister reports no alarm about that. Each exception rests on something chorister saw itself, by UID, and not on a name or label. A pod of its SGCluster or of one of its backups counts as explained if it was made before the database was gone, and then only for ten minutes or if it has ended. A RoleBinding counts if chorister saw exactly this one while its owner was there, for ten minutes after the owner went. The SGCluster has no event of its own if chorister deleted it itself: before it does that, it puts the time on record (`deletedAt` in `status.volumes` of the application), and only if that SGCluster is still there and nobody else is deleting it. `ArchivedComponentDeleted` names it as `clusterDeleted`. A volume claim of the database has none if the webhook noted that the garbage collector of Kubernetes deleted this claim, and not before that time, or if chorister had put on record that it is about to delete it itself (`deletedAt` too); `ArchivedComponentDeleted` names those as `claimsDeleted`. One that somebody deletes by hand is reported. So an account that may change pods in production can hide a program for these ten minutes by naming the old SGCluster as the owner of a pod that was there before.

Who deletes a component or a claim in production is named in these events and in `ArchivedComponentDeleted`. For a component, chorister's webhook has to note that first, or the deletion is refused. For a claim it is different: while chorister doesn't answer, the claim goes and the event says "unknown", because a cluster has to be able to clean up without chorister. Who may delete one is decided by the admission rule `chorister-volumes`, which works without chorister.

The disks behind the claims (PersistentVolumes) belong to the whole cluster, and no rule of chorister protects them:

- `kubectl delete pv` of one that is in use does nothing at once. Kubernetes keeps it until its claim is gone.
- Whoever also takes its finalizers off removes it. The claim is then `Lost`, the pod goes on until it starts again, and chorister writes `ProductionVolumeLost`. What happens to the disk itself depends on the storage; look there before you clean up.
- `persistentVolumeReclaimPolicy: Retain` keeps the disk when the claim goes, `Delete` doesn't. chorister looks at neither and doesn't notice a change.

chorister also sees no change in the storage behind the cluster, such as a disk that somebody deletes at the cloud provider.

**What a component is made of besides that:** the Secret with its password, the ConfigMap with its settings, and the SGCluster that StackGres makes a database from. Only chorister and operators change or delete those, or give them an owner (rule `chorister-parts`). It knows them by a label or an owner of `chorister.dev` or `stackgres.io`. A Secret or a ConfigMap that people put there themselves has neither and stays theirs, except under the name of a password that chorister would use (`<domain>--database--<name>-credentials`, the same with `queue` and `cache`, and with `from` for the login to a database of another domain). An operator counts only with a token that belongs to a pod. Of StackGres, nobody else makes or changes anything in production: an SGStream copies a database elsewhere, an SGDbOps restarts it, an SGScript runs in it as superuser. What got there while the rule was off is in the audit log within seconds, as `ForeignDatabaseObjectFound` or `AlteredObjectFound`, and in part 1 of the evidence. Only chorister deletes an SGCluster, together with its ChoDatabase, and only if an administrator gave up its data. If one goes nevertheless, chorister makes it again, the audit log has `ProductionDatabaseLost`, and `AsPromoted=False` names it until a promotion puts the database there again. For Secrets and ConfigMaps there is no such event: chorister makes them again if they are gone, and `AdmissionRulesMissing` says that the rule was off.

**The way of a database out of its domain.** The pods of a database need the Kubernetes API server, because Patroni keeps there which instance is the primary one. chorister opens that, and only that (and in production the bucket for backups, see below): the port of the API server, for pods that have the label of StackGres and also run under the service account that StackGres made for this database. In production only operators start pods. In a sandbox somebody who may start pods, such as an administrator, can write the label on one, but the rule `chorister-rights` lets no person give it that account, so the way stays closed for it (both tried). Even with it, such a pod would reach the API server and nothing else, and the API server asks everybody for a login. An isolated domain has no such way. Its database then stops within about 30 seconds, also for the computes of its own domain, and works again by itself when the isolation ends (tried for two minutes, with one instance).

**The way of another domain into a database, cache or queue** opens only if its domain names it in `supplies` and the other one in `consumes` (or a link that `supplies.consumers` agrees to). It is one port, of that one database: the one of the pooler, so nobody gets to PostgreSQL itself, which also takes replication. It closes when the database is archived or deleted. A restricted domain can't open one. The evidence shows each way in the access matrix, with the kind and name. For a database the consumer gets a login of its own, which only reads unless the supplier allows it to write rows (`supplies.databases`). It is no member of a role that reads everything, because that would include the password checks of all users. It ends with the way, together with its open connections, and the audit log has its beginning, its end and each change of its rights. The way opens only when PostgreSQL has that login, so a database that comes out of a backup, with the logins of that time, lets nobody from another domain in before chorister has taken the ended ones out. The password alone opens nothing from a domain without a way. But of two domains that both have a way to the same database, one can log in as the other if it has that one's password: PostgreSQL doesn't see which domain a connection comes from. Caches and queues ask for no login at all. `computes` in the `consumes` or the link closes the way for all programs of the domain but the named ones, on both sides. They are told apart by the label "app" of their pods, which in production only chorister gives (rule `components`). The Secret with the login is still one for the domain, so another program there can have the password, but no connection. The ways were tried on a cluster with Cilium and StackGres ([STATUS.md](STATUS.md)).

**Who is what inside a database.** A compute logs in as a user of its own, with the Secret that chorister makes, and never as a superuser: a superuser can run programs in the pod of the database, which has an account at the Kubernetes API server. StackGres makes that user from an SGScript, whose SQL runs as superuser. So chorister writes the SQL into the SGScript itself and takes nothing for it from a Secret. In the place of the password is only what PostgreSQL stores to check it (SCRAM-SHA-256). A password that looks like SQL stays a password (tried). Names can't end the SQL either: the domain and the name of the ChoDatabase have to be a-z, 0-9 and "-", which the webhook checks and the controller again. The user doesn't own its database: an owner can set its `search_path`, and the pooler of StackGres logs in there as a superuser. With an owner, that made a superuser of it in one second; now PostgreSQL refuses the first step (both tried).

**A consumer can change its own password.** PostgreSQL lets every user do that, with no right that could be taken away. It gets nothing by it: the way stays open to the same programs only, and the user and its connections end with the way as before, whatever its password is. It can lock out the other programs of its own domain, whose Secret then has the wrong one, and chorister doesn't see that. A new password that somebody asks for ends the one it chose. No consumer can change the user of another one, or take the mark off its own by which chorister finds it (tried in PostgreSQL 16.16).

**A new password for a database** needs no break-glass. Whoever may change the ChoApplication asks for it by name:

```bash
kubectl annotate --overwrite choapplication shop -n cho-system chorister.dev/new-password=payments/main
```

chorister makes the password itself, so nobody has to know it, and only after the audit log has who asked (`DatabasePasswordRequested`). It then starts the programs again that use the database. When a password changed stands on the Secret as a time (`chorister.dev/password-changed`, and `chorister.dev/password-works` once the database took it), never as a hash, which somebody could try passwords against. When the new password works, that is an event too (`DatabasePasswordWorks`), with who asked for it in `requestedBy`. If the database is archived or deleted before that, `DatabasePasswordRequestEnded` says so. The password of StackGres' superuser doesn't change with it. What the programs notice of it is in [STATUS.md](STATUS.md).

StackGres keeps the password of its own superuser in the Secret `<domain>-<name>` next to it. No compute may name it, in production or a sandbox. In production no member reads Secrets. In a sandbox whoever may read Secrets there can be superuser of the database in that sandbox.

**Backups of databases.** If the ChoCluster names a bucket (`spec.databaseBackups`), each database in production is backed up there once a day, and says so in its condition `BackedUp`. Its changes follow at least once a minute, and `ChangesSaved` says up to when they are there. Restoring one (`spec.restoreFrom`) was tried with a bucket in the test cluster only, not with one of a cloud provider ([CHECKLIST.md](CHECKLIST.md)). Three things keep the bucket apart:
- Its key opens the backups of all applications. chorister copies it only into the namespaces of domains, never into a sandbox. StackGres makes a second copy next to it. A ChoCompute that names one of the two is refused. Both go when `databaseBackups` is taken out of the ChoCluster.
- Of all pods in the domains, only those of databases in production may connect to it, by their label and the service account of StackGres (policy `database-backups`). Outside the cluster it has to be https.
- StackGres' Job for a backup doesn't say that it gives up the rights which domains let no pod keep, so it couldn't run. chorister's webhook adds that to the Job, if an operator made it for an SGBackup. It only takes rights away; the Pod Security level stays "restricted". If the webhook doesn't answer, there is no backup, and the status says so once the last one is two days old.

**Nobody deletes production data in passing.** Before an application, a domain taken out of it, or an archived database goes, chorister makes a last backup of each database in production, and the audit log says where it is. While that isn't possible, the deletion waits, and `Ready` says for what (reason `NoLastBackup`). Without a bucket there can't be one: then the deletion is refused as long as a volume or an SGCluster of a database would go with it, until somebody gives up the data by name:

```bash
kubectl annotate --overwrite choapplication shop -n cho-system chorister.dev/delete-without-backup=payments/main
```

This holds for that database only, until it is gone. Everybody who may change the ChoApplication may do it. The audit log has the name of whoever did, in the event of the deletion, and part 1 of the evidence shows it as "Production data was deleted without a last backup". A namespace that somebody deletes past chorister (see "Break-glass") can't be held up any more. Production in a second cluster isn't looked at.

 The rules were tried with StackGres 1.19.8. The admission rules refused nothing that StackGres did to start a database, to start its pod again and to make a backup. When the SGCluster was deleted, the rule `chorister-volumes` kept the volume, and the new one found its data. On 2026-12-25, with the rule that nobody else touches StackGres' objects, they again refused nothing: a new database, its first backup, a restart that StackGres does for an SGDbOps, and a new size up to the new pod, for which the test cluster had no CPU left. With `chorister-parts` taken away, another bucket in the SGObjectStorage, another pooler mode, a Service of the type LoadBalancer in the SGCluster and an SGStream were each on record within ten seconds. The bucket was right again after a second, the others stayed until somebody undid them. The Pod Security level of the namespace kept the pod of the stream from starting.

**Not refused:**

- Who takes the rule `chorister-parts` away can use StackGres directly. That is on record, but not what a stream copied until then. chorister can't tell what somebody changed in the settings of a backup besides bucket, time and retention, and an SGBackup with chorister's label counts as its own. What comes and goes again within a second or two can have no record of its own, only that the rule was off (by reading). Who changed something is only what the program called itself; the audit log of the Kubernetes API server says more.
- A Deployment can be deleted, but chorister makes it again, and it is on record (`AlteredObjectFound` with `metadata.uid`), though not who it was.

The webhooks are different: chorister puts their configurations back within a second. If they are in the way in an emergency, for instance because chorister doesn't answer, stop chorister first, and start it again afterwards:

```bash
kubectl scale -n cho-system deployment/chorister-controller-manager --replicas=0
kubectl delete validatingwebhookconfiguration chorister-validating-webhook-configuration
kubectl delete mutatingwebhookconfiguration chorister-mutating-webhook-configuration
# ... the emergency change ...
kubectl scale -n cho-system deployment/chorister-controller-manager --replicas=2
```

Until then nobody checks who changes applications, memberships and requests. Afterwards the audit log has `WebhooksMissing` and `WebhooksRestored`, and part 1 of the evidence says that the webhooks were off.

While chorister is stopped and its webhooks are still there, the API server refuses to delete anything of chorister's kinds, memberships included. Without the webhooks it takes the deletion, but all except a ChoCompute only go when chorister is back, and the log then names `unknown` (tried on 2026-12-26 with all kinds but the ChoCluster and the reports about vulnerabilities).

**The kinds of chorister** (its CustomResourceDefinitions) say more than which fields there are. If somebody adds a default to one, the API server puts that value into every object that says nothing about the field, whenever anybody reads it. Nobody edits the object, so no rule and no webhook sees it, and the value can be a path that nobody declared. So only chorister changes them (`chorister-schemas`), and nobody deletes one, because all objects of the kind would go with it. This holds for `chorister setup` and `kubectl apply` too: on an update they leave the kinds as they are, and the new version of the controller changes them when it starts. Labels and annotations are free. If the controller can't run and a kind has to change, delete the binding `chorister-schemas` first and run `chorister setup`.

If somebody changes one while the binding is gone, chorister puts it right within a second. The ChoCluster has the condition `SchemasInstalled`, the audit log has `SchemasMissing` with which kind it was, what was changed as far as chorister saw it, and since when, and later `SchemasRestored`. Part 1 of the evidence says that objects may have been read with values that nobody wrote. Such a value stays in an object that anybody or anything wrote at that moment, also when the kind is right again. So chorister opens nothing because an application or a ChoNetwork changed without an edit (STATUS.md says what isn't compared yet): the object has `Ready` = `False` with the reason `ChangedWithoutEdit`, which names the fields, and the audit log has `SpecChangedWithoutEdit`. Take the value out with an edit, and put it in again if you want it. Nothing watches the kinds of Cilium, the gateway API and StackGres.

If a kind lacks a field that this version of chorister needs, such as one for a seal, chorister ends, starts again and does nothing but put the kinds right until the API server serves them all. Otherwise it would take the missing seal for a sign that somebody wrote there. Nobody gets an approval, a promotion or a right in that time, and nothing is taken away or put back either, so this is like a stopped controller: the log of the controller names the field, and after a minute the ChoCluster has `SchemasInstalled` `False`.

**What a gap means.** While rules or webhooks are off, an administrator can change things without a record. That it happened can't be hidden by changing chorister's notes: what chorister has on record about its rules and webhooks (`status.audited` of the ChoCluster, with the UID and generation of each) has a seal made with the key in the Secret `chorister-seal-key`. If the seal is wrong, the audit log gets `ClusterRecordRefused`. If the record is gone although there is an audit log, it gets `ClusterRecordMissing`. chorister then starts a new record, and part 1 of the evidence says that nobody can tell whether the rules were off. An old record put back with its old seal hides nothing: the UIDs or generations in it differ from those of now, so the gap shows, or one that is in the log already shows again. One from before the rules were in it gives `WebhooksRecorded` or `AdmissionRulesRecorded`, which part 1 shows unless it belongs to a new cluster.

Only the ChoCluster's record has that seal. The other objects have none, so what somebody wrote into their status during a gap stays, such as who edited them, or that the log has a change already. An event that waited there and is put back with its seal can be in the log twice, with the same ID; the evidence and `admin audit verify` count it once. While the webhooks are off, somebody can also take chorister's finalizer off an application, a sandbox, a membership or a promotion request and delete it: then the log has its beginning and no end, and what chorister made for it can stay. So part 1 says which objects to look at, once for each kind of gap, and part 8 lists every single gap. Compare them with what was declared and approved, and with the audit log of the Kubernetes API server. The seal doesn't hold against an administrator who reads the Secret, or who gets into chorister's pod while `chorister-own-namespace` lets administrators through. If the Secret is lost, chorister's own record looks forged too; the event says when the key was made.

chorister sees what was changed, not by whom. Only the audit log of the Kubernetes API server says that, so turn it on.

**Switching the audit log off** (`--audit-sink=none` on chorister's Deployment, or the address of another Loki) gives nobody a time without a record. In a cluster that had a log, chorister then only closes things, and everything else waits. An administrator can allow it in the ChoCluster (`spec.withoutAuditLog`): what happens then is nowhere on record, but the log says from when to when, and who allowed it. Part 1 of the evidence shows that time as something that couldn't be checked. Who deletes both the ConfigMap `chorister-audit-head` and the ChoCluster, or puts an old copy of its status back, can still pass for a new cluster; the old events in Loki then show as a conflict, unless Loki was replaced too.

**Who can read the audit log.** Loki, which keeps it, has no login. A network policy lets only chorister's controller connect to it. Grafana can't, so nobody reads the log through a login of Grafana. These still get to it, and can also add lines, which `chorister admin audit verify` finds:

- whoever may use `kubectl port-forward` or `exec`, start pods with the volume of Loki, or write network policies in the monitoring namespace
- whoever may run pods on the network of the node that Loki runs on, and administrators of that node
- whoever has the bucket or the disk that Loki keeps it in

chorister gives nobody rights in the monitoring namespace, so without rights from elsewhere these are the administrators of the cluster. The check `audit-log-access` reads the network policies, not who has these rights. A network policy, a RoleBinding or an EndpointSlice (for a Service of the stack) that somebody adds there stays, but the ChoCluster has the condition `MonitoringClosed=False` that names it, and the audit log has `MonitoringGuestFound` with its content and later `MonitoringGuestGone`. Rights for the whole cluster (ClusterRoleBindings) are not among them.

**Who can use Grafana.** chorister makes the password of its administrator, in the Secret `grafana-login`, and the login that the image comes with doesn't work. The password can be read by whoever may read Secrets, start pods or use `kubectl exec` in the monitoring namespace, and by whoever may read all Secrets of the cluster. It stands in no log, event or Deployment. The rule `chorister-monitoring` lets only chorister write that Secret; an administrator who deletes it gets a new password, and the audit log has `GrafanaLoginDeleted`, without a name.

Whoever can log in to Grafana sees the metrics of all applications and domains, also of restricted ones, whatever memberships they have. Mimir, which stores them, has no login: whoever may start pods or use `kubectl port-forward` in the monitoring namespace reads them there too.

**Who may open a link, and who approves it:** whoever may change a ChoApplication in Kubernetes can declare a link, but in production it opens only after somebody else has approved it. The same goes for everything else in the ChoApplication that opens a way or makes one wider, for a lower sensitivity or compliance, and for easier approvals: fewer of them, or by more roles. Until then the rest of production stays as it was, and a ChoOpeningRequest says what waits and for whom. Whoever changed the application since the last approval can't approve it, and neither can a service account. Between two applications both have to declare the link, and each side needs its own approval. Closing needs nobody: taking a link back, or asking for more approvals.

No membership gives the right to change a ChoApplication: an administrator does. The evidence doesn't show who has it, so look at the RoleBindings in `cho-system` and at the ClusterRoleBindings. Isolating a domain, and ending that, comes with the same right and needs no approval; what opens again is only what was approved. The settings of the ChoCluster need none either. chorister can't see whether two accounts belong to one person. If a program applies the ChoApplications from Git, chorister sees only the account of the program, so ask for a review in Git too. A way to the world outside the cluster takes both approvals: this one for the host in the ChoApplication, and a promotion for the ChoNetwork. [docs/approve-a-link.md](docs/approve-a-link.md) has the steps and the limits.

**Which links were declared:** part 2 of the evidence has a table of the links between domains, also to other applications, that somebody declared or took back in the period: by whom, when, who approved it, and between which times each can have been open. It is made from the audit log, so a link that was used for a day and taken back is there too. The log doesn't have the moment when a link opened or closed. chorister opens one only after the event is written and closes it before, so the times are the longest it can have been. If it was open or closed against what was declared for longer than a minute or two, there is an event. Changes from before the log began, and names while the webhooks were off, are missing, and the page says so.

**Whether two people saw a change:** nobody can approve their own request, but the one who approves can be the one who wrote the change in the sandbox, if somebody else asked. chorister allows that. Part 3 of the evidence names who changed what in the sandbox, and says when an approver is among them. chorister writes these names into the audit log before it takes the checksum that people approve, so an edit right after the request can't cover up one from before it. A change that was undone again still counts, so part 3 can name somebody whose change the request no longer has. If only authors approved it and the application asked for one approval, part 1 has the request under "Allowed, but look at it": no other approver saw the change, but the rules were kept, so it doesn't count as wrong. If the application asks for two or more approvals and fewer are left without those of the authors, part 1 has it as wrong. If the log can't say who made what somebody approved, part 1 has the request as not checked. The names come from the webhook: after a change while the webhooks were off it says "unknown". Whoever gets into chorister's pod, or makes a token for it, can change a sandbox with chorister's own account, or give somebody access with it. chorister does nothing of that kind by itself, so part 1 has it as wrong, and parts 3 and 4 name the account. Which person it was, only the log of the Kubernetes API server can say.

**What an approval in the evidence proves:** chorister's webhook saw a request to the API server by the person named, who held the role then and until the promotion was carried out, and sealed the approval with a key that only chorister has. An administrator who switches the webhooks off can still write an approval in somebody else's name into a request, but it has no seal: it doesn't count, the audit log has `PromotionApprovalRefused` with that name, and the request says so. If the Secret `chorister-seal-key` is lost, real approvals that weren't carried out yet look the same and have to be given again; the event says when the key was made. The seal doesn't hold against an administrator who reads the Secret `chorister-seal-key`, who impersonates the approver, or who gets the webhook to seal an approval by sending it a request that looks like one of the API server. The audit log of the Kubernetes API server shows the first two, and the calls through its proxy.

## 3. Checks and the controls they support

`chorister admin compliance report --app <app>` makes these checks. Their names are chorister's own. The result is Pass, Fail,
Unknown (nobody could tell, which never counts as passing) or NotApplicable, and the evidence says what was looked at.

This section follows the code (`internal/report/controls.go`); a test fails when they differ.

| Check | What it looks for | Made for | SOC 2 | ISO 27001 | CIS K8s |
|---|---|---|---|---|---|
| `pod-security-restricted` | Pod Security level "restricted" enforced on all domain namespaces | all profiles | CC7.1 | A.8.9 | 5.2.1, 5.2.2, 5.2.3, 5.2.4, 5.2.5, 5.2.6, 5.2.7, 5.2.8, 5.2.9, 5.2.10, 5.2.11, 5.2.12, 5.6.2 |
| `network-default-deny` | Network of all domain namespaces closed by default, and the policies enforced | all profiles | CC6.1, CC6.6 | A.8.20, A.8.22 | 5.3.2 |
| `admission-rules-installed` | Rules and webhooks installed that let only chorister change network policies, people's access and production components | all profiles | CC6.1, CC6.3, CC8.1 | A.5.18, A.8.9, A.8.32 | — |
| `chorister-can-work` | chorister has its rights in the cluster, and the API server reaches its webhooks | all profiles | CC6.1, CC7.2 | A.8.9 | — |
| `only-admins-bypass-rules` | Only cluster administrators have rights that lead past the admission rules, no other people | all profiles | CC6.1, CC6.3 | A.5.18, A.8.3 | — |
| `volumes-encrypted` | Encryption at rest for persistent storage | all profiles | CC6.1 | A.8.24 | — |
| `databases-backed-up` | Backups of each database in production work, with a complete one of the last two days, and later changes get into the bucket within minutes | all profiles | A1.2 | A.8.13 | — |
| `kube-bench-result` | CIS Kubernetes Benchmark (kube-bench) | all profiles | CC7.1 | A.8.9 | — |
| `traffic-encrypted` | Encryption between nodes | all profiles | CC6.7 | A.8.20, A.8.24 | — |
| `spec-enforced` | No setting in use that chorister doesn't act on | all profiles | — | — | — |
| `restricted-access-expires` | Time-limited membership in restricted domains and regulated applications | all profiles | CC6.2, CC6.3 | A.5.18 | — |
| `images-scanned` | Images in production scanned every day, without critical vulnerabilities | `standard`, `regulated` | CC7.1 | A.8.8 | — |
| `audit-log-stored` | Audit events stored in Loki, with a retention set | `standard`, `regulated` | CC7.2 | A.8.15 | — |
| `audit-log-access` | Only the controller reaches the audit log | `standard`, `regulated` | CC6.1 | A.8.3, A.8.15 | — |
| `runtime-monitoring` | Runtime security monitoring via Tetragon | `regulated` | CC7.2 | A.8.16 | — |

**SOC 2 (2017 Trust Services Criteria)**

| Number | Title |
|---|---|
| CC7.1 | System Operations |
| CC6.1 | Logical and Physical Access Controls |
| CC6.6 | Logical and Physical Access Controls |
| CC6.3 | Logical and Physical Access Controls |
| CC8.1 | Change Management |
| CC7.2 | System Operations |
| A1.2 | Additional Criteria for Availability |
| CC6.7 | Logical and Physical Access Controls |
| CC6.2 | Logical and Physical Access Controls |

**ISO/IEC 27001:2022, Annex A**

| Number | Title |
|---|---|
| A.8.9 | Configuration management |
| A.8.20 | Networks security |
| A.8.22 | Segregation of networks |
| A.5.18 | Access rights |
| A.8.32 | Change management |
| A.8.3 | Information access restriction |
| A.8.24 | Use of cryptography |
| A.8.13 | Information backup |
| A.8.8 | Management of technical vulnerabilities |
| A.8.15 | Logging |
| A.8.16 | Monitoring activities |

**CIS Kubernetes Benchmark v2.0.1**

| Number | Title |
|---|---|
| 5.2.1 | Ensure that the cluster has at least one active policy control mechanism in place |
| 5.2.2 | Minimize the admission of privileged containers |
| 5.2.3 | Minimize the admission of containers wishing to share the host process ID namespace |
| 5.2.4 | Minimize the admission of containers wishing to share the host IPC namespace |
| 5.2.5 | Minimize the admission of containers wishing to share the host network namespace |
| 5.2.6 | Minimize the admission of containers with allowPrivilegeEscalation |
| 5.2.7 | Minimize the admission of root containers |
| 5.2.8 | Minimize the admission of containers with the NET_RAW capability |
| 5.2.9 | Minimize the admission of containers with capabilities assigned |
| 5.2.10 | Minimize the admission of Windows HostProcess containers |
| 5.2.11 | Minimize the admission of HostPath volumes |
| 5.2.12 | Minimize the admission of containers which use HostPorts |
| 5.6.2 | Ensure that the seccomp profile is set to docker/default in your Pod definitions |
| 5.3.2 | Ensure that all Namespaces have NetworkPolicies defined |


**What the numbers rest on.** Each number and title was compared in two or more public sources on 2026-12-24. None of them is the
standard itself: ISO sells its text, and AICPA and CIS ask for a registration.

| Framework | Sources |
|---|---|
| SOC 2 | The [CISO Assistant library](https://github.com/intuitem/ciso-assistant-community) and [Microsoft's list for Azure Policy](https://learn.microsoft.com/en-us/azure/governance/policy/samples/soc-2). Criteria have no titles, so the title is that of their series |
| ISO/IEC 27001:2022 | The CISO Assistant library, [Advisera](https://advisera.com/iso27001/annex-a-controls/) and [ISMS.online](https://www.isms.online/iso-27001/annex-a/) |
| CIS Kubernetes Benchmark | The checks of [kube-bench](https://github.com/aquasecurity/kube-bench) (`cis-2.0`) and [Prowler](https://github.com/prowler-cloud/prowler) (2.0.1). The numbers used here are the same in version 1.12; in 1.11, those from 5.2.9 to 5.2.12 mean something else. CIS lists a version 2.1.0, which wasn't compared |

That a check supports a control is chorister's own judgement, not that of these sources.

The report says nothing about the CIS Controls (the general list, not the benchmark for Kubernetes): they are about an
organization, and chorister has no mapping to them that was checked.

## 4. What isn't built

Earlier versions of this document claimed these. They don't exist, or do nothing yet:

| Claim | Today |
|---|---|
| Rules of OPA Gatekeeper, allowlist of images | chorister doesn't use Gatekeeper. Pod Security and the admission rules above do part of that work |
| Logins and tokens at the internet ingress | Nothing checks them. Such paths stay closed |
| Network monitoring, anomaly detection, L7 rules between ordinary domains | No Hubble data is read, `egressHealth` is always Unknown. HTTP is checked only in front of restricted domains |
| Alerts | Nobody is alerted. Metrics of components that declare them are collected and shown in Grafana, where somebody has to look |
| Runtime detection | Policies for Tetragon are written; nobody reads what it finds, and the report never says Pass |
| Results of kube-bench | It is scheduled every week, but its pod can't see the settings of the node, so the result would be wrong. Nobody collects it, and the check is Unknown |
| Databases and their backups | Databases in production are backed up once a day if the ChoCluster names a bucket. The evidence says which ones had no good backup, and when. A last one is made before a deletion; without a bucket, production data is only deleted after an administrator gave it up by name, on record. Restoring was tried only with a bucket in the test cluster. Nothing else has backups |
| High availability required by a profile | `policy.ha` has no effect |
| Removing people who left an OIDC group | Access ends with the membership or its expiry date only |
| Access reviews | `chorister admin member audit` lists memberships that expired or have no end. Nobody is reminded |
| Ticket number for a promotion, two approvers required by a profile | `requireTicketRef` has no effect; the number of approvers is what the application sets |
| Warnings about old images, monthly reports | Nothing |
| TLS between domains, checks of etcd encryption, AppArmor, SELinux, a wider audit policy of the API server | Nothing. Traffic between nodes is encrypted if Cilium is set up for it. The report checks it, and no promotion begins without it |
| Rollback of a promotion | Nothing |

## 5. What chorister doesn't look at

- **The cluster itself.** API server, etcd, nodes and their settings (sections 1 to 4 of the CIS Kubernetes Benchmark), and namespaces
  that aren't chorister's.
- **Its own rights and the Service of its webhooks, for a moment.** It checks its rights every 30 seconds and watches that Service, and the evidence says from when to when
  something was wrong there. What it can miss is in gap 19 of [STATUS.md](STATUS.md). While the Service leads elsewhere, the API server refuses changes of applications, memberships and requests, because it
  trusts only the certificate of chorister. An administrator who also took the key from the Secret `chorister-webhook-cert` could answer in its place, and
  who deletes a volume claim in that time isn't on record.
- **The audit log of the API server.** chorister writes its own. Turn that one on too: only it says who did what outside of chorister. See below.
- **The organization.** Training, suppliers, buildings, incident handling, penetration tests, risk assessment, and who may hold which role.

### Who read a Secret, or used `kubectl exec`

Reading changes nothing, so chorister doesn't see it, and the evidence says so. That matters most for the login of a database, which is in a Secret in
production. Nobody gets into a pod there while the rule `chorister-connections` is in place, but service accounts do, and everybody with the rights does while
the rule is away. Only the audit log of the Kubernetes API server has both. In a cluster of your own, put this on each control plane node, as
`/etc/kubernetes/audit/policy.yaml`. It keeps who, when, from where and which object, never the content of a Secret:

```yaml
apiVersion: audit.k8s.io/v1
kind: Policy
omitStages: [RequestReceived]
rules:
- level: Metadata
  resources:
  - group: ""
    resources: [secrets, pods/exec, pods/attach, pods/portforward, pods/ephemeralcontainers]
```

Then add these to the command in `/etc/kubernetes/manifests/kube-apiserver.yaml`, and mount both directories there with `hostPath` (the second one writable). The
API server restarts by itself, and doesn't start if it can't read the policy, so change one node first:

```
--audit-policy-file=/etc/kubernetes/audit/policy.yaml
--audit-log-path=/var/log/kubernetes/audit.log
--audit-log-maxage=90
--audit-log-maxsize=100
```

This shows who read Secrets, without what Kubernetes and the operators do themselves, and who used `kubectl exec`:

```bash
jq -c 'select(.objectRef.subresource == "exec" or (.objectRef.resource == "secrets" and (.verb | IN("get", "list", "watch"))))
  | select(.user.username | startswith("system:") | not)
  | [.requestReceivedTimestamp, .user.username, .impersonatedUser.username, (.objectRef.subresource // .objectRef.resource),
     .objectRef.namespace, .objectRef.name, .responseStatus.code]' /var/log/kubernetes/audit.log | sort -u
```

Leave the line with `startswith` out to see service accounts too: whoever may start a pod can read Secrets with the rights of that pod's account. A Secret that
a pod has as a variable or a file isn't in this log as read by a person. The log is on the node, so send it somewhere that the administrators of the cluster can't
change. In a managed cluster the provider turns it on and decides what is in it: look whether reads of Secrets are.
