# Production checklist

What stands between chorister and a customer who has to pass an audit with it. Two promises matter most:

1. **Only declared links are reachable.** If it isn't in the spec, no packet gets through.
2. **The evidence is true and easy to hand over.** An auditor can check it without trusting us.

In one cluster no hole in the first promise is known but those that `STATUS.md` names (gap 16), where also stands what works today.
Here is only what somebody would notice, the most important first. Finished lines leave this file in the commit that finishes them.
"By reading" means that nobody has seen it on a cluster.

## Decided, being built

- [ ] **Links that wait for approval: what the trial on a cluster didn't cover.** Not run yet: the first block of the quick start,
      which builds the image with the Dockerfile, and an update to a chorister whose seals have a new part, not only a second version.
- [ ] **`test/e2e/network_test.go` can't pass.** Its tests start pods in production by hand and run commands in them, and chorister's admission
      policies refuse both. They have to do as `into_production` in `test/scenarios/lib/chorister.sh`. One of them also wants a ChoNetwork in a
      namespace before chorister has made it.

## The owner decides

- [ ] **Which public host names, and who issues their certificates?** Without that there is no HTTPS, see "Internet ingress" below.
- [ ] **May chorister run a pod as root on each node once a week?** It would see the processes and settings of the node. Without it,
      the line about kube-bench below stays open.
- [ ] **How do links carry traffic?** Today directly from one application to the other, and a link that asks for `auth` stays closed.
      A gateway would allow a login and a rate limit per link.
- [ ] **May a database with two instances lose the last moment before a crash?** Today it may, because StackGres copies changes `async`.
      `sync` prevents that and makes each write slower.
- [ ] **What do people write?** CRD YAML as today, a language of our own, or the web UI.

## To build

- [ ] **Nobody publishes an image of chorister, or the program.** Whoever wants to try it has to build both.
      Needs a workflow for releases. Then `chorister setup` can run the image of its own version without `--image`.
- [ ] **People removed from a group of the identity provider keep their access** until their membership ends. Nothing asks the provider.
- [ ] **Internet ingress has no login and no encryption.** Paths that ask for a JWT, a claim or a signature stay unpublished, so a
      ChoNetwork with one is never Ready. Cilium's Gateway API can't check them. Its Envoy has the filter (`jwt_authn`), but that
      takes a listener of our own (CiliumEnvoyConfig), or another gateway. The rest is published on port 80 as
      `<application>-<domain>.chorister.internal`, a name that nobody can look up. HTTPS has to come before any path with a login.
- [ ] **A ChoNetwork that lets in the internet leads to the program with its own name, and says nothing if there is none** (seen). `Ready` then lists the path as
      published, while the gateway answers with the error 500. The HTTPRoute says why (`BackendNotFound`).
- [ ] **A component of a sandbox that nobody saw can go without an event** (by reading): made while the webhooks are on, and deleted
      while somebody has taken them away, before the controller saw it or while the audit log is full. The log has only that the webhooks were off
      then (`WebhooksMissing`, `WebhooksRestored`). It holds for ChoCompute, ChoDatabase, ChoQueue, ChoCache and ChoStorage. No other
      kind has this gap.
- [ ] **A change of the Role that StackGres makes for one backup isn't in the log** (read in the code). chorister knows its RoleBinding by its
      owner, an SGBackup, and each backup can have its own. For the pods of a database chorister compares the Role with what it was at first. Not on a cluster yet: whether StackGres
      puts such a Role back itself, and whether a new version of it changes the Role without changing the version that the SGCluster names.
- [ ] **A forged owner of `chorister.dev` can still have the address of a cache or a queue deleted, or a request to open something, without its writer being named** (by reading).
      The rules can't look whether an owner is there. For the logins of a database chorister deletes them itself, and the rule refuses it to Kubernetes. The same would do for these.
- [ ] **While a database starts again after somebody deleted its StatefulSet, its own pod is reported as one that nobody can explain** (seen on a cluster). For seconds,
      `UnexplainedPodsFound` names the pod of the database.
- [ ] **`Ready` says "Runs" for a component whose Deployment is being deleted** (seen on a cluster), until the Deployment is gone. STATUS.md promises something else.
- [ ] **chorister advises something that its own rules refuse** (seen on a cluster). When a finalizer keeps what chorister made and somebody deleted, it says "Take its finalizer away", and an
      administrator who tries that is refused.
- [ ] **Two sentences of the evidence say more than is so** (seen on a cluster). What was there before a component reads "Somebody changed what chorister or StackGres made". And an event from before an
      application was made counts as wrong "until now" for that application too.
- [ ] **Many different changes of one thing within ten minutes can fill the record of an application** (tried on an earlier version). chorister keeps about 200 bytes for each, for instance for each other value of a
      quota, and with 7500 of them in ten minutes the object is as big as it may be. Then nothing more of it can be saved until they are too old.
- [ ] **After `kubectl replace --force`, a finding can say that something else was declared at the same time, though nothing was** (reported from an earlier test, not looked at again).
- [ ] **A quota that is too small, before a promotion.** With a quota of 4 CPU, promote three replicas without limits and a small database: does `chorister promote` say "needs at least 5", and
      does Kubernetes then refuse what it says? With something in the archive too.
- [ ] **A foreign owner on a StatefulSet, Service or ConfigMap of a queue or a cache stays while its disk is refused**, and on the volumes that a cache without persistence or a queue that became
      `streaming` left behind (by reading). Whoever wrote it can have Kubernetes delete them.
- [ ] **A component that somebody deleted and that a finalizer of others keeps is called gone** (by reading). `PromotedComponentMissing` says "is gone" with
      `deletionAskedAt` as soon as the deletion begins, and its pods run until the finalizer goes. For rights and network policies this is right already.
- [ ] **What StackGres filled in can't be accepted when it changed** (seen). Whoever changes an SGPoolingConfig with `chorister-parts` off, and
      means it, has `AsPromoted=False` until it says what it said before. A promotion of the database could take the new content for right.
- [ ] **The weekly run of kube-bench measures nothing** (seen, with the program alone), and the evidence says Unknown. Its pod sees neither
      the processes nor the files of its node, so it calls 47 of 60 checks of the control plane failed and still ends with success.
      If the owner agrees: a namespace of its own that nobody else may use, no token, no network, files read-only, one Job for each node. Pass only
      if every node has a complete result of the last two weeks and nothing failed; Fail only for a check that saw something (`actual_value`).
      Name what it leaves to a person (WARN), and that a managed control plane can't be looked at.
- [ ] **A database that loses its machine before the first backup since it was restored** can't begin with the earlier one again.
- [ ] **A backup is restored only into an empty place.** Whoever deleted rows by mistake in a database that runs needs it as it was before that, beside
      the one that runs. For that there is only a way for administrators (docs/restore-a-database.md). When
      the volume was lost and another one has its name, the database has to be archived and deleted before the next try, or its application or domain deleted.
      The same goes for one that somebody deleted past the rules: its volume claim is still there, so it comes back with that data, and going back to the backup takes
      the whole time in the archive.
- [ ] **A database that never began can't be replaced once its bucket is lost for good** (seen in a test). Its files could be in there, so chorister keeps it. What is left is the
      archive, or deleting the application.
- [ ] **A wrong `spec.restoreTime` is refused in the words of Go** (seen), for example with small letters, because the webhook reads it before the schema does.
- [ ] **A new request says nothing for a minute while the bucket is away** (seen): it has no phase and no condition until chorister gives up on the bucket.
- [ ] **Approvers aren't told that a path has no backup** (seen). Without `spec.restoreTime`, chorister doesn't look into the bucket, so a request with a path
      where nothing is has no warning, and the database never starts.
- [ ] **Going back to a certain time trusts the clock of the bucket, and takes a backup of which most files are gone** (seen in a test).
- [ ] **Files of a deleted database stay in the bucket for good.** Nobody deletes them, and they are encrypted only if the bucket does that.
- [ ] **A queue on a disk that is only a directory of the machine can fill that up.** NATS takes three quarters of the free space it finds, which is right
      for a volume of its own. With the storage of Kind, which is a directory, it finds the disk of the machine (by reading).
- [ ] **Production in a second cluster isn't fit for use** (by reading). With the admission rules over there, promotions fail and
      no sandbox can be made or deleted: the rules let only a pod of that cluster do it, and the chorister at home isn't one. Without them, nothing protects
      production there. Besides:
      - Nobody looks whether it is as promoted (`AsPromoted` is Unknown), and the chorister over there says that no promotion made it.
      - Deleting an application asks nobody about its databases there. A database there gives other domains no login.
      - Who deletes a component in a sandbox there is `unknown`, and changes come into the log up to an hour late.
      - A sandbox whose cluster is gone for good can be given up only while an administrator takes chorister's webhooks away.
- [ ] **The tests don't run by themselves.** All workflows are started by hand; turn on push and pull request before the first user.
      The e2e suite can't pass as set up. `run.sh` of a scenario leaves the cluster behind when a check fails.

- [ ] **After an update, a failed request says that somebody forged it** (seen). `RequesterUnknown` reads "this did not come from chorister", also if only the version before had no seal there yet.

## What the evidence still lacks (nine changes by hand on a cluster, 2026-12-26)

- [ ] **A changed Deployment** (`AlteredObjectFound`) stands there about a minute longer than it was, because chorister waits whether it
      stays right. For it and for a pod that somebody started, "since" is when chorister looked, up to ten seconds late.
- [ ] **A changed Loki, Grafana, Mimir or Alloy** (`MonitoringPartAltered`) is tested with an API server only. On a cluster: change Loki's command, and see that the event
      about it is in the log once the right Loki runs, that no other event is lost, and how long everything else waits. Also add an EndpointSlice for Service `loki`
      that leads to another pod: each event must still get to Loki, also right after Loki started again, and `MonitoringGuestFound` must name it.
      The same with the binding of `chorister-monitoring` away and a pod with `app=loki`, alone and from a Deployment. Then `kubectl replace --force` of chorister's own Deployment `grafana`: no `MonitoringGuestFound`.
      And change the image of Loki's running pod (the rule `chorister-monitoring` refuses that, so take its binding away for the time): the pod must end, the next one must have the event, and nothing may be lost.
      Then the same with a webhook in the cluster that adds a container to each pod. Then take that webhook away: within about six minutes Loki's pod ends by itself, `AsWritten` is True again, and the log has `MonitoringPartRestored` about `Pods loki` and nothing about a changed `Pod`.
      And with one that adds a volume with a random name: is `Pods loki` in the log once with its values, and is a second pod of Loki no news?
      Then a webhook with a `matchConditions` entry that leaves chorister's own account out: is one pod of Loki ended and not a second one, and do events go on?
- [ ] **Changed without a word, if the admission rules are off or somebody is exempt:** `kube-bench`, which isn't even put right.
- [ ] **A second change of the same object hides the first, if the first isn't in the log yet** (seen in a test). `status.altered` has one entry for each object. If somebody changes it
  again before chorister has written the event about the first change, for example while the log is away, only the second one gets there. Secrets keep both. It needs a list of earlier
  changes in each entry, and with that a new field in all components and a new version of the seal of the ChoCluster.
- [ ] **A pod that started with a changed address.** Whoever changes the Secret of a cache or a queue is in the log, and the Secret is right again at once. A pod that started in between
      keeps the other address as a variable until it starts again, and chorister doesn't say which pods these are.
- [ ] **A changed login on a cluster.** Tried with an API server and without StackGres only: write another `password` and `host` into the Secret of a database and of a consumer in production, and see that the
      password works, the programs start again, and the log has each once.
      The same with the notes `chorister.dev/password-...` on it, also taken off and with `--field-manager=manager`: they come back, and nobody is accused after a new password that somebody asked for.
- [ ] **When a host or a public path closed** while the audit log was full: the log has only the time of the event, not when it closed. Read in the code, not tried.
- [ ] **One open path makes `network-default-deny` Unknown too**, so the evidence says once more that something couldn't be checked.

## Never tried on a cluster

- [ ] **Records without a seal.** `status.audited` of all objects but the ChoCluster, and `status.promoted`, `volumes`, `missing`, `namespaceUIDs` and `rules`. Whoever
      writes there while the webhooks are off hides a change from the log, but can't approve more than before. The list is in `internal/vouch/records_test.go`.
- [ ] **The end of the audit log and the key of the seals, deleted while chorister runs.** The binding of `chorister-own-namespace` away, an owner that isn't there on each: is `MadeByChoristerChanged` there with
      who wrote it, is the key the same as before (`SealKeyKept`), and does `chorister audit verify` find nothing? Then the same with two pods of chorister and without a ChoCluster.
      Then scale chorister to 0, delete the Secret and scale it up: is `SealKeyKept` False with `AnotherKey` and the time of the new Secret, and does no sentence say that the key is the same?
      Then replace the Secret by one with a key of 5 bytes, once while two pods of chorister run and once while it is scaled to 0: do the pods stay up and the key comes back, and does it start in the second case, with `AnotherKey`?
      And while chorister runs, empty the ConfigMap, then change a number in it: is there one `AuditLogEndPutBack` for each within about a minute, with no gap in `chorister audit verify`?
- [ ] **A database in a domain with a quota, with StackGres.** `quotas.defaultPerDomain: {cpu: "4", memory: 8Gi}` and a small ChoDatabase: does its pod start, does each of its containers have limits, and
      does the domain use 2 CPU and 3Gi? Do the containers beside PostgreSQL stay within their memory for a day, with backups? Then `{cpu: "1"}`: does `Ready` say "exceeded quota"?
      And a database from an older version: its StatefulSet gets the limits, and its pod only at its next start.
- [ ] **The backup pods of a deleted production database, with StackGres.** Delete one that has a scheduled backup and one made with kubectl, in the foreground and in the background: no
      `UnexplainedPodsFound` afterwards, for as long as the ended pods are there?
- [ ] **The SGBackups that somebody deletes, with StackGres.** Delete the last one: `BackedUp` says `BackupMissing` and `lostBackup` has it, and a new one begins? Delete the ChoDatabase by hand
      (rules off), then the application: what it says names the last complete backup?
- [ ] **Who the SGCluster went for, with StackGres.** Delete a ChoDatabase in production before its time: `ProductionDatabaseLost` names who deleted it, with `choristerDeletedAt`, also
      in the evidence? Then the same, and delete the SGCluster by hand while the last backup runs: the event says "unknown"?
- [ ] **An owner that isn't there on parts of a database and on what chorister makes, with the bindings away.** On the SGCluster, an SGBackup, the StatefulSet, the login of a consumer, the address of a cache and
      a RoleBinding: does `AlteredObjectFound` or `MadeByChoristerChanged` name who wrote it, once? Then restore a database and let an old backup go: nobody may be accused.
- [ ] **The owner of the volume of a ChoStorage, a queue and a cache, with the rules off.** Take it off the claim of a storage (the log has to say that nobody knows who, and name no webhook, as it did in a trial); write an owner that isn't there on each, once more while the StorageClass of the storage says nothing about
      encryption in a sensitive domain. Set `whenDeleted: Delete` on the StatefulSet of a queue: Kubernetes writes that one on the claims, chorister puts the StatefulSet right, and the claims have to be without an owner in the end, without a fight. The same for
      a queue in the archive.
      Delete the SGCluster of an archived database with the rules off for that moment: the volume claim has to stay, without an owner, and has to go when the database is deleted after its time.
      Restart the pod of an archived database just while its SGCluster is being deleted: if a new claim is left, the evidence has to name it after "left behind:" (`volumes-encrypted`), and Break-glass has to be enough to delete it.
      Lose an SGCluster with a living foreign owner beside its StatefulSet on the claim, in the archive too: when chorister takes that one off, the claim has to stay.
      Does `ProductionVolumeLost` name who wrote the owner when Kubernetes was faster? It named only the garbage collector for a queue and a cache in a trial, because chorister had taken the owner off by then. That is
      repaired: `client`, `owners` and `went` have to be there now, also when the same owner was written twice within some seconds.
- [ ] **An owner with the right name and a wrong UID** on a StatefulSet, volume claim or SGBackup of a database while Kubernetes' garbage collector and StackGres run, with the
      rules on and off: who is faster, and is the writer named? Then lose an SGCluster, or restore one: nobody may be accused. Look at the owners of a scheduled SGBackup too.
- [ ] **IPv6.** A Kind cluster with both (`ipFamily: dual`), and scenarios 04 and 09 over IPv6 too. Alloy listens on IPv4 only. It needs a
      computer whose kernel has IPv6; the one used so far starts with `ipv6.disable=1`.
- [ ] **A kind of chorister that loses a field while chorister runs, and one that lacks a field and can't be put right.** Both only against the API server of the tests. The update
      that brings a new field was tried on a cluster.
- [ ] **The CRDs of chorister are deleted** while the binding `chorister-schemas` is gone. What remains, does the evidence say it, and is all well
      again afterwards? The other ways to work against chorister were tried, see gap 19 in STATUS.md.
- [ ] **Attacks on an SGCluster, its Secrets and claims while StackGres runs.** They were tried with its definitions only. What StackGres itself
      does met no refusal.
- [ ] **A bucket outside the cluster**, over https, and one that is away for long: after a while there is only one file an hour (`archive_timeout`), which was tried
      with a limit of four minutes and not of an hour. A database that writes much still fills its volume.
- [ ] **Metrics that end:** isolate a domain with metrics, and take `metrics` away by a promotion. The way in, the Service and the line in the
      access report have to go. An application "cho" with a domain "monitoring" that is there before the ChoCluster. The dashboard in a browser.
- [ ] **The scenarios 08 and 13, and all in one go.** 08 lacks what Tetragon writes down: that needs a kernel with kprobes
      (`CONFIG_KPROBES`). 13 needs a second cluster that is fit for use. `run-all.sh` ran
      ten of them one by one (`--scenario`), but never all in one go, and never with `--parallel`.

## Waiting for a user to ask

- **Helper programs of a service mesh or a log shipper in production.** chorister reports every container that something else adds, for
  ever. It needs an entry in the ChoCluster that allows a helper by name and image repository, on record, and a declared path from
  production to the namespace where its server runs. A mesh also needs its CNI plugin, because production lets no container change
  the network of its pod.
- Traces, the way of one request through several components: Tempo, a data source in Grafana, and a declared way out of each domain to it.
- Rollback of a promotion.
- The NATS and Dragonfly operators instead of plain StatefulSets.
