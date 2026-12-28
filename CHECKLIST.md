# Production checklist

What stands between chorister and a customer who has to pass an audit with it. Two promises matter most:

1. **Only declared links are reachable.** If it isn't in the spec, no packet gets through.
2. **The evidence is true and easy to hand over.** An auditor can check it without trusting us.

In one cluster no hole in the first promise is known but those that `STATUS.md` names (gap 16), where also stands what works today.
Here is only what somebody would notice, the most important first. Finished lines leave this file in the commit that finishes them.
"By reading" means that nobody has seen it on a cluster.

## Decided, being built

- [ ] **Links that wait for approval: what the trial on a cluster didn't cover.** Not run yet: the script in
      `docs/getting-started.md` that makes the cluster, the build of the image with the Dockerfile, and an update to a chorister whose seals have a new part, not only a second version.
- [ ] **`test/e2e/network_test.go` can't pass.** Its tests start pods in production by hand and run commands in them, and chorister's admission
      policies refuse both. They have to do as `into_production` in `test/scenarios/lib/chorister.sh`. One of them also wants a ChoNetwork in a
      namespace before chorister has made it.

## To build

- [ ] **Nobody publishes an image of chorister, or the program.** Whoever wants to try it has to build both.
      Needs a workflow for releases. Then `chorister setup` can run the image of its own version without `--image`.
- [ ] **Who made or changed a Secret of a program in production isn't on record.** That is only for Secrets that people make themselves.
- [ ] **No page explains the conditions** that `kubectl describe` shows, with their reasons and what to do. It needs a list that a test keeps complete.
- [ ] **People removed from a group of the identity provider keep their access** until their membership ends. Nothing asks the provider.
- [ ] **Internet ingress has no login and no encryption.** Paths that ask for a JWT, a claim or a signature stay unpublished, so a
      ChoNetwork with one is never Ready, though its promotion completes. Cilium's Gateway API can't check them. Its Envoy has the filter (`jwt_authn`), but that
      takes a listener of our own (CiliumEnvoyConfig), or another gateway. The rest is published on port 80 as
      `<application>-<domain>.chorister.internal`, a name that nobody can look up. HTTPS has to come before any path with a login.
      The host names and certificates are those of whoever installs chorister, so they are settings: a base domain and a cert-manager issuer
      in the ChoCluster, and a host in the ChoNetwork if it needs its own. Without them nothing is published over HTTPS, and `Ready` says so.
- [ ] **A ChoNetwork that lets in the internet leads to the program with its own name, and says nothing if there is none** (seen). `Ready` then lists the path as
      published, while the gateway answers with the error 500. The HTTPRoute says why (`BackendNotFound`).
- [ ] **A component of a sandbox that nobody saw can go without an event** (by reading): made while the webhooks are on, and deleted
      while somebody has taken them away, before the controller saw it or while the audit log is full. The log has only that the webhooks were off
      then (`WebhooksMissing`, `WebhooksRestored`). It holds for ChoCompute, ChoDatabase, ChoQueue, ChoCache and ChoStorage. No other
      kind has this gap.
- [ ] **A change of the Role that StackGres makes for one backup isn't in the log** (read in the code). chorister knows its RoleBinding by its
      owner, an SGBackup, and each backup can have its own. For the pods of a database chorister compares the Role with what it was at first. Not on a cluster yet: whether StackGres
      puts such a Role back itself, and whether a new version of it changes the Role without changing the version that the SGCluster names.
- [ ] **While a database starts again after somebody deleted its StatefulSet, its own pod is reported as one that nobody can explain** (seen on a cluster). For seconds,
      `UnexplainedPodsFound` names the pod of the database.
- [ ] **A sentence of the evidence says more than is so** (seen on a cluster). An event from before an application was made counts as wrong "until now" for that application too. Not found again: what was over by then is in a part of its own.
- [ ] **After `kubectl replace --force`, a finding can say that something else was declared at the same time, though nothing was** (reported from an earlier test, not looked at again).
- [ ] **A quota that is too small, before a promotion.** With a quota of 4 CPU, promote three replicas without limits and a small database: does `chorister promote` say "needs at least 5", and
      does Kubernetes then refuse what it says? With something in the archive too.
- [ ] **Whoever takes the same away a second time within a minute is in no event**, if chorister has put it right in between (by reading). It is an owner or a label, for example, and
      Kubernetes keeps nobody for what is gone, so it looks the same as a webhook that takes it off on its way in each time.
- [ ] **Pods that a deletion leaves behind in a sandbox run on without an event** (seen, watched for 1.5 minutes). `kubectl delete --cascade=orphan` does that. In production the log has `UnexplainedPodsFound`.
- [ ] **A last backup that StackGres was told to leave alone gives the wrong reason** (by reading). With `stackgres.io/reconciliation-pause` on the SGBackup, chorister gives up after its time and says that the pod
      didn't run. It should name the annotation.
- [ ] **The first last backup after the bucket came back always fails** (seen twice), because StackGres hasn't given it to the pod yet. That costs five
      minutes and a finding. To try again sooner, chorister has to know when it wrote the bucket itself, and not only the SGCluster.
- [ ] **`DatabaseLoginGone` doesn't say when PostgreSQL was never asked** (by reading), because its server was gone. If the database starts again on its old volume, the user is still in there for about a minute.
- [ ] **While a look at a live database fails early, what chorister made isn't compared** (by reading). For archived and deleted ones it is. The longer it fails, the rarer the looks, up to 16 minutes apart, and
      what somebody changes and takes back in between isn't on record.
- [ ] **What StackGres filled in can't be accepted when it changed** (seen). Whoever changes an SGPoolingConfig with `chorister-parts` off, and
      means it, has `AsPromoted=False` until it says what it said before. A promotion of the database could take the new content for right.
- [ ] **A small service of its own for the one task that needs root** (decided by the owner), instead of today's Job. It runs on a schedule, does the check of
      the nodes and nothing else, and the evidence shows that it is the only thing of chorister with root: what it may read, when it runs, by which image. An
      admission rule lets exactly this pod in and nothing beside it, and refuses it if anything in it is changed. chorister itself keeps running without root.
      The next line has what it needs.
- [ ] **The weekly run of kube-bench measures nothing** (seen, with the program alone), and the evidence says Unknown. Its pod sees neither
      the processes nor the files of its node, so it calls 47 of 60 checks of the control plane failed and still ends with success.
      It needs a namespace of its own that nobody else may use, no token, no network, files read-only, one Job for each node. Pass only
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
      - Nobody looks whether it is as promoted (`AsPromoted` is Unknown), and the chorister over there says that no promotion made it. So it starts nothing of it (`NotPromoted`; seen with two API servers).
      - Deleting an application asks nobody about its databases there. A database there gives other domains no login.
      - Who deletes a component in a sandbox there is `unknown`, and changes come into the log up to an hour late.
      - A sandbox whose cluster is gone for good can be given up only while an administrator takes chorister's webhooks away.
- [ ] **The annotation chorister.dev/owner taken off the namespace of a sandbox stays off** (by reading). chorister puts it back only for domains. Ready of the sandbox says how to put it back; whether an event calls
      something in there gone wasn't tested.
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
- [ ] **A pod that started with a changed address.** Whoever changes the Secret of a cache or a queue is in the log, and the Secret is right again at once. A pod that started in between
      keeps the other address as a variable until it starts again, and chorister doesn't say which pods these are.
- [ ] **A changed login on a cluster.** Tried with an API server and without StackGres only: write another `password` and `host` into the Secret of a database and of a consumer in production, and see that the
      password works, the programs start again, and the log has each once.
      The same with the notes `chorister.dev/password-...` on it, also taken off and with `--field-manager=manager`: they come back, and nobody is accused after a new password that somebody asked for.
- [ ] **When a host or a public path closed** while the audit log was full: the log has only the time of the event, not when it closed. Read in the code, not tried.
- [ ] **One open path makes `network-default-deny` Unknown too**, so the evidence says once more that something couldn't be checked.

## Never tried on a cluster

- [ ] **A program that gets a new name in a promotion** while production is in a second cluster, or while a node has no room for both programs. In one cluster it was tried: the path was away for less than a second, and it
      stayed open when the new program never started.
- [ ] **An opened rule in a domain that waits to be deleted.** It should close within two seconds.
- [ ] **Records without a seal.** `status.audited` of all objects but the ChoCluster, and `status.promoted`, `volumes`, `missing`, `namespaceUIDs`, `deletedNamespaces` and `rules`. Whoever
      writes there while the webhooks are off hides a change from the log, but can't approve more than before. The list is in `internal/vouch/records_test.go`.
- [ ] **The end of the audit log and the key of the seals.** Emptied, changed and replaced by a short key while two pods of chorister run: tried, and all was put back within a minute. Still open: an owner that isn't there on each
      with the binding of `chorister-own-namespace` away, and all of it without a ChoCluster. Then scale chorister to 0, delete the Secret and scale it up: is `SealKeyKept` False with `AnotherKey` and the time of the new Secret, and does no
      sentence say that the key is the same? The same with a key of 5 bytes.
- [ ] **The memory beside PostgreSQL over a whole day**, with backups. In 40 minutes no container came near its limit.
- [ ] **The next backup after somebody deleted the last one, with StackGres.** `BackedUp` says `BackupMissing` within seconds. Does a new one begin within the hour, and does that end it?
- [ ] **The end of an archive.** 30 days at least, so it was tried with imitations only: are the claims of the database gone with it, on record, and nobody accused?
- [ ] **The annotation chorister.dev/owner taken off the namespace of a domain, with the rules off.** In production with a compute, a database and a member: is it back within seconds with one event, do the pods
      go on, is the RoleBinding of the member back, and does no event call anything gone? Then let it name another application for ten minutes, collect the evidence, and put it back by hand.
- [ ] **An owner that isn't there on parts of a database and on what chorister makes, with the bindings away.** On the SGCluster, an SGBackup, the StatefulSet, the login of a consumer, the address of a cache and
      a RoleBinding: does `AlteredObjectFound` or `MadeByChoristerChanged` name who wrote it, once? Then restore a database and let an old backup go: nobody may be accused.
- [ ] **The owner of a volume, with the rules off.** Tried: a foreign owner on the claims of a queue, a cache and a storage, also twice within seconds, and an SGCluster that somebody deletes in the archive. Still open:
      set `whenDeleted: Delete` on the StatefulSet of a queue in the archive. Restart the pod of an archived database just while its SGCluster is being deleted: if a new claim is left, the evidence has to name it after
      "left behind:" (`volumes-encrypted`), and Break-glass has to be enough to delete it. Lose an SGCluster with a living foreign owner beside its StatefulSet on the claim: when chorister takes that one off, the claim has to stay.
      The claim of a storage that a pod uses, in a sensitive domain whose StorageClass says nothing about encryption.
- [ ] **An owner with the right name and a wrong UID** on a StatefulSet, volume claim or SGBackup of a database while Kubernetes' garbage collector and StackGres run, with the
      rules on and off: who is faster, and is the writer named? Then lose an SGCluster, or restore one: nobody may be accused. Look at the owners of a scheduled SGBackup too.
- [ ] **The five steps of `restore-a-database`** once more. They worked on 2026-12-28, but steps 1, 2 and 5 say something else since then. New in step 2: with no room for two databases, delete the
      sandbox while the promotion waits. Does it get complete? Of `back-up-databases` only the check at the end was tried since then, not the steps.
- [ ] **The first backup after a bucket is back, with StackGres.** Take a domain with a database out while the ChoCluster names no bucket, and name it again. The first backup may fail,
      because the pod doesn't have the bucket yet. Is the next one, a minute later, complete, and does `BackedUp` never say `BackupFailed`?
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
- A login or a rate limit for a link between two applications. That takes a gateway between them.
- A shorter way to write an application than CRD YAML, or writing it in the web UI.
- The NATS and Dragonfly operators instead of plain StatefulSets.
