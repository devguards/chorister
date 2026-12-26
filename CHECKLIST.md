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
- [ ] **Between copying and deleting, a promotion can still turn out other than its approvers read** (by reading the code). If the last try to begin with the old backup
      succeeds in those seconds, the database stays with that data, which is right, but the request then ends as `Completed`. If the bucket goes away in them, chorister waits, and
      without `spec.restoreFrom` `Ready` doesn't say so. After ten minutes the request then ends as `Failed`, though chorister still replaces the database once the bucket is back.
- [ ] **No event says that a lost database begins again if its SGCluster was gone before the approval** (by reading the code): chorister deletes its volume claims without `DatabaseBeginsAgain`.
- [ ] **A database that never began can't be replaced once its bucket is lost for good** (seen in a test). Its files could be in there, so chorister keeps it. What is left is the
      archive, or deleting the application.
- [ ] **A wrong `spec.restoreTime` is refused in the words of Go** (seen), for example with small letters, because the webhook reads it before the schema does.
- [ ] **`Ready` says the opposite of what it means while a replacement waits for the bucket** (seen): "It begins again as soon as chorister can't look into the bucket whether it has files of it".
- [ ] **A new request says nothing for a minute while the bucket is away** (seen): it has no phase and no condition until chorister gives up on the bucket.
- [ ] **Nobody looked at a promotion that archives a database while it is being replaced** (its sandbox doesn't have the database any more). It doesn't wait, and no test covers it.
- [ ] **Approvers aren't told that a path has no backup** (seen). Without `spec.restoreTime`, chorister doesn't look into the bucket, so a request with a path
      where nothing is has no warning, and the database never starts.
- [ ] **Going back to a certain time trusts the clock of the bucket, and takes a backup of which most files are gone** (seen in a test).
- [ ] **`BackedUp` doesn't say why a backup failed** (seen): it has only the last line of the log, "unable to complete uploads". The reason, such as what the bucket answered, stands
      some lines before, in `status.process.failure` of the SGBackup.
- [ ] **Files of a deleted database stay in the bucket for good.** Nobody deletes them, and they are encrypted only if the bucket does that.
- [ ] **A cache doesn't know how much memory it has** (seen). chorister gives Dragonfly no `--maxmemory`, so it goes by the memory of the machine: 8.88 GiB with a limit of 256 MiB.
      Kubernetes would then stop it before it refuses a value. Nobody has filled one up yet.
- [ ] **Grafana loses users and dashboards that people added** when its pod starts again: it has no volume.
- [ ] **Production in a second cluster isn't fit for use** (by reading). With the admission rules over there, promotions fail and
      no sandbox can be made or deleted: the rules let only a pod of that cluster do it, and the chorister at home isn't one. Without them, nothing protects
      production there. Besides:
      - Nobody looks whether it is as promoted (`AsPromoted` is Unknown), and the chorister over there says that no promotion made it.
      - Deleting an application asks nobody about its databases there. A database there gives other domains no login.
      - Who deletes a component in a sandbox there is `unknown`, and changes come into the log up to an hour late.
      - A sandbox whose cluster is gone for good can be given up only while an administrator takes chorister's webhooks away.
- [ ] **The tests don't run by themselves.** All workflows are started by hand; turn on push and pull request before the first user.
      The e2e suite can't pass as set up. `run.sh` of a scenario leaves the cluster behind when a check fails.

- [ ] **A new chorister works for about five seconds before it updates its kinds** (seen in two updates on a cluster). What it seals then in a field that the old
      kinds don't have is lost: a promotion that somebody asked for in these seconds failed with `ContentRefused`, though nobody touched it. It should wait until its kinds are there.
- [ ] **After an update, a failed request says that somebody forged it** (seen). `RequesterUnknown` reads "this did not come from chorister", also if only the version before had no seal there yet.

## What the evidence still lacks (nine changes by hand on a cluster, 2026-12-26)

- [ ] **A changed Deployment** (`AlteredObjectFound`) stands there about a minute longer than it was, because chorister waits whether it
      stays right. For it and for a pod that somebody started, "since" is when chorister looked, up to ten seconds late.
- [ ] **For a changed component, a note without a good seal counts as none** (seen after an update). The event says "chorister has no note about who made this change. The webhook ... may not
      have been running", though there are notes that name somebody. A deletion says it right, with the name as `claimed`.
- [ ] **A membership whose end came while the audit log was full still shows `Active`** in `kubectl get` (seen 16 seconds after its end), although the access is gone.
- [ ] **When a host or a public path closed** while the audit log was full: the log has only the time of the event, not when it closed. Read in the code, not tried.
- [ ] **For an application with the compliance `essential`, part 1 of the evidence doesn't say that the audit log is full** or that a change isn't in it
      yet. The others have the check `audit-log-stored` for that. Seen on a cluster.
- [ ] **One open path makes `network-default-deny` Unknown too**, so the evidence says once more that something couldn't be checked.

## Never tried on a cluster

- [ ] **Records without a seal.** `status.audited` of all objects but the ChoCluster, and `status.promoted`, `volumes`, `missing`, `namespaceUIDs` and `rules`. Whoever
      writes there while the webhooks are off hides a change from the log, but can't approve more than before. The list is in `internal/vouch/records_test.go`.
- [ ] **Too many ways in a promotion.** `status.content.ways` has a line for each service that a link reaches and each program that uses it. If
      the other application supplies some ten thousand names, and its approvers let that through, promotions of this one can't be saved. A limit has
      to tell the approvers what it leaves out. Found by reading, not tried.
- [ ] **IPv6.** A Kind cluster with both (`ipFamily: dual`), and scenarios 04 and 09 over IPv6 too. Alloy listens on IPv4 only. It needs a
      computer whose kernel has IPv6; the one used so far starts with `ipv6.disable=1`.
- [ ] **An update that brings a new field for a seal, on a cluster** with two pods of chorister and open links: nobody gets `SandboxEditorsRefused`, `ClusterRecordRefused`
      or a request that failed with `ContentRefused`, and the controllers start about five seconds after the new version took over. Then with a kind that lacks a field and can't
      be put right. So far only against the API server of the tests.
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
