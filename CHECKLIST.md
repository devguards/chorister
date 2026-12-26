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
- [ ] **What StackGres filled in can't be accepted when it changed** (seen). Whoever changes an SGPoolingConfig with `chorister-parts` off, and
      means it, has `AsPromoted=False` until it says what it said before. A promotion of the database could take the new content for right.
- [ ] **The weekly run of kube-bench measures nothing** (seen, with the program alone), and the evidence says Unknown. Its pod sees neither
      the processes nor the files of its node, so it calls 47 of 60 checks of the control plane failed and still ends with success.
      If the owner agrees: a namespace of its own that nobody else may use, no token, no network, files read-only, one Job for each node. Pass only
      if every node has a complete result of the last two weeks and nothing failed; Fail only for a check that saw something (`actual_value`).
      Name what it leaves to a person (WARN), and that a managed control plane can't be looked at.
- [ ] **A database that loses its machine before the first backup since it was restored** can't begin with the earlier one again.
- [ ] **A backup is restored only into an empty place.** Whoever deleted rows by mistake in a database that runs needs it as it was before that, beside
      the one that runs. After a wrong path in `spec.restoreFrom`, after a `spec.restoreTime` with no later change in the bucket, or when
      the volume was lost and another one has its name, the database has to be archived and deleted before the next try. The same goes for one that somebody
      deleted past the rules: its volume claim is still there, so it comes back with that data, and going back to the backup takes
      the whole time in the archive.
- [ ] **Files of a deleted database stay in the bucket for good.** Nobody deletes them, and they are encrypted only if the bucket does that.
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

## What the evidence still lacks (nine changes by hand on a cluster, 2026-12-26)

- [ ] **A changed Deployment** (`AlteredObjectFound`) stands there about a minute longer than it was, because chorister waits whether it
      stays right. For it and for a pod that somebody started, "since" is when chorister looked, up to ten seconds late.
- [ ] **A link that was closed and opened again while the audit log took nothing counts as open all the time.** Somebody takes a link back while an earlier
      change still waits for the log, and declares it again before there is room. Both become one event `ApplicationChanged` (`edits: 2`) with what was
      declared at the end. The table of links then says "Taken back: no" and names the old approval, and counts one opening too few, although the log
      has a new request and approval. Seen on a cluster: closed from 09:16:21 to 09:18:58, and the evidence said open since 09:14:51. Idea: put what is in
      force (`opening.Counts`) into that event when it stands for several edits, and let `declaration.play` go by it, as it does for `InForceRefused`.
- [ ] **For an application with the compliance `essential`, part 1 of the evidence doesn't say that the audit log is full** or that a change isn't in it
      yet. The others have the check `audit-log-stored` for that. Seen on a cluster.
- [ ] **One open path makes `network-default-deny` Unknown too**, so the evidence says once more that something couldn't be checked.

## Never tried on a cluster

- [ ] **A seal on the notes about edits.** The annotation `chorister.dev/edits`, from which the log and `status.editors` have their names, has none.
      Whoever changes a component while chorister's webhooks are off can write there that somebody else did, instead of being `unknown`. Found by reading, not tried.
- [ ] **Too many ways in a promotion.** `status.content.ways` has a line for each service that a link reaches and each program that uses it. If
      the other application supplies some ten thousand names, and its approvers let that through, promotions of this one can't be saved. A limit has
      to tell the approvers what it leaves out. Found by reading, not tried.
- [ ] **An older version of chorister and then the later one again**, with real requests over an approved link: closed in between, and open again without
      an approval. Only tests did it, in one program that sealed as two versions.
- [ ] **IPv6.** A Kind cluster with both (`ipFamily: dual`), and scenarios 04 and 09 over IPv6 too. Alloy listens on IPv4 only. It needs a
      computer whose kernel has IPv6; the one used so far starts with `ipv6.disable=1`.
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
