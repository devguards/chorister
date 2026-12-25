# Production checklist

What stands between chorister and a customer who has to pass an audit with it. Two promises matter most:

1. **Only declared links are reachable.** If it isn't in the spec, no packet gets through.
2. **The evidence is true and easy to hand over.** An auditor can check it without trusting us.

In one cluster no hole in the first promise is known but those that `STATUS.md` names (gap 16), where also stands what works today.
Here is only what somebody would notice, the most important first. Finished lines leave this file in the commit that finishes them.
"By reading" means that nobody has seen it on a cluster.

## The owner decides

- [ ] **Does a link in production need somebody's approval?** Today it needs none: whoever may edit an application declares a link alone,
      and it opens in production at once. It is on record, and the evidence says so. Components need a promotion that somebody else approves.
- [ ] **MIT or Apache-2.0?** `LICENSE` says MIT, the file headers say Apache-2.0.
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
- [ ] **The bucket can lack up to a day of changes** (seen). PostgreSQL sends them in pieces of 16 MB, and no `archive_timeout` sends one that isn't
      full. A database with two rows a second sent nothing in 15 minutes, and after its machine was lost it lacked all since its last backup.
      `archive_timeout` of a minute would do. It needs an SGPostgresConfig of our own, or a script of its own in the SGScript (`ALTER SYSTEM`).
- [ ] **A database that loses its machine before the first backup since it was restored** can't begin with the earlier one again.
- [ ] **Events of a sandbox say "con/use" like those of production.** They should name the sandbox. And that a way was opened while the
      sandbox is being deleted isn't said. How does the evidence word it?
- [ ] **A backup is restored only as a whole, and only into an empty place.** Whoever deleted rows by mistake needs the database as it was at
      a certain time (StackGres can: `pointInTimeRecovery`), or beside the one that runs. After a wrong path in `spec.restoreFrom`, or when
      the volume was lost and another one has its name, the database has to be archived and deleted before the next try. The same goes for one that somebody
      deleted past the rules: its volume claim is still there, so it comes back with that data, and going back to the backup takes
      the whole time in the archive.
- [ ] **Files of a deleted database stay in the bucket for good.** Nobody deletes them, and they are encrypted only if the bucket does that.
- [ ] **Metrics don't survive a restart.** Mimir has no volume, so without a bucket it loses all metrics when its pod
      starts again. Grafana loses users and dashboards that people added.
- [ ] **Production in a second cluster isn't fit for use** (by reading). With the admission rules over there, promotions fail and
      no sandbox can be made or deleted: the rules let only a pod of that cluster do it, and the chorister at home isn't one. Without them, nothing protects
      production there. Besides:
      - Nobody looks whether it is as promoted (`AsPromoted` is Unknown), and the chorister over there says that no promotion made it.
      - Deleting an application asks nobody about its databases there. A database there gives other domains no login.
      - Who deletes a component in a sandbox there is `unknown`, and changes come into the log up to an hour late.
      - A sandbox whose cluster is gone for good can be given up only while an administrator takes chorister's webhooks away.
- [ ] **The tests don't run by themselves.** All workflows are started by hand; turn on push and pull request before the first user.
      The e2e suite can't pass as set up. `run.sh` of a scenario leaves the cluster behind when a check fails.

## Never tried on a cluster

- [ ] **IPv6.** A Kind cluster with both (`ipFamily: dual`), and scenarios 04 and 09 over IPv6 too. Alloy listens on IPv4 only. It needs a
      computer whose kernel has IPv6; the one used so far starts with `ipv6.disable=1`.
- [ ] **chorister when somebody works against it** (a–e tried on a real cluster `cho-qa`; CRDs-deleted still open). It is noticed, in the audit
      log and the evidence, and well again by itself when **the key that seals its records is replaced** (both controllers restart within a minute
      and re-check every seal; the evidence says it cannot tell whether anything changed before the swap), when **a second chorister runs beside the
      first** (the same Lease makes it stand by; a second active one that lacks the controller's pod-bound identity has its status and seal writes
      refused by the `edits` webhook, so it cannot act), and when **chorister is off** (`ControllerAway` names from when to when, and part 1 of the
      evidence says a path may have been opened and closed unseen). Two residual gaps, tracked in STATUS.md gap 19: **the Service of its webhooks
      points at another server** (fails closed — the API server trusts only chorister's own `caBundle`, which the guard keeps, so a rogue server
      without the Secret `chorister-webhook-cert` lets nothing through; but the repoint is in no condition, audit event or evidence), and **its rights
      are taken away in part** (write network/Cilium policies, read Secrets, write the audit head ConfigMap: chorister fails safe and logs the
      refusal, never reporting a check it could not make, but no condition or evidence names the loss, and `AuditReady` stays True while it cannot
      write the chain head). Still to run: **its CRDs are deleted while the binding `chorister-schemas` is gone** (brief item 5).
- [ ] **Attacks on an SGCluster, its Secrets and claims while StackGres runs.** They were tried with its definitions only. What StackGres itself
      does met no refusal.
- [ ] **A database with two instances** (`ha`): a new size, a restore, and `ha` for one that runs already.
- [ ] **A bucket outside the cluster**, over https, and one that is away for long: PostgreSQL then keeps its changes on its own volume until that is full.
- [ ] **The list of links in the evidence**, from the log of a real cluster.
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
