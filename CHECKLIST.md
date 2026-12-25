# Production checklist

What stands between chorister and a customer who has to pass an audit with it.
Two promises matter most:

1. **Only declared links are reachable.** If it isn't in the spec, no packet gets through.
2. **The evidence is true and easy to hand over.** An auditor can check it without trusting us.

Finished lines leave this file in the commit that finishes them. `STATUS.md` says what works today.

Items marked **(seen)** were reproduced on 2026-12-24 on Kind with Cilium 1.18, using an app that
declares exactly one path, `payments -> auth (api) :8080`. The rest were found by reading the code.

## 1. Only declared links are reachable

Nothing left here. Scenarios 04, 09, 12, 14 and 15 in `test/scenarios/` try every path on a real cluster. Section 3 lists the ways around it that are still open.

## 2. Evidence that is true

- [ ] **Nobody can tell who changed what runs in a sandbox.** Making, editing or deleting a ChoCompute, ChoDatabase,
      ChoQueue, ChoCache or ChoStorage there leaves no event in the audit log, and that matters because a sandbox can
      reach the internet and its content is what gets promoted.
- [ ] **The weekly run of kube-bench measures nothing (seen, with the program alone).** Its pod sees neither the processes
      nor the files of its node. Then kube-bench still ends with success and calls 47 of 60 checks of the control plane
      failed, however it is set up. So reading the result as it is would put false findings into the evidence, and it stays Unknown.
      Decide first: may chorister run a pod as root that sees the processes and settings of each node, once a week?
      If so: a namespace of its own that nobody else may use, no token, no network, files read-only, image by digest,
      the version of Kubernetes given by the controller. One Job for each node, with the control plane's checks only where that
      runs. The controller may read logs in that namespace only, and only takes the pods of its own Jobs.
      The status gets per node and section the counts, the failed checks by number and name, and the time.
      Fail if a check failed that saw something (`actual_value`); Pass if every node has a complete result of the last two weeks
      and nothing failed; else Unknown with the reason, also for checks that saw nothing. Name what kube-bench leaves
      to a person (WARN), and that a managed control plane can't be looked at.
## 3. Keeping it closed

- [ ] **An administrator can still change a database with StackGres' own kinds, without a record** (found by reading): an
      SGStream copies its changes elsewhere, an SGDbOps restarts or upgrades it, and the SGObjectStorage and SGPoolingConfig
      that every SGCluster names are made by people. Decide how those get into production: by chorister, or by a promotion.

- [ ] **Try the attacks on SGCluster, its Secrets and claims again with StackGres running.** Starting a database, a restart of
      its pod and a backup met no refusal by the admission rules.

- [ ] **An administrator who has the data elsewhere can only give it up by name.** chorister makes no last backup before a
      deletion, and knows none that others made. With backups (section 5): make one before the namespace goes, count it only once it
      is complete, and decide who may delete it (an SGBackup without a label counts as somebody's own).

- [ ] **A promotion can't get into a second cluster that has the admission rules** (found by reading). The chorister over
      there makes the namespaces of the domains, and `chorister setup` installs it together with the rules. The rule
      `promotions` lets only a pod of chorister in that cluster change production, and the chorister at home comes with a
      token that belongs to no pod: its copy is refused, and the promotion fails. Without the rules the copy lands, but
      nothing protects production there, and the chorister over there says that no promotion made it (`AsPromoted`),
      because the record of what was promoted is in the application at home. For the same reason the rule `namespaces` refuses
      the chorister at home when it makes or deletes the namespace of a sandbox there.

- [ ] **Deleting an application doesn't look for databases in a second cluster** (found by reading), so nobody is asked about
      the data there.

- [ ] **Nobody looks whether production in a second cluster is as promoted.** What somebody changes or deletes there leaves no
      event, and `AsPromoted` is Unknown. The chorister at home has a connection, but would have to look every few
      minutes, because it isn't told of changes, and without making the closing of paths wait for that cluster.

- [ ] **Giving up a sandbox whose cluster is gone for good is clumsy.** An administrator has to take chorister's webhooks
      away for a moment to remove the finalizer. A command that does only this, on record, would be better.

## 4. Evidence that is easy to hand over

- [ ] **An application that somebody took away past chorister leaves no evidence.** Whoever removes its finalizer while the
      webhooks are off makes it disappear without `ApplicationDeleted`. Then `admin evidence collect` only says that the log
      has no deletion, and gives no bundle.
- [ ] **After `chorister uninstall` nobody can collect evidence**, though the audit log is still there: the command looks for the
      application first, and the cluster doesn't know that kind any more.

## 5. Before the first production cluster

- [ ] **Nobody publishes an image of chorister, or the program.** Whoever wants to try it has to build both.
      Needs a workflow for releases. Then `chorister setup` can run the image of its own version without `--image`.
- [ ] **The real-cluster tests don't run in CI.** Neither the e2e nor the scenario suite can pass as set up.
      All workflows are manual for now; turn on push and pull request triggers again before the first user.
      On an existing cluster with Cilium (`run.sh --context`) 03, 04, 05, 09, 12, 14, 15, 16 and 17 pass. What's in the way of the rest:
      `run-all.sh` makes a cluster without Cilium. In 07, 08, 10 and 11 fixtures have fields the API doesn't know,
      in 06 the application has.
      A missing requirement prints `[SKIP]` and counts as passed. `run.sh` of the others leaves the cluster behind when a check fails.
- [ ] **What changed without an edit still counts in some objects (seen).** Applications and ChoNetworks are safe. A component
      whose kind got a default runs with it in production within 10 seconds, and a promotion takes it there from a sandbox.
      The ChoCluster gets an event, but its DNS setting still opens paths. A membership that lost its expiry date this way
      never ends, and the log says that chorister changed it.
- [ ] **Nobody has restored a backup of a database yet.** Those of production reach the bucket (tried with StackGres 1.19.8 and
      s3mock). Restore one by hand into an empty database, compare the rows, and write down the steps.
- [ ] **What the backups of databases still need:** the evidence (when the last good one was; a finding for a failed or an old
      one; "no backups" without a bucket), and the promotion, whose approvers don't see that a database gets no backups. Try on a
      cluster that StackGres deletes the oldest ones, that a bucket outside the cluster works over https, two instances
      (`ha`), and a bucket that is away for long: PostgreSQL then keeps its changes on its own volume until that is full. Nobody
      deletes the files of a database that is gone, and they are encrypted only if the bucket does that.
- [ ] **A compute in production can get into its database as superuser** (found by reading). It can name the Secret that
      StackGres keeps for itself (`<domain>-<database>`) in `env`. Approvers see the name. The Secrets with the key of the
      bucket are refused; refuse this one too.
- [ ] **The key of the bucket stays behind.** When an administrator takes `databaseBackups` out of the ChoCluster, the copied
      Secret and the SGObjectStorage stay beside each database until that is deleted.
- [ ] **Monitoring can't reach domain pods.** Default-deny also blocks metrics scraping. Allow it by name so it shows up in the
      access matrix.
- [ ] **The monitoring stack runs, but nothing is connected (seen).** Tempo takes traces only from inside its
      own pod (127.0.0.1:4317). Alloy runs the example file of its image and sends only its own metrics, to itself.
      Grafana has no data sources and doesn't load chorister's dashboards. Mimir and Tempo without a bucket, and
      Grafana always, lose everything at a restart.
- [ ] **A domain can't offer its database to another one.** The pods of a database don't carry the name that the
      policies look for, so a supplied database stays closed. The app's status says so; make it work.
- [ ] **Internet ingress can't check a login.** Paths that ask for a JWT, a claim or a signature stay unpublished, so a
      ChoNetwork with ingress is never Ready. Cilium's Gateway API can't check them. Its Envoy has the filter
      (`jwt_authn`), but that takes a listener of our own (CiliumEnvoyConfig), or another gateway.
- [ ] **What is published to the internet isn't encrypted, under a name that nobody can look up.** The gateway listens on
      port 80 for `<application>-<domain>.chorister.internal`. HTTPS needs a decision: which public host names, and who
      issues the certificates. Before that, a path with a login may not be published.
- [ ] **A new `size` of a database waits for a restart that nobody makes.** StackGres restarts its pods only when it is told to
      (`updateStrategy: OnlyDbOps`), so a promotion with a new size is `Completed` while the old one runs. `Ready` says so.
      Where the StorageClass can't make volumes bigger, StackGres' work on the database also fails at each round, and
      nobody says so (seen). Decide who restarts a database, and when.
- [ ] **A compute goes on with an old password (seen).** When the password of a database changes, the pods that run keep the one
      they started with, and their new connections are refused until somebody starts them again. The same is to be expected
      of a queue or cache. chorister could start them again when a Secret that they name changes.
- [ ] **People removed from an OIDC group keep access.** The group check is never configured.

## Needs a decision

- How links carry traffic. Today they go directly between the two apps, and a link that asks for `auth` stays
  closed. A gateway would allow JWT and rate limits per link, but none is deployed.
- License: `LICENSE` says MIT, the file headers say Apache-2.0.
- Input format: CRD YAML as today, a DSL, or the web UI.

## Waiting for a user to ask

- Rollback of a promotion.
- The NATS and Dragonfly operators instead of plain StatefulSets.
- Clearing the ~130 style warnings from the linter.
