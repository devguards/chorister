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

- [ ] **An administrator who has the data elsewhere can only give it up by name.** chorister knows no backup that others made.
      For about a minute after an archived database was deleted, its volume is still there. An application that is deleted
      then is refused, as if its data weren't saved.
- [ ] **While the last backup of a domain that was taken out is made, the access matrix doesn't know its ways** (found by reading). The
      database still reaches the API server, the bucket and the name lookup for that time.

- [ ] **A promotion can't get into a second cluster that has the admission rules** (found by reading). The chorister over
      there makes the namespaces of the domains, and `chorister setup` installs it together with the rules. The rule
      `promotions` lets only a pod of chorister in that cluster change production, and the chorister at home comes with a
      token that belongs to no pod: its copy is refused, and the promotion fails. Without the rules the copy lands, but
      nothing protects production there, and the chorister over there says that no promotion made it (`AsPromoted`),
      because the record of what was promoted is in the application at home. For the same reason the rule `namespaces` refuses
      the chorister at home when it makes or deletes the namespace of a sandbox there.

- [ ] **Deleting an application doesn't look for databases in a second cluster** (found by reading), so nobody is asked about
      the data there.

- [ ] **Who deletes a component in a sandbox on a second cluster isn't known** (found by reading). The chorister over there
      doesn't have the ChoSandbox, where the note about a deletion goes, so the event says `unknown`. Changes there also
      come into the log up to an hour late, because nothing tells the chorister at home.

- [ ] **Nobody looks whether production in a second cluster is as promoted.** What somebody changes or deletes there leaves no
      event, and `AsPromoted` is Unknown. The chorister at home has a connection, but would have to look every few
      minutes, because it isn't told of changes, and without making the closing of paths wait for that cluster.

- [ ] **Giving up a sandbox whose cluster is gone for good is clumsy.** An administrator has to take chorister's webhooks
      away for a moment to remove the finalizer. A command that does only this, on record, would be better.

- [ ] **What chorister does when somebody works against itself was never tried in these cases:** the Service of its webhooks points at
      another server; its own rights are taken away in part (no events, no network rules, no Secrets); its CRDs are deleted while the
      binding `chorister-schemas` is gone; the key that seals its records is replaced; a second chorister runs beside the first one;
      chorister is switched off for a day. For each: is it noticed, does the evidence say it, and is all well again afterwards?

## 4. Evidence that is easy to hand over

Nothing left here.

## 5. Before the first production cluster

- [ ] **Nobody publishes an image of chorister, or the program.** Whoever wants to try it has to build both.
      Needs a workflow for releases. Then `chorister setup` can run the image of its own version without `--image`.
- [ ] **The real-cluster tests don't run in CI.** Neither the e2e nor the scenario suite can pass as set up.
      All workflows are manual for now; turn on push and pull request triggers again before the first user.
      On an existing cluster with Cilium (`run.sh --context`) 01, 02, 03, 04, 05, 09, 10, 11, 12, 14, 15, 16 and 17 pass. What's in the way of the rest:
      `run-all.sh` makes a cluster with Cilium now, but nobody has run it yet, and Cilium's Gateway API is off there
      (`hack/setup-test-cluster.sh`), which 05, 12, 14 and 17 need. In 07 and 08 fixtures have fields the API doesn't know,
      in 06 the application has.
      A missing requirement prints `[SKIP]` and counts as passed. `run.sh` of the others leaves the cluster behind when a check fails.
- [ ] **A way in from the internet raises a false alarm (seen).** chorister writes an HTTPRoute, the API server fills in defaults
      (`group`, `kind`, `weight`), and chorister reports its own route as changed by somebody unknown: `NetworkIsolated` is False.
- [ ] **A new budget, new idle days and freed money count only at the next look at a sandbox (seen), up to an hour later.**
- [ ] **Nobody has tried chorister with IPv6.** `chorister setup` says so where pods have IPv6 addresses. Still to do:
      a Kind cluster with both (`ipFamily: dual`), and scenarios 04 and 09 over IPv6, too. Alloy listens on IPv4 only.
- [ ] **What changed without an edit still counts in sandboxes (seen).** Applications, ChoNetworks, components, memberships and what the
      ChoCluster says about DNS, logs and backups are safe. Sandboxes aren't compared.
- [ ] **A backup is restored only as a whole, and only into an empty place.** Whoever deleted rows by mistake needs the database as it was at
      a certain time (StackGres can: `pointInTimeRecovery`), or beside the one that runs. After a wrong path in `spec.restoreFrom`, or when
      only the volume was lost, the database has to be archived and deleted before the next try.
- [ ] **Two instances of a database (`ha`) were tried on one node only.** Still to do: lose a whole node, a new size, a restore, and
      `ha` for a database that runs already. The last moment before a crash can be lost, because StackGres copies the changes
      `async`; `sync` would prevent that and make each write slower. Decide it.
- [ ] **What the backups of databases still need:** try on a cluster that a bucket outside
      the cluster works over https, and a bucket that is away for long: PostgreSQL then keeps its changes on its own volume until that is full. Nobody
      deletes the files of a database that is gone, and they are encrypted only if the bucket does that.
- [ ] **Metrics on a cluster: what wasn't tried yet.** Isolate a domain with metrics, and take `metrics` away by a promotion: the
      way in, the Service and the line in the access report have to go. An application "cho" with a domain "monitoring" that is
      there before the ChoCluster. Look at the dashboard in a browser.
- [ ] **A change to one of the two network policies of the monitoring stack leaves no trace.** chorister puts it back within seconds, but
      no event says so, unlike in the namespaces of applications. What others add there is on record (`MonitoringGuestFound`).
- [ ] **Metrics don't survive a restart.** Mimir has no volume, so without a bucket it loses all metrics when its pod
      starts again. Grafana loses users and dashboards that people added.
- [ ] **The login of a consumer to another domain's database wasn't tried in every case.** On a cluster still to do: archiving,
      deleting and restoring the database while somebody has one, and a consumer from another application, whose Secret has to go
      too when the supplier's application is deleted. The audit log has no `DatabaseLoginGone` then. A database in a second cluster gives nobody a login.
- [ ] **A way for one program: what wasn't tried on a cluster yet.** Into a database, a cache and a queue, into a restricted domain,
      by a link from another application, and after a second promotion of the consumer.
- [ ] **Internet ingress can't check a login.** Paths that ask for a JWT, a claim or a signature stay unpublished, so a
      ChoNetwork with ingress is never Ready. Cilium's Gateway API can't check them. Its Envoy has the filter
      (`jwt_authn`), but that takes a listener of our own (CiliumEnvoyConfig), or another gateway.
- [ ] **What is published to the internet isn't encrypted, under a name that nobody can look up.** The gateway listens on
      port 80 for `<application>-<domain>.chorister.internal`. HTTPS needs a decision: which public host names, and who
      issues the certificates. Before that, a path with a login may not be published.
- [ ] **People removed from an OIDC group keep access.** The group check is never configured.

## Needs a decision

- How links carry traffic. Today they go directly between the two apps, and a link that asks for `auth` stays
  closed. A gateway would allow JWT and rate limits per link, but none is deployed.
- License: `LICENSE` says MIT, the file headers say Apache-2.0.
- Input format: CRD YAML as today, a DSL, or the web UI.

## Waiting for a user to ask

- [ ] **Helper programs of a service mesh or a log shipper in production.** chorister reports every container that something else adds, for
      ever. It needs two things together: an entry in the ChoCluster that allows a helper by name and image repository, on record,
      and a declared path from production to the namespace where its server runs. Without the path the helper starts and reaches nothing.
      A mesh also needs its CNI plugin, because production lets no container change the network of its pod.

- Traces, the way of one request through several components. That takes Tempo in the monitoring stack, a data source in Grafana,
  and a declared way out of each domain to it (metrics only have a way in).
- Rollback of a promotion.
- The NATS and Dragonfly operators instead of plain StatefulSets.
- Clearing the ~130 style warnings from the linter.
