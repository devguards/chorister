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
- [ ] **One incident can be in the audit log a dozen times (seen).** For about 10 seconds after chorister starts, the API
      server can't reach its webhooks, so nothing can be saved in the status of an application. What chorister finds
      then is written to the log all the same, and again at each new try, with a new ID: one ChoNetwork that was gone gave 13 lines.
      `deliverAudit` (`audit_events.go`) has to save what waits before it writes it. But then the line about a policy that
      somebody opened during a break-glass would only show what chorister made of it, so `inspect` (`drift.go`)
      has to remember what it found until that is saved.

## 3. Keeping it closed

- [ ] **An administrator can still change a database with StackGres' own kinds, without a record** (found by reading): an
      SGStream copies its changes elsewhere, an SGDbOps restarts or upgrades it, and the SGObjectStorage and SGPoolingConfig
      that every SGCluster names are made by people. Decide how those get into production: by chorister, or by a promotion.

- [ ] **Deleting an application with a database in production destroys the data and never ends (seen).** The namespace goes
      first and takes the database, its volume and the SGBackups along. Then nobody can make the last backup that the
      ChoDatabase waits for ("unable to create new content in namespace"), and the application is gone already, so nobody says
      so. Make that backup first. If there can't be one, say so and what to do, and still come to an end.

- [ ] **A database whose SGCluster was lost comes back with its data, but StackGres' work on it then fails at each round
      (seen).** The volume claim keeps the old StatefulSet as its owner next to the new one ("Only one reference can have
      Controller set to true"). Take the dead owner off. Only the rule `chorister-volumes` saves the data: StackGres' claims go
      with their SGCluster, so in a sandbox they do.

- [ ] **Try the attacks on SGCluster, its Secrets and claims again with StackGres running.** Starting a database, a restart of
      its pod and a backup met no refusal by the admission rules.

- [ ] **Anybody with the rights can delete the last backup of a database, or call it finished** (found by reading). chorister
      makes the SGBackup without a label, so the rule `chorister-parts` takes it for somebody's own. With the label nobody could
      delete it later either, so decide first who may, and when.

- [ ] **A promotion can't get into a second cluster that has the admission rules** (found by reading). The chorister over
      there makes the namespaces of the domains, and `chorister setup` installs it together with the rules. The rule
      `promotions` lets only a pod of chorister in that cluster change production, and the chorister at home comes with a
      token that belongs to no pod: its copy is refused, and the promotion fails. Without the rules the copy lands, but
      nothing protects production there, and the chorister over there says that no promotion made it (`AsPromoted`),
      because the record of what was promoted is in the application at home. For the same reason the rule `namespaces` refuses
      the chorister at home when it makes or deletes the namespace of a sandbox there.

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
- [ ] **No database starts (seen, StackGres 1.19.8).** What is in the way, in this order. With each solved by hand, one ran in a
      sandbox and in production, and a backup reached a bucket.
      1. After it has made the SGCluster, chorister writes it again without what StackGres filled in, and is refused
         ("sgPostgresConfig is required"). The status then says that there is no database. Write only our own fields.
      2. It names a pooling configuration (`sgpoolingconfig1`) and a backup storage (`default-backup-storage`) that nobody
         makes. Without either, StackGres starts nothing at all.
      3. The network policies keep its pods, and the one that starts a backup, from the Kubernetes API server. Patroni waits
         for that for ever. StackGres itself needs no way in.
      4. The database's pods can't reach the bucket.
      5. The pod that starts a backup breaks the Pod Security level "restricted", because StackGres gives it no
         `securityContext` and has no setting for it. It also asks for a whole CPU, which the instance profile can change.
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
- [ ] **`Ready` of a database doesn't mean that it runs**, only that StackGres took the request. Read the state of its cluster.
- [ ] **The password of a database opens nothing (seen).** chorister writes a Secret with a user, a database and an address
      (`<name>.<namespace>.svc`) that don't exist. StackGres is never told about them. Its own address is
      `<domain>-<name>`, and only its superuser can log in.
- [ ] **People removed from an OIDC group keep access.** The group check is never configured.

## Needs a decision

- What becomes of the volume claims that a cache leaves behind when a promotion gives it fewer instances, or takes
  its persistence away. They keep their data, nobody can delete them while the cache is in use, and the
  promotion doesn't list them under what it archives or removes. They could be archived for 30 days like a component.
- How links carry traffic. Today they go directly between the two apps, and a link that asks for `auth` stays
  closed. A gateway would allow JWT and rate limits per link, but none is deployed.
- License: `LICENSE` says MIT, the file headers say Apache-2.0.
- Input format: CRD YAML as today, a DSL, or the web UI.

## Waiting for a user to ask

- Rollback of a promotion.
- The NATS and Dragonfly operators instead of plain StatefulSets.
- Clearing the ~130 style warnings from the linter.
