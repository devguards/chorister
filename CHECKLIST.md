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
- [ ] **A promotion doesn't wait until the audit log has the application's latest change.** Asking for fewer approvals,
      dropping the scan or lifting an isolation lets a waiting promotion through before anything says who did that.
- [ ] **A membership gives rights that another object's change allows, before the log has that change**: a new owner of
      a sandbox gets into it, and a role that the application newly counts for approvals may approve.
- [ ] **Moving the end of a membership works before the log has it.** While the log is down, the rights outlive the
      recorded end.
- [ ] **An approval counts although the log doesn't have the approver's membership yet**, if another membership lets that
      person write approvals already.
- [ ] **A lower `sensitivity` lets a disk without encryption be made before the log has that change.**
- [ ] **While the log is down, the monitoring stack follows changes of the ChoCluster that the log doesn't have**, such as
      another version. Repairing Loki needs no log, but it should use the spec on record.

## 3. Keeping it closed

- [ ] **A pod on the network of its node reaches every domain with pods on that node (seen)**, if it runs outside
      chorister's namespaces. No network policy stops it. Refuse such pods in the whole cluster, or report them.

- [ ] **Whoever has the Kubernetes role `edit` for the whole cluster gets round the admission rules (seen)**, by
      acting as an account that they let through: one in `kube-system`, which may start a pod with chorister's own
      account, or that of an operator. They can't act as chorister directly any more, and the report names them
      (`only-admins-bypass-rules`). Refuse it in the whole cluster, or tell somebody when such a right is given.
- [ ] **The admission rules can't protect a second cluster.** chorister gets there with a token that belongs to no pod, so
      the rules would refuse chorister too.

## 4. Evidence that is easy to hand over

- [ ] **Nobody is told when access differs from what is declared.** `chorister admin access` compares them when somebody
      runs it. The controller should do it too: a summary in the app's status (counts, first differences, time) and an
      audit event when it changes.

## 5. Before the first production cluster

- [ ] **`chorister setup` installs operators that can't start**: no CRDs, RBAC or webhooks for them, and none for
      chorister's own controller. It also needs a checkout of this repository.
- [ ] **The real-cluster tests don't run in CI.** Neither the e2e nor the scenario suite can pass as set up.
      All workflows are manual for now; turn on push and pull request triggers again before the first user.
      On an existing cluster with Cilium (`run.sh --context`) 03, 04 and 09 pass. What's in the way of the rest:
      09 needs the webhooks off, because they refuse its impostor before the controller can.
      `run-all.sh` makes a cluster without Cilium. In 05, 07, 08, 10 and 11 fixtures have fields the API doesn't know
      (05 then takes that error for "route without login refused"), in 06 the application has.
      A missing requirement prints `[SKIP]` and counts as passed. `run.sh` of the others leaves the cluster behind when a check fails.
- [ ] **Operators and monitoring can't reach domain pods.** Default-deny also blocks StackGres and metrics
      scraping. Allow them by name so they show up in the access matrix.
- [ ] **The monitoring stack runs, but nothing is connected (seen).** Tempo takes traces only from inside its
      own pod (127.0.0.1:4317). Alloy runs the example file of its image and sends only its own metrics, to itself.
      Grafana has no data sources and doesn't load chorister's dashboards. Mimir and Tempo without a bucket, and
      Grafana always, lose everything at a restart.
- [ ] **A domain can't offer its database to another one.** The pods of a database don't carry the name that the
      policies look for, so a supplied database stays closed. The app's status says so; make it work.
- [ ] **A promotion to a remote production cluster checks the wrong cluster.** Whether the target namespace belongs to
      the application is looked up in the home cluster only, so the copy can land in somebody else's namespace.
- [ ] **Internet ingress can't check a login.** Paths that ask for a JWT, a claim or a signature stay unpublished, so a
      ChoNetwork with ingress is never Ready. Cilium's Gateway API can't check them. Its Envoy has the filter
      (`jwt_authn`), but that takes a listener of our own (CiliumEnvoyConfig), or another gateway.
- [ ] **What is published to the internet isn't encrypted, under a name that nobody can look up.** The gateway listens on
      port 80 for `<application>-<domain>.chorister.internal`. HTTPS needs a decision: which public host names, and who
      issues the certificates. Before that, a path with a login may not be published.
- [ ] **DNS works only with the usual setup**: `k8s-app: kube-dns` in `kube-system` on port 53, names in `cluster.local`.
      OpenShift and node-local DNS caches differ, and domains can't look up anything there. Make it a setting.
- [ ] **`Ready` of a database doesn't mean that it runs**, only that StackGres took the request. Read the state of its cluster.
- [ ] **The password of a database opens nothing.** chorister writes one into a Secret, but StackGres is never told about
      it and makes its own. An application that uses the Secret can't log in.
- [ ] **Databases refer to objects that nobody creates**: the backup storage `default-backup-storage` and the pooling
      configuration `sgpoolingconfig1`. So no backup is made, not even the final one before a deletion.
- [ ] **An archived cache never becomes Deletable.** A promotion marks it as archived, but its controller doesn't read
      that and keeps it running. Databases, queues and storage do it right.
- [ ] **`DomainHealthy` misjudges two kinds of pods.** One that waits for a node counts as healthy, because it has no
      condition `Ready` yet. That of a finished job counts as unhealthy.
- [ ] **The cost of a sandbox is too low.** A database, queue or cache with a `size` instead of `resources` counts as
      nothing, so a budget doesn't stop it. The volumes of a ChoStorage and of a cache aren't counted at all.
- [ ] **Two lists of sizes.** `sizingTemplates` of the ChoCluster is filled in with values that differ from those used,
      and changing it does nothing. Read it, or remove it.
- [ ] **People removed from an OIDC group keep access.** The group check is never configured.
- [ ] **Multi-cluster falls back to the local cluster silently** when the remote one isn't registered.

## Needs a decision

- How links carry traffic. Today they go directly between the two apps, and a link that asks for `auth` stays
  closed. A gateway would allow JWT and rate limits per link, but none is deployed.
- License: `LICENSE` says MIT, the file headers say Apache-2.0.
- Input format: CRD YAML as today, a DSL, or the web UI.

## Waiting for a user to ask

- Rollback of a promotion.
- Using the NATS and Dragonfly operators instead of plain StatefulSets.
- Clearing the ~130 style warnings from the linter.
