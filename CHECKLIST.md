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
- [ ] **Nothing says that chorister's webhooks were switched off (seen).** While their configurations are gone, everybody
      with the rights can change applications, memberships and requests unchecked. chorister neither records that nor puts
      them back. It has to see a gap of two seconds too: compare UID and generation, and allow for its own new certificate.
      What was written in the meantime can still mislead the log: the notes about who edited an object, and what
      `status.audited` says is on record.
- [ ] **An approval outlives the role of the approver** (found by reading). Whoever loses the role before the promotion is
      carried out still counts. Their approval must stop counting, and the request must say whose and why.

## 3. Keeping it closed

- [ ] **A pod on the network of its node reaches every domain with pods on that node (seen)**, if it runs outside
      chorister's namespaces. No network policy stops it. Refuse such pods in the whole cluster, or report them.

- [ ] **A policy that chorister fails to put back at the first try can stay open until the audit log is back** (found by
      reading, not tried). `repair` in `drift.go` then empties its entry, and only `keeper.write` writes it again, which comes
      after the log for an application. `closePaths` could do it, as it does with the policy of an isolated domain.
- [ ] **Isolating a domain while a promotion copies into it has not been tried on a cluster.** The controller refuses to
      begin copying into an isolated domain (reason DomainIsolated). What happens to a copy that is under way is open.

- [ ] **The admission rules can't protect a second cluster.** chorister gets there with a token that belongs to no pod, so
      the rules would refuse chorister too.

## 4. Evidence that is easy to hand over

Nothing left here.

## 5. Before the first production cluster

- [ ] **Nobody publishes an image of chorister, or the program.** Whoever wants to try it has to build both.
      Needs a workflow for releases. Then `chorister setup` can run the image of its own version without `--image`.
- [ ] **Deleting an application leaves its sandboxes, memberships and requests (seen).** The sandbox goes on running
      without an application, and `admin app delete` says that everything is cleaned up.
- [ ] **The real-cluster tests don't run in CI.** Neither the e2e nor the scenario suite can pass as set up.
      All workflows are manual for now; turn on push and pull request triggers again before the first user.
      On an existing cluster with Cilium (`run.sh --context`) 03, 04, 05, 09, 12, 14, 15, 16 and 17 pass. What's in the way of the rest:
      `run-all.sh` makes a cluster without Cilium. In 07, 08, 10 and 11 fixtures have fields the API doesn't know,
      in 06 the application has.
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
- The NATS and Dragonfly operators instead of plain StatefulSets.
- Clearing the ~130 style warnings from the linter.
