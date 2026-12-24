# Production checklist

What stands between chorister and a customer who has to pass an audit with it.
Two promises matter most:

1. **Only declared links are reachable.** If it isn't in the spec, no packet gets through.
2. **The evidence is true and easy to hand over.** An auditor can check it without trusting us.

Finished lines leave this file in the commit that finishes them. `STATUS.md` says what works today.

Items marked **(seen)** were reproduced on 2026-12-24 on Kind with Cilium 1.18, using an app that
declares exactly one path, `payments -> auth (api) :8080`. The rest were found by reading the code.

## 1. Only declared links are reachable

Nothing left here. Scenarios 04 and 09 in `test/scenarios/` try every path on a real cluster. Section 3 lists the ways around it that are still open.

## 2. Evidence that is true

- [ ] **The log can't say who edited an application.** Spec edits, membership grants, isolation and deletions are
      recorded with actor "unknown". Record the editor at admission.
- [ ] **An approved image tag can be pushed again.** Approvals and events name the image as the sandbox writes it. If that
      is a tag, the registry can serve something else later. Resolve tags to digests when the promotion is requested.

- [ ] **The nightly vulnerability scan does nothing (seen).** It calls trivy without an image, and its pod breaks the
      pod rules of its own namespace. Images are only scanned when an application changes or is promoted, so a hole
      found later goes unnoticed. Remove the job and let the controller scan again on a schedule.
- [ ] **The scan status can lag or be too strict.** CC-7.1 fails when `requireSecurityScan` is off, although standard and
      regulated applications are always scanned before a promotion. A promotion keeps saying "ScannerUnavailable"
      after a later scan worked.

## 3. Keeping it closed

- [ ] **Anyone with `edit` in a namespace can add a policy that widens access (seen).** Kubernetes policies only
      ever add access. Refuse changes to network policies in chorister namespaces from anyone but the
      controller, at admission.
- [ ] **Drift isn't noticed.** Deleting or editing a policy by hand isn't repaired until the app next changes.
      Policies the controller didn't write aren't reported.
- [ ] **Deleting a ChoNetwork leaves its path open (seen).** The `<name>-ingress` policy and route stay, and so
      does the egress policy by the same code. Removing only `ingress` or `egress` from the spec isn't handled either.
- [ ] **Internet ingress is open to every pod in the cluster (seen).** It should accept the gateway only.
- [ ] **JWT is written down, not enforced.** The issuer and audience end up in annotations nothing reads, while
      the status says Ready. Say so in the status, and don't publish a route that claims auth it doesn't have.
- [ ] **A pod on the network of its node reaches every domain with pods on that node (seen)**, if it runs outside
      chorister's namespaces. No network policy stops it. Refuse such pods in the whole cluster, or report them.
- [ ] **DNS egress goes to any address on port 53**, which is an open tunnel out. Allow cluster DNS only.
- [ ] **The egress allowlist ignores the approved port**, always opening 443, and lacks the DNS rule Cilium
      needs to match names.
- [ ] **`admin isolate` doesn't isolate.** It freezes promotions but leaves the network open.
- [ ] **Encryption in transit is claimed, not enforced.** The "wireguard" policy is a placeholder: a label that nothing
      reads. A confidential or restricted domain is Ready only when Cilium really encrypts between nodes, and the
      report says Fail when it doesn't. Cilium doesn't encrypt between pods on the same node; say so in the evidence.
- [ ] **Sensitive data can land on an unencrypted disk.** A database picks an encrypted StorageClass if there is one
      and silently uses the default otherwise. Caches and storage take what the spec says. Refuse this for
      confidential and restricted domains, warn for the others. Disks and keys stay the platform's job; document how
      an admin marks a class whose provider always encrypts.

## 4. Evidence that is easy to hand over

- [ ] **Show declared against actual access.** For each app, list what the spec declares, what the policies in
      the cluster really allow, and any difference. Put the result in the app's status and the audit log.
- [ ] **`chorister admin evidence collect`.** One command that writes a dated bundle: access matrix, policies,
      promotions with approvers, memberships, scans, compliance checks and audit events, each with a checksum.
- [ ] **`chorister admin evidence verify`.** Checks a bundle offline, so an auditor needn't trust who sent it.
- [ ] **Placeholders look finished.** chorister is early and parts of it only write an annotation or an object that
      nothing acts on. Go through every spec field and status: what isn't built says "NotEnforced" in the status and
      "Unknown" in the report, never Ready or Pass. `STATUS.md` lists them.
- [ ] **Map each piece of evidence to its control** (SOC 2, ISO 27001:2022, CIS), and correct
      `SECURITY_COMPLIANCE.md` where it claims what isn't built.

## 5. Before the first production cluster

- [ ] **`chorister setup` installs operators that can't start**: no CRDs, RBAC or webhooks for them, and none for
      chorister's own controller. It also needs a checkout of this repository.
- [ ] **The real-cluster tests don't run in CI.** Neither the e2e nor the scenario suite can pass as set up.
      All workflows are manual for now; turn on push and pull request triggers again before the first user.
      On an existing cluster with Cilium (`run.sh --context`) 09 passes and 04 shows only the known hole of section 3. What's in the way of the rest:
      09 needs the webhooks off, because they refuse its impostor before the controller can. 03 looks for the promotion in
      namespace `default`, but the CLI makes it in `cho-system`, and its approver has no Kubernetes rights there.
      `run-all.sh` makes a cluster without Cilium. In 05, 07, 08, 10 and 11 fixtures have fields the API doesn't know
      (05 then takes that error for "route without login refused"), in 06 the application has.
      A missing requirement prints `[SKIP]` and counts as passed. The image 12 probes from has no shell or `wget`,
      so its "is blocked" check can't run. `run.sh` of the others leaves the cluster behind when a check fails.
- [ ] **Operators and monitoring can't reach domain pods.** Default-deny also blocks StackGres and metrics
      scraping. Allow them by name so they show up in the access matrix.
- [ ] **The monitoring stack runs, but nothing is connected (seen).** Tempo takes traces only from inside its
      own pod (127.0.0.1:4317). Alloy runs the example file of its image and sends only its own metrics, to itself.
      Grafana has no data sources and doesn't load chorister's dashboards. Mimir and Tempo without a bucket, and
      Grafana always, lose everything at a restart.
- [ ] **Every pod can read and write the audit log.** Loki has no login and no network policy. `admin audit verify`
      notices added events, but nothing stops them or hides the log. Let only the controller and Grafana in.
- [ ] **A domain can't offer its database to another one.** The pods of a database don't carry the name that the
      policies look for, so a supplied database stays closed. The app's status says so; make it work.
- [ ] **An approver can't approve without extra rights (seen).** A membership gives rights in the domain only. Reading the
      request in `cho-system` and writing its status needs a role that chorister doesn't ship.
- [ ] **A promotion to a remote production cluster checks the wrong cluster.** Whether the target namespace belongs to
      the application is looked up in the home cluster only, so the copy can land in somebody else's namespace.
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
