# Production checklist

What stands between chorister and a customer who has to pass an audit with it.
Two promises matter most:

1. **Only declared links are reachable.** If it isn't in the spec, no packet gets through.
2. **The evidence is true and easy to hand over.** An auditor can check it without trusting us.

Finished lines leave this file in the commit that finishes them. `STATUS.md` says what works today.

Items marked **(seen)** were reproduced on 2026-12-24 on Kind with Cilium 1.18, using an app that
declares exactly one path, `payments -> auth (api) :8080`. The rest were found by reading the code.

## 1. Only declared links are reachable

- [ ] **Sandboxes can reach production (seen).** Sandbox namespaces carry the same app and domain labels as
      production, and allow rules match on those labels. A developer who adds an egress policy in their own
      sandbox reaches production `auth`. Match the exact namespace name instead.
- [ ] **A sandbox pod with `hostNetwork` bypasses every policy (seen).** Sandbox namespaces have no Pod
      Security level. Give them the same level as production, and repair existing ones.
- [ ] **Links open more than they declare, and don't work (seen).** The policy named `-deny-direct` is an
      allow rule to *every* destination on the link's port. On real Cilium the generated CiliumEnvoyConfig is
      rejected, so any app with a link fails to reconcile forever. The target app is never asked for consent.
- [ ] **Removing a declaration doesn't close the path (seen).** Policies, routes and grants of removed links,
      consumers, ports and sensitivity levels stay behind.
- [ ] **`services` is ignored (seen).** Declaring `services: [api]` opens the port on every pod in the domain,
      the database included. Traffic inside a domain, which the design allows, is blocked.
- [ ] **The policies for confidential and restricted domains don't do what they say.** The L7 policy only
      selects the domain's own namespace, so callers from other domains are never filtered.
- [ ] **No test would notice.** Scenario 04 calls `kubectl exec -l`, which doesn't exist, so every "is blocked"
      check passes because the command fails. Its fixtures don't match the CRD. Test every pair of
      namespaces, and require the declared path to be open.

## 2. Evidence that is true

- [ ] **The log can't say who edited an application.** Spec edits, membership grants, isolation and deletions are
      recorded with actor "unknown". Record the editor at admission.

## 3. Keeping it closed

- [ ] **Anyone with `edit` in a namespace can add a policy that widens access (seen).** Kubernetes policies only
      ever add access. Refuse changes to network policies in chorister namespaces from anyone but the
      controller, at admission.
- [ ] **Drift isn't noticed.** Deleting or editing a policy by hand isn't repaired until the app next changes.
      Policies the controller didn't write aren't reported.
- [ ] **Internet ingress is open to every pod in the cluster (seen).** It should accept the gateway only.
- [ ] **JWT is written down, not enforced.** The issuer and audience end up in annotations nothing reads, while
      the status says Ready. Say so in the status, and don't publish a route that claims auth it doesn't have.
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
- [ ] **Operators and monitoring can't reach domain pods.** Default-deny also blocks StackGres and metrics
      scraping. Allow them by name so they show up in the access matrix.
- [ ] **The monitoring stack runs, but nothing is connected (seen).** Tempo takes traces only from inside its
      own pod (127.0.0.1:4317). Alloy runs the example file of its image and sends only its own metrics, to itself.
      Grafana has no data sources and doesn't load chorister's dashboards. Mimir and Tempo without a bucket, and
      Grafana always, lose everything at a restart.
- [ ] **Every pod can read and write the audit log.** Loki has no login and no network policy. `admin audit verify`
      notices added events, but nothing stops them or hides the log. Let only the controller and Grafana in.
- [ ] **People removed from an OIDC group keep access.** The group check is never configured.
- [ ] **Multi-cluster falls back to the local cluster silently** when the remote one isn't registered.

## Needs a decision

- How links carry traffic: directly between the two apps, or through a gateway (which would allow JWT and rate
  limits per link, but no gateway is deployed today).
- License: `LICENSE` says MIT, the file headers say Apache-2.0.
- Input format: CRD YAML as today, a DSL, or the web UI.

## Waiting for a user to ask

- Rollback of a promotion.
- Using the NATS and Dragonfly operators instead of plain StatefulSets.
- Clearing the ~130 style warnings from the linter.
