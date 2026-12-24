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

- [ ] **The compliance report passes controls nobody checked.** "Default-deny on all namespaces" and
      "encryption at rest" are hard-coded to Pass. Check the cluster; say "Unknown" when that isn't possible.
- [ ] **Decisions leave no audit event.** Promotions, approvals, rejections, membership changes, expiry,
      isolation, policy changes and deletions are not recorded, although the CLI help says they are.
- [ ] **Audit events are thrown away without a word.** If Loki isn't found at startup, the controller uses a
      logger that drops everything, and never looks again.
- [ ] **`admin audit` can't read the log.** Events with details fail to parse, `--domain` never matches,
      `--limit` is ignored, and `--since 7d` from the help text is an error.
- [ ] **An edited audit log looks like a real one.** Chain each event to the previous one by hash so a missing
      or changed event shows.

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

## 4. Evidence that is easy to hand over

- [ ] **Show declared against actual access.** For each app, list what the spec declares, what the policies in
      the cluster really allow, and any difference. Put the result in the app's status and the audit log.
- [ ] **`chorister admin evidence collect`.** One command that writes a dated bundle: access matrix, policies,
      promotions with approvers, memberships, scans, compliance checks and audit events, each with a checksum.
- [ ] **`chorister admin evidence verify`.** Checks a bundle offline, so an auditor needn't trust who sent it.
- [ ] **Map each piece of evidence to its control** (SOC 2, ISO 27001:2022, CIS), and correct
      `SECURITY_COMPLIANCE.md` where it claims what isn't built.

## 5. Before the first production cluster

- [ ] **`chorister setup` installs operators that can't start**: no CRDs, RBAC or webhooks for them, and none for
      chorister's own controller. It also needs a checkout of this repository.
- [ ] **The real-cluster tests don't run in CI.** Neither the e2e nor the scenario suite can pass as set up.
- [ ] **Operators and monitoring can't reach domain pods.** Default-deny also blocks StackGres and metrics
      scraping. Allow them by name so they show up in the access matrix.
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
