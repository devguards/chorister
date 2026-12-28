<!-- Made by "make docs" from the help texts in cmd/chorister. Change those, not this page. -->

# All commands

Each command explains itself, too: add `--help`. This page has the same texts,
first by who needs what, then one by one.

These work with every command that asks the cluster:

```
      --kubeconfig string   Path to kubeconfig file (overrides KUBECONFIG env)
      --server string       Kubernetes API server URL for the home cluster (overrides kubeconfig context)
```

## If you develop

These work with a membership in the domain, from your own sandbox. Making or destroying a sandbox takes an administrator. Name the application with `--app`, and what you look at in production with `--namespace`, because members can't read the application itself.

| Command | What it does |
|---|---|
| [`apply`](#chorister-apply) | Put a file into your sandbox (never into production) |
| [`diff`](#chorister-diff) | Compare your sandbox with production |
| [`promote`](#chorister-promote) | Ask to bring your sandbox into production |
| [`requests`](#chorister-requests) | List promotion requests, and what applications want to open |
| [`wait`](#chorister-wait) | Wait until something is ready, approved or completed |
| [`get`](#chorister-get) | Look at one thing: a program, a database, a sandbox, a promotion |
| [`logs`](#chorister-logs) | Show the logs of a program in your sandbox |
| [`events`](#chorister-events) | Show what Kubernetes and chorister said about a domain lately |
| [`sandbox list`](#chorister-sandbox-list) | List sandboxes |
| [`sandbox status`](#chorister-sandbox-status) | Show how a sandbox is |
| [`serve`](#chorister-serve) | Show applications, requests and changes in your browser |
| [`login`](#chorister-login) | Log in with the identity provider of your company |
| [`version`](#chorister-version) | Print build information |

## If you approve

You need a membership with a role that the application counts, see [Add and remove people](../people.md).

| Command | What it does |
|---|---|
| [`requests`](#chorister-requests) | List promotion requests, and what applications want to open |
| [`approve`](#chorister-approve) | Approve a promotion, or what an application wants to open |
| [`reject`](#chorister-reject) | Reject a promotion, or what an application wants to open |
| [`serve`](#chorister-serve) | Show applications, requests and changes in your browser |

## If you run the platform

These take the rights of an administrator of the cluster. No role in an application gives them.

| Command | What it does |
|---|---|
| [`setup`](#chorister-setup) | Install or update chorister in the cluster |
| [`uninstall`](#chorister-uninstall) | Take chorister out of the cluster |
| [`status`](#chorister-status) | Show how the domains are |
| [`admin app create`](#chorister-admin-app-create) | Make an application |
| [`admin app list`](#chorister-admin-app-list) | List all applications |
| [`admin app get`](#chorister-admin-app-get) | Show application details |
| [`admin app set-policy`](#chorister-admin-app-set-policy) | Change the rules of an application |
| [`admin app delete`](#chorister-admin-app-delete) | Delete an application |
| [`admin domain create`](#chorister-admin-domain-create) | Add a domain to an application |
| [`admin domain list`](#chorister-admin-domain-list) | List domains across applications |
| [`admin domain get`](#chorister-admin-domain-get) | Show domain details |
| [`admin domain set-sensitivity`](#chorister-admin-domain-set-sensitivity) | Say how sensitive the data of a domain is |
| [`admin domain delete`](#chorister-admin-domain-delete) | Delete a domain from an application |
| [`admin member add`](#chorister-admin-member-add) | Give somebody a role in a domain |
| [`admin member list`](#chorister-admin-member-list) | List who has access |
| [`admin member audit`](#chorister-admin-member-audit) | Find access that expired, soon expires or never ends |
| [`admin member remove`](#chorister-admin-member-remove) | Take away somebody's access to a domain |
| [`sandbox create`](#chorister-sandbox-create) | Make a sandbox for somebody |
| [`sandbox destroy`](#chorister-sandbox-destroy) | Delete a sandbox with everything in it |
| [`admin isolate`](#chorister-admin-isolate) | Cut a domain off from everything outside it and freeze its promotions |
| [`admin unisolate`](#chorister-admin-unisolate) | Restore a previously isolated domain |
| [`admin quotas`](#chorister-admin-quotas) | How much each domain has asked for, and may have |
| [`admin resource list`](#chorister-admin-resource-list) | List all resources in a domain |
| [`admin resource delete`](#chorister-admin-resource-delete) | Delete an archived resource |
| [`admin scan`](#chorister-admin-scan) | Ask for a vulnerability scan now |
| [`admin vulnerabilities list`](#chorister-admin-vulnerabilities-list) | List vulnerability reports across domains |
| [`admin vulnerabilities get`](#chorister-admin-vulnerabilities-get) | Show vulnerability report details for a domain |
| [`admin finops report`](#chorister-admin-finops-report) | Cost breakdown by domain and sandbox |
| [`admin finops budget`](#chorister-admin-finops-budget) | How much of its budget a domain has used |
| [`admin cluster status`](#chorister-admin-cluster-status) | Show how chorister is in this cluster |
| [`admin cluster requirements`](#chorister-admin-cluster-requirements) | Show what chorister uses and doesn't install itself, such as Cilium |
| [`admin upgrade`](#chorister-admin-upgrade) | Record controller revisions for an upgrade (doesn't deploy one) |
| [`admin export-config`](#chorister-admin-export-config) | Write an application and its people into files |
| [`export`](#chorister-export) | Write what a domain has in production into a file |

## If you prepare or check an audit

All but `evidence verify` read the cluster and take the rights of an administrator. `evidence verify` needs no cluster at all.

| Command | What it does |
|---|---|
| [`admin access`](#chorister-admin-access) | Show who can reach what in an application, next to what it declares |
| [`admin compliance status`](#chorister-admin-compliance-status) | Compliance status summary for an application |
| [`admin compliance report`](#chorister-admin-compliance-report) | Full compliance report for an application |
| [`admin audit`](#chorister-admin-audit) | Show who did what, from the audit log |
| [`admin audit verify`](#chorister-admin-audit-verify) | Check that nobody changed or removed audit events |
| [`admin member audit`](#chorister-admin-member-audit) | Find access that expired, soon expires or never ends |
| [`admin evidence collect`](#chorister-admin-evidence-collect) | Collect the evidence about an application in one dated bundle |
| [`admin evidence verify`](#chorister-admin-evidence-verify) | Check a bundle without the cluster and without trusting who sent it |

## One by one

### chorister admin access

Show who can reach what in an application, next to what it declares.

Compares what an application declares with what the network policies in the cluster allow: into, out of and
between its domains and sandboxes. Each line is one path with a verdict:


```
  declared-and-open       as it should be
  declared-but-closed     it is declared, but some policy is missing or refuses it, or a domain is isolated
  OPEN-BUT-NOT-DECLARED   nobody declared it, and a policy allows it or none closes it
  unknown                 a policy says something that this command can't interpret

```

What is closed and not declared has no line. The command fails if a path is open and not declared, or if
something could not be judged, so a pipeline can use it. It reads policies and sends no traffic.

Pods on the network of their node are listed below the table. No network policy applies to them.

```
chorister admin access [flags]

      --app string      Application name (required)
  -o, --output string   Output format: table, json, yaml (default "table")
```

For example:

```bash
chorister admin access --app myproduct
chorister admin access --app myproduct --output json
```

### chorister admin app create

Make an application.

Makes an application with its first domains. chorister then makes a namespace for each domain, called
\<application>-\<domain>. That is production. Links between the domains and everything else you add to the
ChoApplication later, with kubectl edit or kubectl apply.
--owners says who is responsible. It gives them no rights: see chorister admin member add.
Approvals count from people with the role org-admin.

```
chorister admin app create [name] [flags]

      --compliance string        Compliance profile: essential, standard, regulated (default "essential")
      --domains strings          Initial domain names
      --owners strings           Owner email addresses (required)
      --required-approvers int   Number of required promotion approvers (default 1)
```

For example:

```bash
chorister admin app create myproduct --owners admin@corp.com
chorister admin app create myproduct --owners admin@corp.com,lead@corp.com --compliance standard --domains payments,auth
```

### chorister admin app delete

Delete an application.

Deletes the application with everything in it: the namespaces of its domains, sandboxes,
memberships and requests for promotions. Rights go first, and the audit log has each. Before a database in
production goes, chorister makes a last backup. If it can't, for example because no place for backups is set up,
it refuses, and says how to give up the data by name. --dry-run shows what would go. Without --confirm nothing
is deleted.

```
chorister admin app delete <name> [flags]

      --confirm   Confirm deletion
      --dry-run   Show what would be deleted without making changes
```

For example:

```bash
chorister admin app delete myproduct --dry-run
chorister admin app delete myproduct --confirm
```

### chorister admin app get

Show application details.

Shows one application: its domains with their namespaces, its rules, and the conditions that say how it is.

```
chorister admin app get <name> [flags]

  -o, --output string   Output format: table, json, yaml (default "table")
```

For example:

```bash
chorister admin app get myproduct
chorister admin app get myproduct --output yaml
```

### chorister admin app list

List all applications.

Lists the applications that you may read, with their domains and how strict they are.

```
chorister admin app list [flags]

  -o, --output string   Output format: table, json, yaml (default "table")
```

For example:

```bash
chorister admin app list
chorister admin app list --output json
```

### chorister admin app set-policy

Change the rules of an application.

Changes rules of an application. What you don't name stays as it is. Rules that make production
less protected or easier to change wait until somebody else approves them, see chorister requests.

```
chorister admin app set-policy <name> [flags]

      --archive-retention string   Archive retention duration (e.g. 30d, 90d, 1y)
      --compliance string          Compliance profile: essential, standard, regulated
      --max-idle-days int          Remove a sandbox in which nobody changed anything for this many days
      --require-security-scan      Promote only images that were scanned and have no critical vulnerability
      --required-approvers int     Number of required promotion approvers
```

For example:

```bash
chorister admin app set-policy myproduct --compliance standard
chorister admin app set-policy myproduct --required-approvers 2 --require-security-scan
chorister admin app set-policy myproduct --max-idle-days 7 --archive-retention 90d
```

### chorister admin audit

Show who did what, from the audit log.

Shows who did what: promotions, approvals, links, people, domains that were isolated, things
that were deleted. The newest comes first. --action takes the exact name of an event, as the column ACTION shows
it.

The log is in Loki. --loki-url says where, or the environment variable CHORISTER_LOKI_URL. Without either, it is
the one that the ChoCluster runs, by default http://loki.cho-monitoring.svc:3100, which only resolves inside the
cluster. From outside, and when chorister was uninstalled and no ChoCluster says where Loki is:


```
  kubectl port-forward -n cho-monitoring svc/loki 3100:3100
  chorister admin audit --loki-url http://localhost:3100
```

```
chorister admin audit [flags]

      --action string     Only events with exactly this name, e.g. PromotionCompleted, MembershipGranted, DomainIsolated
      --actor string      Filter by actor email
      --domain string     Filter by domain name
      --limit int         Maximum number of audit entries to return, newest first (default 100)
      --loki-url string   Address of the Loki with the audit log, e.g. http://localhost:3100 (default: CHORISTER_LOKI_URL, or where the ChoCluster runs it)
  -o, --output string     Output format: table, json, yaml (default "table")
      --since string      Show events since (e.g. 24h, 7d) (default "24h")
```

For example:

```bash
chorister admin audit --since 24h
chorister admin audit --domain payments --actor alice@corp.com
chorister admin audit --action PromotionCompleted --since 7d
chorister admin audit verify
```

### chorister admin audit verify

Check that nobody changed or removed audit events.

Checks the audit log in Loki for events that were changed, removed, swapped or added by hand.

Each event has a number, a hash over its content and the hash of the event before it. The cluster keeps the number
and hash of the last event in ConfigMap cho-system/chorister-audit-head, so events cut off at the end show too.
Fails if anything is wrong.

Without --since, the log has to be there from event 1 on. If the oldest events are missing, Loki's retention may have
removed them, or somebody did. The output says how old the oldest event left is: compare that with the retention
period. The command fails, unless --accept-expired says that it was the retention. It accepts nothing else, and not if
the log is younger than a day, which Loki always keeps. With --since, the log begins in the middle, and the last
event from before that has to be there too, so that nobody can take out the first ones of the period.
Events that were written while the command ran are named, but not checked.

Someone who can change both Loki and that ConfigMap can write a new log that passes. To notice that, keep the last
event's number and hash, which this command prints, in a place they can't reach, and compare.

```
chorister admin audit verify [flags]

      --accept-expired    Accept that the oldest events are missing, because Loki's retention removed them
      --loki-url string   Address of the Loki with the audit log, e.g. http://localhost:3100 (default: CHORISTER_LOKI_URL, or where the ChoCluster runs it)
  -o, --output string     Output format: table, json, yaml (default "table")
      --since string      Check only events since (e.g. 30d, 1y) instead of the whole log
```

For example:

```bash
chorister admin audit verify
chorister admin audit verify --accept-expired
chorister admin audit verify --since 30d --output json
```

### chorister admin cluster requirements

Show what chorister uses and doesn't install itself, such as Cilium.

Shows what the controller saw the last time it looked, a few minutes ago at most. With
--output yaml also the commands that install or repair what is missing.

```
chorister admin cluster requirements [flags]

  -o, --output string   Output format: table, json, yaml (default "table")
```

For example:

```bash
chorister admin cluster requirements
chorister admin cluster requirements --output yaml
```

### chorister admin cluster status

Show how chorister is in this cluster.

Shows what chorister says about itself in the ChoCluster: whether what it needs is there,
whether the audit log and the monitoring run, and what is wrong.

```
chorister admin cluster status [flags]

  -o, --output string   Output format: table, json, yaml (default "table")
```

For example:

```bash
chorister admin cluster status
chorister admin cluster status --output json
```

### chorister admin compliance report

Full compliance report for an application.

Checks the cluster: Pod Security level and default-deny
policies of every domain namespace, encryption of the volumes in use, who reaches the
audit log, kube-bench result, Tetragon status and expiry of memberships.

The evidence says what was looked at. What could not be checked is Unknown,
never Pass.

```
chorister admin compliance report [flags]

      --app string      Application name (required)
  -o, --output string   Output format: table, json, yaml (default "table")
```

For example:

```bash
chorister admin compliance report --app myproduct
chorister admin compliance report --app myproduct --output json
```

### chorister admin compliance status

Compliance status summary for an application.

The short form of chorister admin compliance report: how many of its checks passed, failed or
couldn't be made.

```
chorister admin compliance status [flags]

      --app string      Application name (required)
  -o, --output string   Output format: table, json, yaml (default "table")
```

For example:

```bash
chorister admin compliance status --app myproduct
```

### chorister admin domain create

Add a domain to an application.

Adds a domain to an application. chorister makes its namespace, \<application>-\<domain>, and
closes it to all others. A domain can't get another name later. Who works in it you say with chorister admin
member add.

```
chorister admin domain create [name] [flags]

      --app string           Application name (required)
      --sensitivity string   Data sensitivity level: public, internal, confidential, restricted (default "internal")
```

For example:

```bash
chorister admin domain create payments --app myproduct
chorister admin domain create payments --app myproduct --sensitivity confidential
```

### chorister admin domain delete

Delete a domain from an application.

Takes the domain out of the application. chorister then deletes its namespace with everything in
it: programs, databases, queues, caches and storage. Before a database in production goes, chorister makes a
last backup, or refuses if it can't. --dry-run shows what would go. Without --confirm nothing is deleted.

```
chorister admin domain delete <name> [flags]

      --app string   Application name (required)
      --confirm      Confirm deletion
      --dry-run      Show what would be deleted without making changes
```

For example:

```bash
chorister admin domain delete payments --app myproduct --dry-run
chorister admin domain delete payments --app myproduct --confirm
```

### chorister admin domain get

Show domain details.

Shows one domain in production: its namespace, how sensitive its data is, whether it is
isolated, and what runs in it.

```
chorister admin domain get <name> [flags]

      --app string      Application name (required)
  -o, --output string   Output format: table, json, yaml (default "table")
```

For example:

```bash
chorister admin domain get payments --app myproduct
chorister admin domain get payments --app myproduct --output yaml
```

### chorister admin domain list

List domains across applications.

Lists the domains of one application or of all, with their namespaces, how sensitive their data
is, and whether one is isolated.

```
chorister admin domain list [flags]

      --app string      Filter by application name
  -o, --output string   Output format: table, json, yaml (default "table")
```

For example:

```bash
chorister admin domain list
chorister admin domain list --app myproduct
chorister admin domain list --output json
```

### chorister admin domain set-sensitivity

Say how sensitive the data of a domain is.

Says how sensitive the data of a domain is. From least to most: public, internal, confidential, restricted.
From confidential on, disks have to be encrypted. In a restricted domain, access also has to end some day, nothing
comes in from the internet, and other domains only get HTTP through.
A lower level than before waits until somebody else approves it. The application sets the lowest one that is
possible: public if its compliance is essential, internal if it is standard, confidential if it is regulated.

```
chorister admin domain set-sensitivity <domain-name> [flags]

      --app string     Application name (required)
      --level string   Sensitivity level: public, internal, confidential, restricted (required)
```

For example:

```bash
chorister admin domain set-sensitivity payments --app myproduct --level confidential
chorister admin domain set-sensitivity hr --app myproduct --level restricted
```

### chorister admin evidence collect

Collect the evidence about an application in one dated bundle.

Writes a bundle for somebody who has no access to the cluster: who can reach what, the network
policies, promotions with who approved them, memberships, image scans, compliance checks and the audit log of the
period. SUMMARY.html says in words what is in there. It starts with what is wrong and what could not be checked, and it
opens in any browser, without a network. SUMMARY.md is the same as plain text.
manifest.json has a checksum of every file. The command prints the checksum of the manifest: give it to the auditor in
another way than the bundle.

--since is about the audit log only. Everything else is as it is now.

What can't be read is named in the summary and in the manifest, with the reason. The bundle is written all the
same, and the command fails, unless --allow-partial says that this is fine. A finding is not a failure of this
command.

The bundle holds personal data: who asked, who approved, who has access. The audit log in it is that of the
whole cluster, also with the events of other applications, because its chain can't be checked otherwise. Secrets
are never read, and \*\*\* stands in the place of other values that may be secret, such as environment variables.

For an application that was deleted, the bundle is made from the audit log alone: who deleted it, what happened, who
approved changes and who had access. Nothing else can be shown any more, and the bundle says so. The period has to
begin before the deletion. If somebody took the application away past chorister, the bundle says between which times;
chorister notices that itself within a minute, as long as it runs. If there is a new application with the same name,
--deletion with the number of the event ApplicationDeleted or ApplicationGone collects the old one. The summary of the
new one has that number.

--sign-key signs the manifest with an Ed25519 key, so that an auditor who has the public key can tell who made
it.

This also works after "chorister uninstall", as long as nobody deletes the namespaces with the audit log and its
end. Nothing in the cluster says then where Loki is, so give --loki-url.

The audit log is read from Loki. See "chorister admin audit" for how to say where that is.

```
chorister admin evidence collect [flags]

      --allow-partial     Don't fail if something could not be collected
      --app string        Application name (required)
      --deletion uint     Number of the event ApplicationDeleted or ApplicationGone of an application with this name, to collect what the audit log has about it
      --loki-url string   Address of the Loki with the audit log, e.g. http://localhost:3100 (default: CHORISTER_LOKI_URL, or where the ChoCluster runs it)
  -o, --output string     New file (.tar.gz) or directory (default evidence-APP-TIME.tar.gz)
      --sign-key string   File with an Ed25519 private key (PEM) to sign the bundle with
      --since string      How far back the audit log goes (e.g. 90d, 1y) (default "90d")
```

For example:

```bash
chorister admin evidence collect --app myproduct
chorister admin evidence collect --app myproduct --since 1y --output audit-2026.tar.gz
```

### chorister admin evidence verify

Check a bundle without the cluster and without trusting who sent it.

Checks a bundle that "chorister admin evidence collect" made, an archive or a directory. It asks
nobody: no cluster, no network. It fails if a file was changed, added, removed or swapped, if the summary says
something else than the other files, or if the audit log has a gap or a changed event.

Everybody who can write files can make a bundle that fits together. To know that this is the one that was collected,
ask whoever collected it for the digest that the command printed, or for their public key, in another way than
the one the bundle came, and give it here. Without either the result is "Unverified" and the command fails, unless
--allow-unknown-origin says that you only want to know whether the files fit together. The output says what was
shown and what was not.

It also fails if the bundle says that something could not be collected, unless --allow-partial accepts that.
A bundle about an application that was deleted has only the audit log. It passes if that log shows the deletion. If
the log also has a newer application with the same name, it fails without --allow-partial.
With --accept-expired it accepts that the oldest events are missing because of Loki's retention.

```
chorister admin evidence verify BUNDLE [flags]

      --accept-expired         Accept that the oldest events are missing, because Loki's retention removed them
      --allow-partial          Accept that something could not be collected
      --allow-unknown-origin   Only check that the files fit together. Anybody may have made the bundle
      --digest string          The digest that collect printed
      --public-key string      File with the Ed25519 public key (PEM) of whoever signed the bundle
```

For example:

```bash
chorister admin evidence verify myproduct.tar.gz --digest sha256:5c4c...
chorister admin evidence verify myproduct.tar.gz --public-key collector.pub
```

### chorister admin export-config

Write an application and its people into files.

Writes the ChoApplication and its memberships into YAML files. Approvals aren't in them: in
another cluster somebody has to approve again what opens. What runs in a domain is written by chorister export.

```
chorister admin export-config [flags]

      --app string          Application name (required)
      --output-dir string   Directory to write exported YAML files (default "./backup")
```

For example:

```bash
chorister admin export-config --app myproduct
chorister admin export-config --app myproduct --output-dir ./backup/2026-04-15
```

### chorister admin finops budget

How much of its budget a domain has used.

Shows how much of its budget each domain has used up with its sandboxes, by estimate. The budget is
policy.sandbox.defaultBudgetPerDomain of the application. Over it, chorister makes no new sandbox there.

```
chorister admin finops budget [flags]

      --app string      Application name (required)
  -o, --output string   Output format: table, json, yaml (default "table")
```

For example:

```bash
chorister admin finops budget --app myproduct
chorister admin finops budget --app myproduct --output json
```

### chorister admin finops report

Cost breakdown by domain and sandbox.

Shows what each sandbox costs in a month, by estimate, and which ones nobody uses.

```
chorister admin finops report [flags]

      --app string      Application name (required)
  -o, --output string   Output format: table, json, yaml (default "table")
```

For example:

```bash
chorister admin finops report --app myproduct
chorister admin finops report --app myproduct --output json
```

### chorister admin isolate

Cut a domain off from everything outside it and freeze its promotions.

Closes the network of a domain in both directions: other domains, links, internet ingress, egress
and DNS. Connections that are already open are cut too. Promotions to the domain are refused. Use it
during an incident.

It works by the annotation chorister.dev/isolate-\<domain>=true on the ChoApplication. The controller
closes the network at once, also while the audit log is down. This command waits until it has. If nothing is
closed after 15 seconds, it says so and how to close it by hand, and goes on trying.

What stays possible: traffic between the pods of the domain, and traffic from the node a pod runs on to
the pod (Kubernetes checks the health of pods that way). Nothing is deleted.
Programs go on running, but a database stops within about 30 seconds, because it can't reach Kubernetes any more. It
comes back with its data. Sandboxes of the domain have namespaces of their own and are not affected.

```
chorister admin isolate [flags]

      --app string         Application name
      --domain string      Domain name to isolate
      --timeout duration   How long to wait until the network is closed (default 30s)
```

For example:

```bash
chorister admin isolate --domain payments --app myproduct
```

### chorister admin member add

Give somebody a role in a domain.

Gives somebody a role in one domain.

```
  developer      works in their own sandboxes, sees production, asks for promotions
  viewer         sees, and can't ask for promotions
  domain-admin   like a developer, and approves if the application counts this role
  org-admin      the same, and if the application counts this role, it approves in all of its domains
```

--identity is the name that Kubernetes knows somebody by: they see it with kubectl auth whoami.
In restricted domains and regulated applications, --expires-at has to say when the access ends.
Whoever shall approve a change needs the role before somebody makes that change.

```
chorister admin member add [flags]

      --app string          Application name (required)
      --domain string       Domain name (required)
      --expires-at string   Expiry date in RFC3339 format (required for restricted/regulated)
      --identity string     User identity / email (required)
      --role string         Role: org-admin, domain-admin, developer, viewer (required)
      --source string       Source: manual or oidc-group (default "manual")
```

For example:

```bash
chorister admin member add --app myproduct --domain payments --identity alice@corp.com --role developer
chorister admin member add --app myproduct --domain hr --identity bob@corp.com --role viewer --expires-at 2026-12-31T00:00:00Z
```

### chorister admin member audit

Find access that expired, soon expires or never ends.

Scans all memberships in the application and flags those that expired or expire
within 30 days, and those without an expiry in restricted domains and regulated applications. Whether somebody
still uses their access is not looked at.

```
chorister admin member audit [flags]

      --app string      Application name (required)
  -o, --output string   Output format: table, json, yaml (default "table")
```

For example:

```bash
chorister admin member audit --app myproduct
chorister admin member audit --app myproduct --output json
```

### chorister admin member list

List who has access.

Lists who has which role in which domain, and until when. What has ended is left out, unless you
add --include-expired.

```
chorister admin member list [flags]

      --app string        Filter by application name
      --domain string     Filter by domain name
      --include-expired   Include expired memberships
  -o, --output string     Output format: table, json, yaml (default "table")
      --role string       Filter by role
```

For example:

```bash
chorister admin member list --app myproduct
chorister admin member list --app myproduct --domain payments --role developer
chorister admin member list --app myproduct --include-expired
```

### chorister admin member remove

Take away somebody's access to a domain.

Takes away somebody's access to one domain, at once. Do it for each domain that they are in:
chorister admin member list. Their sandboxes stay: chorister sandbox destroy. Without --confirm it only shows
the membership.

```
chorister admin member remove [flags]

      --app string        Application name (required)
      --confirm           Confirm removal
      --domain string     Domain name (required)
      --identity string   Identity to remove (required)
```

For example:

```bash
chorister admin member remove --app myproduct --domain payments --identity alice@corp.com
chorister admin member remove --app myproduct --domain payments --identity alice@corp.com --confirm
```

### chorister admin quotas

How much each domain has asked for, and may have.

Shows how much CPU, memory, storage and how many pods each domain has asked for in production,
next to the most that it may have.

```
chorister admin quotas [flags]

      --app string      Application name (required)
      --domain string   Filter to a specific domain
  -o, --output string   Output format: table, json, yaml (default "table")
```

For example:

```bash
chorister admin quotas --app myproduct
chorister admin quotas --app myproduct --domain payments
```

### chorister admin resource delete

Delete an archived resource.

Deletes what a promotion took out of production, with its data, once its time is over (Deletable).
This takes the rights of a platform admin, who may delete in that namespace. A role in a domain,
org-admin included, only lets its holder look at production.

```
chorister admin resource delete [flags]

      --archived string    Name of the archived resource to delete
      --namespace string   Namespace containing the resource
      --type string        Resource type: database, queue, cache or storage (default "database")
```

For example:

```bash
chorister admin resource delete --archived ledger --namespace myproduct-payments
chorister admin resource delete --archived jobs --type queue --namespace myproduct-payments
```

### chorister admin resource list

List all resources in a domain.

Lists what a domain has in production: programs, databases, queues, caches, storage. With
--archived only what a promotion took out. Its data stays for at least 30 days, and comes back if a promotion
has it again.

```
chorister admin resource list [flags]

      --app string      Application name (required)
      --archived        Only show resources in Archived/Deletable lifecycle state
      --domain string   Domain name (required)
  -o, --output string   Output format: table, json, yaml (default "table")
      --type string     Filter by resource type: database, compute, queue, cache, storage
```

For example:

```bash
chorister admin resource list --app myproduct --domain payments
chorister admin resource list --app myproduct --domain payments --archived
```

### chorister admin scan

Ask for a vulnerability scan now.

Asks the controller to scan the images that run in production, without waiting for the daily scan,
by an annotation on the application. The scan starts within a minute, or after the one that is running.
See the result with chorister admin vulnerabilities list.

```
chorister admin scan [flags]

      --app string      Application name (required)
      --domain string   Scan specific domain only
```

For example:

```bash
chorister admin scan --app myproduct
chorister admin scan --app myproduct --domain payments
```

### chorister admin unisolate

Restore a previously isolated domain.

Removes the chorister.dev/isolate-\<domain> annotation. As soon as the audit log has recorded that,
the controller opens the paths that are declared and carries out promotions again. While the log is down the
network stays closed and promotions wait.

```
chorister admin unisolate [flags]

      --app string      Application name
      --domain string   Domain name to restore
```

For example:

```bash
chorister admin unisolate --domain payments --app myproduct
```

### chorister admin upgrade

Record controller revisions for an upgrade (doesn't deploy one).

Records which controller revision is the canary and which the stable one. It doesn't deploy a
controller yet: start the canary yourself, with its revision, before you use --promote.
From then on only a controller of the stable revision looks after namespaces without a revision label.

--revision sets the chorister.dev/canary-revision annotation on ChoCluster. Nothing acts on it yet.
--promote updates spec.controllerRevision and clears the canary annotation.
--rollback removes the canary annotation without changing the stable revision.

```
chorister admin upgrade [flags]

      --promote string    Promote a canary revision to stable
      --revision string   Record a controller revision as canary
      --rollback string   Forget the canary revision
```

For example:

```bash
chorister admin upgrade --revision v1.3.0
chorister admin upgrade --promote v1.3.0
chorister admin upgrade --rollback v1.3.0
```

### chorister admin vulnerabilities get

Show vulnerability report details for a domain.

Shows each hole that the last scan of a domain found: the image, the package, how bad it is, and
which version repairs it.

```
chorister admin vulnerabilities get <domain> [flags]

      --app string      Application name (required)
  -o, --output string   Output format: table, json, yaml (default "table")
```

For example:

```bash
chorister admin vulnerabilities get payments --app myproduct
chorister admin vulnerabilities get payments --app myproduct --output json
```

### chorister admin vulnerabilities list

List vulnerability reports across domains.

Lists for each domain how many critical and high holes the last scan found, and when that was.

```
chorister admin vulnerabilities list [flags]

      --app string        Filter by application name
      --domain string     Filter by domain name
  -o, --output string     Output format: table, json, yaml (default "table")
      --severity string   Minimum severity: critical, high, all
```

For example:

```bash
chorister admin vulnerabilities list --app myproduct
chorister admin vulnerabilities list --app myproduct --severity critical
```

### chorister apply

Put a file into your sandbox (never into production).

Reads a file with programs, databases and so on, and puts them into your sandbox. The file
doesn't have to say to which application and domain they belong. For production, ask with chorister promote.

If one part of the file is refused, nothing of it is applied. That includes a field that doesn't exist, such as
a misspelt one. What the sandbox has and the file doesn't stays there.

```
chorister apply [flags]

      --app string       Application name (auto-detected if only one exists)
  -d, --domain string    Target domain
  -f, --file string      YAML file to apply
  -s, --sandbox string   Target sandbox name
```

For example:

```bash
chorister apply --domain payments --sandbox alice --file infra.yaml
chorister apply -d payments -s alice -f infra.yaml
```

### chorister approve

Approve a promotion, or what an application wants to open.

Records your approval on a pending request, see chorister requests. When the required number of
approvals is reached, the controller begins executing the promotion, or opens what the request says.

Whoever changed an application since the last approval can't approve what it opens.

Without --confirm it only shows what you would approve: the resources and images that the sandbox held when the
promotion was requested. If the sandbox changes after that, the promotion fails and has to be requested again.

You need an active membership in the domain with one of the roles that the application's promotion policy counts.

```
chorister approve [request] [flags]

      --confirm            Confirm the approval
      --namespace string   Namespace of the request (found by itself if not given)
```

For example:

```bash
chorister approve myproduct-payments-abc123
chorister approve myproduct-payments-abc123 --confirm
chorister approve myproduct-opens-68c6550855 --confirm
```

### chorister diff

Compare your sandbox with production.

Shows what a promotion of this sandbox would add to production, change and remove. It changes nothing.

```
chorister diff [flags]

      --app string       Application name
  -d, --domain string    Target domain
  -o, --output string    Output format: table, json, yaml (default "table")
  -s, --sandbox string   Source sandbox name
```

For example:

```bash
chorister diff --domain payments --sandbox alice
chorister diff --domain payments --sandbox alice --output json
```

### chorister events

Show what Kubernetes and chorister said about a domain lately.

Lists events of Kubernetes about what chorister runs, such as an image that can't be found. Look
here if a program doesn't start. Kubernetes forgets them after an hour or so. For who did what, see chorister
admin audit.

```
chorister events [flags]

      --app string       Application name
      --domain string    Filter by domain
      --limit int        Maximum number of events to show (default 100)
  -o, --output string    Output format: table, json, yaml (default "table")
      --sandbox string   Filter by sandbox
      --since string     Show events since duration (e.g. 1h, 24h) (default "1h")
```

For example:

```bash
chorister events
chorister events --domain payments --since 24h
chorister events --sandbox alice
```

### chorister export

Write what a domain has in production into a file.

Writes what a domain has in production into one YAML file: programs, databases, queues, caches, storage and
ways out. Only what was declared, not the data in it.

```
chorister export [flags]

      --app string      Application name
  -d, --domain string   Target domain
  -o, --output string   Output directory (default "./export")
```

For example:

```bash
chorister export --domain payments
chorister export --domain payments --app myproduct --output ./gitops/payments
```

### chorister get

Look at one thing: a program, a database, a sandbox, a promotion.

Shows what was declared for one thing, and how it is.

Resource types: compute, database, queue, cache, storage, network, sandbox, promotion

Components need a namespace: use --namespace, or --app and --domain for production if you may read applications.
A sandbox and a promotion are found by their name. How a promotion is and why comes last, on standard error.
The table leaves out some details, and what looks like a secret. It shows the values of ordinary variables, so a key
belongs into a Secret. With --output yaml or json you get all of it.

```
chorister get <type> <name> [flags]

      --app string         Application name (used with --domain to resolve namespace)
      --domain string      Domain name (used with --app to resolve namespace)
      --namespace string   Kubernetes namespace (alternative to --app + --domain)
  -o, --output string      Output format: table, json, yaml (default "table")
```

For example:

```bash
chorister get database ledger --domain payments --app myproduct
chorister get compute api --domain payments --app myproduct --output yaml
chorister get compute api --namespace myproduct-payments-sandbox-alice
chorister get sandbox alice
chorister get promotion myproduct-payments-abc123
```

### chorister login

Log in with the identity provider of your company.

Logs you in with the identity provider of your company (OIDC), if your cluster trusts it. It
shows an address and a code: open the address in a browser and type the code there. Then it writes the login
into your kubeconfig, so that kubectl and chorister use it. You don't need this if kubectl works for you
already. Whoever runs the cluster knows the address of the provider and the client ID. They can also be in the
environment variables CHORISTER_OIDC_ISSUER and CHORISTER_OIDC_CLIENT_ID.

```
chorister login [flags]

      --client-id string   OIDC client ID
      --issuer string      OIDC issuer URL
```

For example:

```bash
chorister login --issuer https://idp.example.com --client-id chorister-cli
```

### chorister logs

Show the logs of a program in your sandbox.

Resolves the sandbox namespace from --domain and --sandbox, then streams logs from the pod of the
component: a ChoCompute, ChoQueue or ChoCache. The pods of a database belong to StackGres, so ask
kubectl for their logs.

Omit the component argument to list available components in the sandbox.
Always targets a sandbox — use kubectl for production log access.

```
chorister logs [component] [flags]

      --app string         Application name
      --container string   Container name
  -d, --domain string      Target domain
  -f, --follow             Follow log output
      --previous           Show logs from previous container instance
  -s, --sandbox string     Target sandbox name
      --tail int           Number of recent log lines to show (default 100)
```

For example:

```bash
# List available components in a sandbox
chorister logs --domain payments --sandbox alice

# Stream logs from the api component
chorister logs api --domain payments --sandbox alice --follow

# Show last 50 lines
chorister logs api --domain payments --sandbox alice --tail 50
```

### chorister promote

Ask to bring your sandbox into production.

Asks to make production what the sandbox is. What production has and the sandbox
doesn't is removed or archived. promote shows that first, and nothing happens before somebody approves.
Somebody else has to approve: not you, and nobody who changed the sandbox. chorister requests shows for whom it waits.
If the application asks for it, the images are scanned first.

```
chorister promote [flags]

      --app string       Application name
  -d, --domain string    Target domain
  -s, --sandbox string   Source sandbox name
```

For example:

```bash
chorister promote --domain payments --sandbox alice
chorister promote --domain payments --sandbox alice --app myproduct
```

### chorister reject

Reject a promotion, or what an application wants to open.

Permanently rejects a pending request and records who did it.
You need an active membership in a role that counts, as for an approval, or be the
requester withdrawing your own request. The sandbox remains intact; a new
promotion request must be created to try again. What an application wants to open stays closed
until it wants something else, or somebody deletes the request.

```
chorister reject [request] [flags]

      --namespace string   Namespace of the request (found by itself if not given)
```

For example:

```bash
chorister reject myproduct-payments-abc123
```

### chorister requests

List promotion requests, and what applications want to open.

Lists ChoPromotionRequests with their current phase, approval count, and age, and then what applications want
to open in production, with who has to approve it. Supports filtering by application, domain, and status.

InForce means that all of what the request opened is approved and still declared, PartlyInForce that somebody took a
part of it back since, and Closed that nothing of it holds any more. A link to another application is open only while
that one declares it too: chorister admin access shows what is open.

A change that isn't in the audit log yet has no request. It stands below the tables, with the reason.

```
chorister requests [flags]

      --app string         Filter by application name
      --domain string      Filter by domain name
      --namespace string   Look only in this namespace (if not given, in all that you may read)
  -o, --output string      Output format: table, json, yaml (default "table")
      --status string      Filter by status: pending, approved, executing, completed, rejected, failed, replaced, inforce, partlyinforce, closed, all
```

For example:

```bash
chorister requests
chorister requests --status pending
chorister requests --domain payments --app myproduct
```

### chorister sandbox create

Make a sandbox for somebody.

Makes an empty sandbox in a domain for one person. This takes an administrator. Name the person
with --owner: only the owner, with a membership in the domain, can work in it.

```
chorister sandbox create [flags]

      --app string      Application name
  -d, --domain string   Target domain
  -n, --name string     Sandbox name
      --owner string    Who works in it, by the name that Kubernetes knows them by (required)
```

For example:

```bash
chorister sandbox create --domain payments --name alice --owner alice@corp.com
chorister sandbox create --domain payments --name feature-x --owner alice@corp.com --app myproduct
```

### chorister sandbox destroy

Delete a sandbox with everything in it.

Deletes a sandbox with everything in it, also its databases, at once and for good. Nothing is
archived and there is no backup. This takes an administrator. Production isn't touched.

```
chorister sandbox destroy [flags]

      --app string      Application name
  -d, --domain string   Target domain
  -n, --name string     Sandbox name
```

For example:

```bash
chorister sandbox destroy --domain payments --name alice
chorister sandbox destroy --domain payments --name alice --app myproduct
```

### chorister sandbox list

List sandboxes.

Lists all sandboxes with owner, domain, age, when somebody last changed something in them,
estimated cost, and whether they are removed soon because nobody uses them.
Filter by domain or application. Members see their own.

```
chorister sandbox list [flags]

      --app string      Filter by application name
  -d, --domain string   Filter by domain
  -o, --output string   Output format: table, json, yaml (default "table")
```

For example:

```bash
chorister sandbox list
chorister sandbox list --domain payments
chorister sandbox list --app myproduct --output json
```

### chorister sandbox status

Show how a sandbox is.

Shows owner, age, estimated cost, when somebody last changed something in it,
when it is removed if nobody uses it, resource breakdown, and conditions for a specific sandbox.

```
chorister sandbox status [flags]

      --app string      Application name
  -d, --domain string   Target domain
  -n, --name string     Sandbox name
  -o, --output string   Output format: table, json, yaml (default "table")
```

For example:

```bash
chorister sandbox status --domain payments --name alice
chorister sandbox status --domain payments --name alice --app myproduct --output json
```

### chorister serve

Show applications, requests and changes in your browser.

Hosts the chorister web dashboard on a loopback address.

The dashboard acts with your kubeconfig credentials: anyone who can reach the port can approve promotions as you.
It therefore refuses to listen on anything but a loopback address.

```
chorister serve [flags]

      --addr string   Loopback address to listen on (default "127.0.0.1:8080")
```

For example:

```bash
chorister serve
chorister serve --addr 127.0.0.1:9000
```

### chorister setup

Install or update chorister in the cluster.

Installs everything that belongs to chorister: its kinds, rights, admission rules, webhooks and
the controller in the namespace cho-system. All of it but the image of the controller is in this
program. Then it creates the ChoCluster "default" if there is none, with the DNS servers and the
domain that this cluster uses, and waits until the controller runs and the audit log takes events.

It first looks whether you have the rights and whether the cluster has what chorister needs, such as
Cilium and Kubernetes 1.33 or later,
and changes nothing if not. It doesn't install those things itself, but prints how to.

Running it again changes nothing. A newer version updates what is there. It doesn't change what
people configured: a ChoCluster that exists, and of the controller's Deployment the image, the
number of replicas, and the arguments, environment and resources that somebody else set.

```
chorister setup [flags]

      --dry-run        Do the same checks and print what would change
      --force          Put the controller's Deployment back to what chorister ships, except for the image
      --image string   Image of the controller. Default: the one that is in the cluster
```

For example:

```bash
chorister setup --image registry.example.com/chorister:v0.1.0
chorister setup --dry-run --image registry.example.com/chorister:v0.1.0
chorister setup    # again, with the image that is there
```

### chorister status

Show how the domains are.

Without a domain, lists the domains of an application: how each is, how much runs in it, and
whether it is isolated. With one, shows whether each part of it in production is ready, and its sandboxes.

```
chorister status [domain] [flags]

      --app string      Application name
  -o, --output string   Output format: table, json, yaml (default "table")
```

For example:

```bash
# Show all domains for a single-app cluster
chorister status

# Show all domains for a specific application
chorister status --app myproduct

# Show detailed status for the payments domain
chorister status payments --app myproduct
```

### chorister uninstall

Take chorister out of the cluster.

Deletes what "chorister setup" installed, and the ChoCluster. Without --confirm it only shows what
that would be.

It refuses while there is an application, a sandbox or anything else declared, because that would go
with the kinds of chorister. It lists what is there; delete it first.

The namespaces of chorister and of its monitoring stay, because the audit log is there and somebody
may have to show it later. The metrics stay with it.
"chorister admin evidence collect" works without chorister, but then has only what the
audit log says. This command prints how to use it, and how to delete the namespaces.

```
chorister uninstall [flags]

      --confirm   Really delete it
```

For example:

```bash
chorister uninstall
chorister uninstall --confirm
```

### chorister version

Print build information.

Says which version of this program you have, and from which commit it was built. Name both when
you report a problem.

```
chorister version
```

For example:

```bash
chorister version
```

### chorister wait

Wait until something is ready, approved or completed.

Blocks until a chorister resource reaches the specified condition, then exits 0.
Exits 1 if the timeout is reached before the condition is met, and says how things are. Exits 1 at once
if waiting can't help: you may not read the resource, there is no such sandbox (both after 20 seconds
for a sandbox, as it may be new), or the promotion ended in another way.

Conditions: Ready, Completed, Approved, Failed
Resource types: compute, database, queue, cache, storage, network, sandbox, promotion

You may wait for a sandbox if you own it and your membership works, or if you may read all of them.

```
chorister wait [flags]

      --for string         Condition to wait for (e.g. Ready, Completed, Approved, Failed)
      --name string        Resource name
      --namespace string   Namespace of the resource. A sandbox and a promotion are where their application is: cho-system if not given
      --timeout string     Maximum wait duration (default "5m")
      --type string        Resource type (compute, database, queue, cache, storage, network, sandbox, promotion)
```

For example:

```bash
chorister wait --for Ready --type sandbox --name alice
chorister wait --for Ready --type database --name ledger --namespace myproduct-payments-sandbox-alice
chorister wait --for Approved --type promotion --name myproduct-payments-abc123 --timeout 10m
chorister wait --for Completed --type promotion --name myproduct-payments-abc123
```
