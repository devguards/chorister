# Implementation Status

For people who work on chorister: what works, down to the last field, and what was tried on a cluster. To use it, begin with [the documentation](docs/README.md).

> Last updated: **2026-12-25**. This is the single living status document. It
> replaces `GAP_ANALYSIS_REPORT.md` and `ACTION_PLAN.md`, both of which went
> stale within days of being written. Rule for this file: **every claim below
> must be verifiable in the code at the commit that last touched this file.**
> When behavior changes, update this file in the same commit.

## What works end-to-end

Given a cluster with the chorister CRDs installed, the controller running, and
the component stack (Cilium, StackGres, Gateway API) pre-installed by other
means:

- **Namespace ownership**: every namespace chorister makes carries the annotation
  `chorister.dev/owner` with the one application or sandbox it belongs to. A second
  object that arrives at the same name (an application of the same name in another
  namespace, `a-b` + `c` against `a` + `b-c`, a sandbox against a domain) is refused
  at admission and by the controller with Ready=False, reason `NamespaceRefused`, and
  so are names starting with `kube-` and namespaces without that annotation: labels
  don't count, and chorister never takes over a namespace that is already there.
  If somebody takes the annotation off the namespace of a domain (with the rules off, or past them), chorister puts it back within seconds, with
  `MadeByChoristerChanged` in the audit log. It does so only for the very namespace, by its UID, that had it when chorister looked last. Its seal in
  `status.namespaceSeals` shows that. If the annotation names somebody else, or there is no such seal, chorister leaves it: then it looks at nothing in there, and
  changes and calls gone nothing either. Ready and the evidence say so, since when, and the command that puts it back. The conditions about production are
  Unknown (`NotChecked`) meanwhile. `NamespaceSeenAgain` in the log says from when to when that was. A domain that left the application doesn't get the annotation
  back, as chorister would delete the namespace next: it stays, with all that is in it, and `NamespaceRefused` says so (`left`).
  If somebody deletes a namespace of chorister and at once makes another with its name, chorister writes nothing into that one: before each write into
  the namespace of a domain or a sandbox it asks the API server whose that is now, and for what a component needs, whether the component is still there. After it made something it asks again,
  and takes that back if somebody made the other namespace in between. If the API server refuses that too, chorister's own log names what is left (`Could not take back`).
  Promotions and memberships also act only in namespaces of their own application.
  A promotion for another one ends as Failed; a membership loses the access it had
  and shows Ready=False, reason `NamespaceRefused`. Each refusal is one audit event.
- **One name, one application**: the webhook refuses a second application of a name that is there in
  another namespace, and says where that is. `NamespaceRefused` is for one that came past it. Commands with `--app`,
  `approve` and `reject` find the application in whatever namespace it is. A member may not list applications, so the
  namespace of their domain says it; `requests` without `--domain`, and `approve` and `reject` for an opening, need
  `--namespace` from a member if that isn't `cho-system`. If a member gets an empty list without it, the command says that it looked only
  there. A name can move to another namespace when the first
  application is gone. The evidence then says that there was one before, in which namespace, and until when.
- **ChoApplication** → per-domain namespaces with PSA labels, default-deny
  NetworkPolicy, free traffic inside a domain, allow-policies compiled from the
  `consumes`/`supplies` dependency graph (with cycle detection). They open the
  declared port on the pods of the declared services only; a `consumes` the
  supplier doesn't match stays closed and sets `Valid` to False. Removing a
  declaration removes its policies and namespace. `Ready` is False
  when a reconcile fails or the spec has problems.
  Connections that are open when their path closes are cut as well, in both directions and
  also behind the proxy of a restricted domain. Measured with Cilium 1.18.4: under a second.
  Another network plugin may keep them; Kubernetes doesn't promise either.
- **The data of another domain** → a domain can supply its ChoDatabase, ChoCache or ChoQueue by name in
  `supplies.services`, like an API. The consumer names it too, with the port of that kind: 5432 (through the pooler), 6379 or 4222.
  A `consumes` with another port than what is in production has is refused. If only a sandbox has it so far there is a warning, because that can be anybody's
  experiment. The name of a compute that isn't there is refused, in `consumes` and in a link, once production of the domain has computes; until then it's a warning too. For the port of a link there is a warning, because the other
  application may be about to change. It says what is there, and on which port, only if that application names this one as a consumer. What came later than the declaration is named in the request, so that nobody approves in vain.
  `supplies.port` is only for the computes, so a domain can supply an API and its database. If a compute there has another port, `Valid` says
  so, before anybody uses it. Whoever saves such a port hears it at once, also for a compute in a sandbox, and for a port next to data alone. A link between applications
  gets what is supplied on its port. No other port of them can be opened, such as PostgreSQL past its pooler (5433) or
  what the servers of a queue use between them. The way closes when the thing is archived, deleted or renamed, and
  `Valid` or `LinksReady` of the consumer's application says so. What a restricted domain holds stays closed. The access matrix shows the way
  with the kind and name.
  **The login:** chorister makes a PostgreSQL user for each consumer, called `<application>.<domain>`, in production only. Its Secret
  `<domain>--from--<namespace of the database>--<database>-credentials` is in the consumer's namespace, with the same keys as the owner's, and a
  ChoCompute names it in `env`. In a sandbox it isn't there, so a compute that needs it doesn't start there; it can be promoted.
  The user reads everything that the owner's programs made and will make, and nothing more: no temporary tables and no large objects, in no
  database of that PostgreSQL. A test runs the SQL in a real PostgreSQL 16.16 and tries each of these as the consumer
  (`go test -tags docker -run ImageLogins ./internal/controller`, not in CI). It writes only if the supplier says so:

  ```yaml
  supplies:
    services: [main]
    port: 8080
    databases: [{name: main, access: write}]   # rows, not tables; for all consumers of this database
  ```

  Writing begins when the audit log has it. It ends within about a minute after the supplier takes it away, also in open connections and while the audit
  log is away; the condition and `status.consumers` say `write` until the log has the change.

  The way opens when PostgreSQL has the user, which takes about a minute. Until then `DataLinks` and `LinksReady` say that it is closed. It is
  so for a restored database too: that knows the logins of the time of its backup, also ended ones, until chorister's script has run there.
  When the way closes on either side, the Secret goes at once, and within about a minute StackGres ends the open
  connections and drops the user. The condition `DataLinks` of the consumer's application names the Secret and what it allows, or says that it
  isn't ready; the access matrix has the user; `status.consumers` of the ChoDatabase lists them. The audit log has `DatabaseLoginMade`,
  `DatabaseLoginChanged` and `DatabaseLoginGone`, with the promotion that put the database there and who asked for it.
  `DatabaseLoginGone` has as `droppedAt` when chorister saw that PostgreSQL has dropped the user, or that neither the SGCluster of an archived database nor a pod of it is there any more; it looks every ten seconds.
  The event itself comes later if the audit log is away.
  A new password works as for the owner's login: write `<domain>/<database>/<user>` into the annotation of the supplier's application.
  A program can change the password of its own user in SQL (`ALTER ROLE ... PASSWORD`). PostgreSQL lets every user do that, and has no right for it
  that chorister could take away. Then the Secret doesn't open the database any more, for no program of that domain, and chorister doesn't
  notice: `works` stays true. Ask for a new password as above, that puts it right. When the way closes, such a user goes like any other.
  When the supplier's domain or whole application goes, the Secret goes too. `DatabaseLoginGone` then doesn't name the promotion, and an application ends
  in the log (`ApplicationDeleted`) only after the last of them.
  Tried on a cluster on 2026-12-25: reading, no writing, no tables, writing after `access: write`, a new password, the end of the link, deleting the
  application, and the same password in another domain, which gets no connection. A second run that day
  had a consumer from another application too: both logins worked, making large objects with `lo_create` and temporary tables was refused, and when the
  supplier's application was deleted, the consumer's Secret was gone after 5 seconds and both `DatabaseLoginGone` came before `ApplicationDeleted`.
  A database that was archived and came back had only the logins of the ways that were open by then. Restored from a backup in which another
  domain had a login that ended later, PostgreSQL took that old login again for about 5 seconds, until chorister's script took it out. With the way
  opened at once, a program of a domain that had one got in with the old password. Since it opens after the script (tried again, same backup), it didn't.
  Inside the domain of the database everything is open, so its own programs could use the old login for that time. In a third run, on a very busy
  machine, that was 53 seconds: a program in the domain got in with two old logins all that time, and programs of another domain and of another application, which
  tried the same two about nine times a second, never did. Nor did they when the database came back from the archive.
  The other cases, tried on the same day. "Cut" means that the connection gets no more answers; PostgreSQL ends it later, when the user goes:

  | What was done | What a program with an open connection noticed |
  |---|---|
  | A program loses its name, audit log away | cut after 2 seconds. Named again, it waits until the log is back; then the same connection went on |
  | The link goes, audit log away | cut at once, Secret gone, user dropped after a minute. A new link gets its Secret and way only when the log is back |
  | `access: write` and back to `read` | goes on, and may or may not write within a minute. Back to `read` works with the audit log away too |
  | A new password for a consumer | goes on until its pod is started again, 20 to 50 seconds later |
  | The domain of the database isolated | cut within seconds. The database stops too, and each consumer has another login two minutes after the isolation ends |
  | The domain of the consumer isolated | cut after a second. A new login a minute after the isolation ends |
  | The controller killed in between | the same as without that: the way was closed before the kill took effect, the rest came afterwards, and no event was missing. While none runs, nobody can edit an application |
  | The database deleted alone | refused, for an administrator too. With the rule `chorister-promotions` taken away: Secrets gone at once, cut after 2 seconds, then a last backup, then the end |

  After such a deletion past the rules the volume claim of the database stays with the data, because the rule `chorister-volumes` keeps it. `AsPromoted` and
  the events (`dataStillOn`) name it. A promotion without `restoreFrom` brings the database back with that data. One with `restoreFrom` is refused,
  and says how to go on without taking a rule away. Tried on a cluster on 2026-12-25: the new database waited until the old SGCluster was gone,
  and had both rows of the old one a minute and a half later. In the meantime the log had `UnexplainedPodsFound` for the pods of the old one, which
  went on running. One that had then ended the regular way, with its time in the archive over, left the next one of its name empty.
  Tables that somebody other than the owner's login made aren't readable for consumers. A database in a second cluster gives nobody a login.
  Caches and queues ask for no login: every pod that is let in can read and change everything in them, and `DataLinks` says that too.
  Tried on a cluster on 2026-12-25 (Cilium 1.18.4, StackGres 1.19.8) with a database, a cache and a queue: the consumer got to
  exactly the declared ports. Closed stayed PostgreSQL past the pooler, the other ports of all three, a second database beside it,
  another domain, a sandbox of the consumer, and the way back. A connection that was open ended within a second after `consumes` was gone.
  A link from another application opened when `supplies.consumers` agreed. A database that comes back from the archive is
  open again after up to half a minute. While a domain consumes a database, no promotion can archive it.
- **Only the programs that need it** → `computes` in a `consumes` names the ChoComputes of the domain that need the way, also
  one into a database, cache or queue. For everything else in the domain it is closed on both sides. Without names it is open to all of the
  domain, and the access matrix says "all programs of domain ...". A link has `computes` too, and then one consumer.

  ```yaml
  consumes:
  - {domain: auth, services: [api], port: 8080, computes: [cart]}
  ```

  An application can only name what is there: a ChoCompute in production of that domain, or in one of its sandboxes. Anything else is refused.
  A domain that has no ChoCompute at all, in neither of them, is new: there any name is accepted, with a warning, so a whole application can
  come from Git with its names. Until the ChoCompute is in production its way is closed, and `Valid` or `LinksReady` lists every name that waits. A promotion that would remove a compute that is named fails (`ArchivedDependency`).
  Who approves a promotion sees every way of the domain and for whom it is (`status.content.ways`), and has to be asked again if one
  opens after the request (`WaysChanged`), as soon as it is approved, so nobody approves the promotion in vain. Taking a name out closes at once, also while the audit log is down. Adding one waits for somebody's approval and for the log.
  An open connection of the program ended within a second after the edit (measured eight times on a cluster on 2026-12-25, with the machine half
  busy). It takes longer when the machine is overloaded, or when chorister is still at work on the edit before.
  Taking out the last one with `computes` itself opens the way to the whole domain, so an empty list is refused.
  Two limits: a domain is open inside, so a neighbour can still ask the program that has the way. And the login to a database is
  one for the whole domain: any ChoCompute there can name its Secret, but only those with the way get to the database.
  Tried on a cluster on 2026-12-25 (Cilium 1.18.4) between two domains of an application, over one port of a ChoCompute: the named program got in and
  its neighbour did not, on neither side, also not with a new connection. A connection of the neighbour ended within about a second after its name was gone, and the
  one of the named program stayed open all the time. A second run that day had a database, a cache and a queue, all from another application too, and a restricted domain: only the
  named program got in, and for its neighbour Cilium had no entry on either side. A new application that came with names opened its ways with the first promotion.
  A way opened after a request (`WaysChanged`) and a promotion without the named program (`ArchivedDependency`) were refused.
- **Links between applications** → direct traffic from one domain to the supplied
  services of another application in the same namespace, open only while the
  target names the consumer in `supplies.consumers`. `LinksReady` says what is
  open or missing. A link can't ask for a login, a rate limit or a circuit
  breaker: the fields `auth`, `rateLimit` and `circuitBreaker` are gone. An
  application that still has them works without them. A link that was
  approved with `auth` was closed, and stays closed until a second person
  approves it as it is now.
- **Restricted domains** → other domains and applications reach the declared
  services with HTTP only (any method and path); Cilium's proxy refuses the rest,
  except after a service accepts a WebSocket (see "Known gaps").
  gRPC through the proxy is untested. Nothing comes in from
  the internet, on any port.
- **DNS** → pods of a domain or sandbox can ask the DNS server of the cluster, and only for
  names that end in the domain of the cluster. Any other question is refused, because the server would pass it on
  to the internet. It takes Cilium, whose agent reads the questions: while the agent of a node
  restarts, pods there can't look up names, and without Cilium not at all. Which pods answer and
  what the domain is, is `spec.dns` of the ChoCluster. Without it: the pods labelled
  `k8s-app: kube-dns` in `kube-system`, on port 53, and `cluster.local`. `chorister setup` asks
  a node and writes into a new ChoCluster what differs (OpenShift's servers, for example; not tried
  on a real cluster). There is one setting, also if other clusters are registered. A DNS cache on
  the nodes works only as pods with a network of their own (Cilium's local redirect policy; not
  tried). One on the network of the node stays closed, because a policy can only open the whole
  node, and setup says so. Nodes that
  add a search domain of their own (AWS does) make pods ask for names that are refused. A
  program with glibc goes on to the next name (tried); if one with musl (Alpine) gives up, set
  `dnsProxy.dnsRejectResponseCode=nameError` in Cilium (not tried).
- **A second person approves what opens in production** → a link, a host or a login in `policy.network`, a lower sensitivity or compliance, and fewer or
  easier approvals count only after somebody approved them who didn't change the application since the last approval. Until then what was in force
  stays (`status.inForce`), `OpeningsApproved` is False, and a ChoOpeningRequest says what waits and for whom. The condition begins with the command to approve it. chorister makes it, and
  `chorister requests`, `approve` and `reject` work with it. It takes `requiredApprovers` people with one of the `allowedRoles` for each domain
  that something opens for, by the rules that were in force before. To lower a number that somebody raised without an approval, as many
  are enough as had to approve the last time. Closing needs nobody. What was taken back has to be approved again.
  Each line of a request names all programs that get a way, so a small application can make one that is too big to store. The webhook refuses a
  change whose request takes more than 1 MiB and says what helps: name fewer at once. One that makes such a request smaller is let through.
  A promotion whose approvers would have to see more than that, such as 20000 ways to services of other domains, fails with `TooMuchToShow` and says how many ways it are
  and what helps (tried on a cluster with 200 services and 100 programs by name: failed within two seconds). Nothing is left out silently.
  Its remarks name at most ten of a kind and say how many more there are, because others decide about some, such as how many links lead to the application.
  A link is approved with the other application and not with its name: another one that is made with that name waits for a new approval
  (`LinkedApplicationReplaced`), and so does one that wasn't there yet at the approval. Whoever made that one can't approve it: the sealed note of each
  application keeps who made it, whoever changes it later.
  A service account can't approve. What is in force and each approval have a seal of chorister: something else in the status, or a change
  while the webhooks were off, closes all ways of the application (`InForceRefused` in the audit log). Then the strictest rules hold until
  2 people with the role org-admin approve easier ones. An approval or a rejection without a good seal is taken out of a
  request that waits, and the audit log names whose name was used (`OpeningApprovalIgnored`, `OpeningRejectionIgnored`), so that person can still decide. Each seal says by which version of its rule it was made, so an
  update of chorister that adds something to a seal closes nothing: what an older version sealed stays good, though not for
  something that has a part which that version knew nothing of. An update to a build whose seals had a second version, with the same parts, ran
  on a cluster: a program asked over an approved link once a second and got every answer, and the log blamed nobody. An older version can't
  check what a later one sealed: seconds after it was installed the link was closed, and the strictest rules held. It keeps what it refused
  (`status.inForceOfLater`), and the audit log and the request say that a later version may have made it and that installing that one again helps. When
  it is back, what was open counts again without an approval (`InForceAgain`), if nobody changed the application or approved something in between.
  That was tried on a cluster on 2026-12-26 with a build that has one version more of each seal and nothing else new: closed about ten seconds after the older one was
  installed, open again about fifteen seconds after the later one was; with an edit in between it stayed closed. A link that waited lost the approvals that it had, and the text of the request says so. An approval or a rejection in a request that still waits stays there if its seal names a later
  version, also for a promotion. It doesn't count and the request says why, so during an update nobody has to decide twice. While such a rejection of a link is there, nothing of that request opens. The rest was tried on a cluster too
  (Kind, one node, Cilium) with real requests between programs and people with certificates: closed before the approval, open within
  seconds after it, closed again once taken back, for links in one application and between two, a host outside and a public path. What was
  open stayed open while a new link waited, and while both pods of chorister were away. An application from before approvals had its link
  closed until somebody approved it. The author, a member, and an account made an approver after the change were refused. The request says how many of
  those who have the role can't approve, why, and what helps, without names of people or memberships: members of all applications in the namespace read it.
  `chorister requests` names them to whoever may read the application and list the memberships, and the audit log has the memberships behind an approval.
  A request that was approved says what became of it: `InForce` only while all of it is still declared, else `PartlyInForce` or `Closed`, with what was taken back
  (`status.closed`), also before the audit log has that. It is about this application: whether the other side of a link still agrees, `chorister admin access` says.
  Tried on a cluster on 2026-12-26: one of two services taken back, and then the other with Loki away. The request said it after less than a second each time, and the way was closed.
  While the audit log doesn't have a change yet, there is no request for it. `chorister requests` then says so below its tables, with who changed the application, what will have to
  be approved, and why it waits (tried on a cluster with Loki away). Who may not list applications gets one line that says so.
  The command has no key for the seals, so the condition `WritersKnown` of a ChoDomainMembership is False if chorister doesn't know who wrote it. A request still names who changed
  the applications (`writtenBy`, `remarks`), because an approver has to know that. Tried on a cluster on 2026-12-26: a developer of another application read who changed the application and
  that three can't approve, with kubectl and with the command line, but neither the names nor the memberships of these three. An administrator got them all from the command line, one of them from a time without webhooks. How to use it, and
  what it can't prevent: [docs/approve-a-link.md](docs/approve-a-link.md). The evidence names who approved each link, each host and each public
  path in the application, and the promotion that brought the ChoNetwork, with what chorister remarked about an approver. It says when an approval counted no
  more and why, and after `InForceRefused` which rules held from when to when, and who approved easier ones (tested with events, not on a cluster).
  Tried there too: four applications under the strictest rules came out of them by what the condition and the refusals say, and three of them
  declare exactly what they did before (the fourth wasn't compared). The login to a database of another domain ended 35 to 60 seconds after its way
  closed and worked again 20 to 65 seconds after the approval, while the login of the database's owner went on. An application made again under the
  name of a deleted one, and one that wasn't there yet at the approval, waited for a new approval, not by whoever made it. 1000 approvers were
  asked for and taken back by one. Of promotions, with certificates: whoever asked, whoever changed the sandbox while a friend asked, a service account, and somebody
  whom the requester made an approver afterwards were refused, and a third person's approval counted. A service account applied an application with its memberships, and a person approved it.
- **ChoNetwork** → internet ingress and an egress allowlist for a domain. What it no longer
  declares, or isn't valid any more (an administrator took the host off the application's
  allowlist, say), is closed; the other direction stays. Deleting it closes both. That and
  every other closing doesn't wait for the audit log, nor for somebody who keeps writing the
  same object (chorister saves its status also when the rest changed meanwhile); a deleted ChoNetwork itself stays until
  the log has it. A path that its spec or its application adds opens when the log has that change;
  until then `Ready` is False (`WaitingForAuditLog`) and names it. What the application adds has to be approved first: `Ready` is False (`NotApproved`) and names
  the path. A host that the application doesn't name at all is `ValidationFailed`. `ingress.from`
  can only be `internet`. That opens one port on
  the pods of the service with the name of the ChoNetwork, for Cilium's gateway and nobody
  else. chorister makes that gateway, `chorister-internet-gateway`, one for each production
  domain that publishes something: port 80, for the host `<application>-<domain>.chorister.internal`,
  and for routes of the same namespace. It goes with the last public path that is declared, and its address with it; it stays while the domain is isolated.
  If somebody changes or deletes it, chorister puts it back, without an event, because it opens
  nothing by itself. Its GatewayClass is `gatewayClassName` of the ChoCluster (default `cilium`), and
  has to be one of Cilium's. `Ready` says what the gateway still waits for, such as an address from the load balancer.
  Sandboxes get no gateway, so nothing there can be reached from the internet.
  What goes through the gateway isn't encrypted (HTTP).
  Nothing checks a JWT, a claim or a signature yet. So only paths with `auth: none` are
  published, exactly as written; not one with a wildcard, because it could cover a path that
  asks for a login. `JWTEnforced` is False and so is `Ready`, and both say what is open.
  Such paths need `policy.network.ingress.allowAnonymousRoutes: true` in the application.
  Without it the webhook and `chorister apply` refuse them. The issuer of the JWT has to be in
  `allowedIdPs` there: an empty list allows none, so the ingress stays closed. Setting
  `allowAnonymousRoutes` to false later closes those that are open at once. Setting it to true
  opens them once somebody else has approved it and the audit log has that.
  Egress opens the approved hosts on the ports the application's allowlist gives them, TCP
  only, for pods with the labels of the domain, as every ChoCompute has. A host nobody
  approved stays closed and sets `Ready` to False; the approved ones next to it stay open.
  `chorister apply` warns about it, and a promotion with it fails with `NetworkNotAllowed` before anybody
  approves. With production in another cluster, the application in the home cluster decides that.
  Cilium opens the addresses it saw in the DNS answer, so another site at the same address
  and port is reachable too. A name that leads to a pod in the cluster opens nothing.
- **ChoCompute with `metrics`** (port, and path, `/metrics` by default) → one CiliumNetworkPolicy
  `<name>-metrics`: the collector of the monitoring stack (the pods `app=alloy` in the monitoring
  namespace) may send GET requests for exactly that path to that port of that component, also in a
  restricted domain. Nothing opens without the field, without the monitoring stack, in a sandbox, or while the domain
  is isolated, and the component can't reach the collector. The field gets into production by promotion like the rest of the
  spec. `chorister admin access`, `AccessAsDeclared` and the evidence show the path as "metrics of
  ChoCompute ...". Tried on a cluster, see "Metrics" below. Databases, caches and queues can't declare metrics.
- **Also per domain** → ResourceQuota/LimitRange, Tetragon TracingPolicyNamespaced.
  With a quota for CPU or memory, a component without limits gets a quarter of it for each pod. A database takes its size, and 1 CPU and 1Gi more for the four containers that StackGres puts beside
  it: small 2 CPU and 3Gi, medium 3 and 5Gi, large 5 and 9Gi, twice that with `ha`, and 250m and 128Mi for each backup while it runs. When Kubernetes refuses a pod because of the quota or for another
  reason, `Ready` of the component says it in its words, and so does a promotion that fails because of it. A promotion that doesn't
  fit says so before anybody approves it, with the numbers and what each component takes (a note in `chorister promote`, `approve` and on the page). It isn't refused: the quota can
  be raised until then. It counts limits, all components at once, jobs too, and what is archived, because that goes on running. An update and an autoscaler can take more for a while. Not for
  production in another cluster, where chorister makes no quota.
  Tried with the quota of a real API server and a pod as StackGres makes it, not with StackGres itself.
  chorister doesn't encrypt traffic, Cilium does. For every application it asks the nodes: `TrafficEncrypted` and
  `Ready` are True only while every node of the cluster where production is says that it encrypts, or that cluster has a single node. No promotion begins to go into production
  before that. It waits, says so to the approvers (`TrafficEncrypted` of the request), and goes on by itself. What is open or runs goes on in clear. The audit log
  has when encryption ended and came back (`TrafficNotEncrypted`, `TrafficEncrypted`), and the evidence says it for its whole period, with the promotions that began while it was off or unknown. Compared with
  what is on the wire between two nodes: on and off, with WireGuard only. The waiting was only tried in tests, where no node is real.
  Between pods on one node nothing is encrypted. See [docs/encryption.md](docs/encryption.md), also for Cilium's strict mode, which chorister doesn't check.
- **ChoSandbox** → own namespace, closed except for traffic within it, and the Pod Security level
  "restricted", as in production. `Ready` is False while a pod uses the network of its node, because no
  network policy applies to such a pod. Its application, domain and name can't be
  changed later, because its namespace is named after them.
- **Kubernetes 1.33 or later** → `chorister setup` changes nothing on an older cluster, and
  the controller doesn't start there. When a namespace goes, 1.33 deletes the pods first and
  the network policies after them.
- **Admission policies** (`config/admission`, installed by `config/default` and
  `chorister setup`) → checked by the API server itself, also while
  chorister is down, for everybody including cluster administrators, in the namespaces of
  domains and sandboxes:
  only chorister changes NetworkPolicies, CiliumNetworkPolicies, Ingresses and the routes
  of the Gateway API, so the way in from the internet is a ChoNetwork; people get rights only
  through a membership, so that they end with it: no person makes a Role or RoleBinding, takes the
  token of a service account, makes a Secret with one, or starts a pod with another service account
  than `default`. Operators may give rights to service accounts of the same namespace, as StackGres
  does for each database; and into production things come only by promotion. There only chorister
  creates, changes or deletes chorister's own kinds, and no person starts a pod, changes or
  scales what makes pods, or adds a container to one. Only chorister makes or changes what does that by itself or
  limits it: HorizontalPodAutoscalers, VerticalPodAutoscalers, ResourceQuotas, LimitRanges and PodDisruptionBudgets
  (StackGres makes one of those for each database). Only chorister and operators make or change anything of StackGres. Nobody gives a running pod other CPU or memory (`pods/resize`). Operators (service accounts) may run
  pods there, but not with the label `app` of a component, because declared paths lead to
  that label, and they can't take it off one. No person changes a Service, Endpoints, EndpointSlice,
  CiliumEnvoyConfig or CiliumLocalRedirectPolicy there, because these say where a name leads. No person gets into a pod there with `kubectl exec`, `attach`, `port-forward` or the
  proxy of the API server; service accounts do, for the backups of StackGres. What a promotion
  archived can be deleted by hand once its time is over (by a platform admin, with `chorister admin resource delete`:
  a role in a domain only lets its holder look), and a promotion that has it again
  brings it back with its data. Until then it blocks only promotions with a compute that still
  names its Secret or address. The
  labels and annotations `chorister.dev/...` of a namespace, which decide which rules apply,
  belong to chorister, except `chorister.dev/rev`; so does the Pod Security level of its namespaces, with the version of
  its rules (`latest`). If somebody changes one while the rules are off, chorister puts it back, takes out what it didn't write
  (with `chorister.dev/sandbox`, production would count as a sandbox), and `MadeByChoristerChanged` in the audit log says
  what it said, with which program it was written and when, also if it was changed back meanwhile. Who only adds a label of their own, or declares the same with a tool of their own, isn't accused. Not looked at: labels and annotations that other operators go by.
  Only chorister deletes these namespaces, when a sandbox, a domain or an application goes: not an
  administrator, and not Kubernetes for an owner that somebody wrote on one. The same holds for the components of production and for the volume claims
  in production, until the time of an archived component, or of a claim that a cache left behind, is over. Secrets, ConfigMaps and SGClusters that chorister or
  an operator made for a component there are changed and deleted only by those two; what people put there stays theirs.
  Not covered: in the own sandbox a member can read the token of a database with `kubectl exec`. It
  works while that pod lives, for what StackGres lets the pod do in the sandbox.
  Nor: policies for the whole cluster (they are reported, see below), a way in through the node of
  a pod (`nodes/proxy`, `kubectl debug node`), and somebody who may act as a service account of
  `kube-system` or an operator. The Kubernetes role `edit`, given for the whole cluster, includes that.
- **Nobody poses as chorister**: the rules and the webhooks take a request for chorister's only if it
  comes with the token of a pod in chorister's namespace. Impersonating its account isn't enough, and
  only a cluster administrator could add a pod to that. In that namespace only cluster
  administrators (whoever may delete a `ValidatingAdmissionPolicyBinding`) and Kubernetes itself
  change pods, Deployments, Services, Secrets, ConfigMaps and service accounts, take tokens or get
  into a pod. chorister's own kinds (applications, memberships, promotion requests) aren't affected. The report names everybody
  whose rights lead past the rules and fails for people who aren't administrators and for accounts of domains
  (`only-admins-bypass-rules`).
  To run the controller outside the cluster with the rules on, start a pod with its
  account as an administrator and give the controller a token that belongs to that pod:
  `kubectl create token chorister-controller-manager -n cho-system --bound-object-kind Pod --bound-object-name POD`.
  It ends with the pod.
- **Nobody poses as the collector of the metrics**: in the monitoring namespace only chorister and Kubernetes
  run or change pods with the label `app` of a part of the stack, change the ConfigMaps `alloy-config`
  and `grafana-config` or write the Secret `grafana-login`, or get into the collector with `kubectl exec` or `attach` (admission rule `chorister-monitoring`).
  The stack doesn't start in a namespace that belongs to an application: "cho" with a domain
  "monitoring" could have that name. Not covered: pods on the network of the node.
- **Changes by others are noticed**, if somebody gets round or switches off the
  admission policies. A network policy or route of chorister that was edited or deleted
  is back within seconds, also while the audit log is down, and the audit log says what
  was changed (`NetworkRulesChanged`). Policies of others aren't deleted: the condition
  `NetworkIsolated` of the application or sandbox names them, also those for the whole
  cluster (`CiliumClusterwideNetworkPolicy`) that can open something there, and the audit
  log has each once. Missing or changed admission policies show in the condition
  `AdmissionRulesInstalled` of the ChoCluster, the audit log and the report (`admission-rules-installed`).
- **Only chorister changes its own kinds** (CustomResourceDefinitions). A default that somebody adds to one is in
  every object without that field at once, and nobody edited anything. The admission rule `chorister-schemas` refuses
  that, cluster administrators included, and it refuses to delete a kind. The controller brings the kinds up to date
  when a new version starts; `chorister setup` waits for that. If the rule was off, chorister puts a kind right within a
  second, and the condition `SchemasInstalled`, the audit log (`SchemasMissing`, `SchemasRestored`) and part 1 of the evidence say so.
- **During an update nobody is accused.** Until a new version has brought its kinds, the API server drops the fields that only that version
  has, such as a seal, and a missing seal otherwise means that somebody else wrote there. On a cluster, one sandbox got `SandboxEditorsRefused`
  four times in two seconds that way, and a promotion that somebody asked for three seconds before its kind was up to date failed with `ContentRefused`. So chorister compares what the API server says it serves with its own kinds, once for all of them. Before every field is there,
  no controller judges, writes or gives anything, and the webhooks refuse the few changes of which a note would be lost. The log of the controller
  says so and which field is missing. That takes about five seconds after a new version took over. If a field goes later, for which somebody has to
  get round `chorister-schemas`, the controller ends and starts again, puts the kind right and waits in the same way. If it can't put it right, it gives nothing:
  after a minute `SchemasInstalled` of the ChoCluster is `False` (if the kind of the ChoCluster itself lacks a field, only the log of the controller says so, and
  the audit log is silent). A ChoNetwork that the cache still has although it is gone or was made again accuses nobody either.
  Tried on a cluster on 2026-12-26: two pods, a new version with one more field in three kinds, and during the update 41 requests for a promotion, 63 edits in a sandbox and a request each
  second over an open link. Nobody was accused, no request failed because of the update, nothing was refused and the link never closed. The controllers began 5.5 seconds after the last kind was
  up to date, and nobody decided anything for ten seconds in all. A field that goes later, and a kind that can't be put right, were only tried against the API server of the tests.
  An older version also kept less on record: no time of its own last note, nothing about quotas, default limits and logins. What is missing there accuses nobody. Whoever changed something during the
  update is named if the API server notes another name than that of chorister's program; under that name it can't be told apart from the older version. Tried on 2026-12-27 with the
  programs of b64a5a2 and of this version, one after the other, against the API server of the tests (without StackGres and without webhooks): no line about anybody. Not on a cluster.
- **What changed without an edit opens nothing.** An object that somebody wrote while its kind was wrong keeps the value.
  chorister has hashes of what each application and ChoNetwork said after its last edit, and compares. If something differs at the
  same generation, no path opens because of it, nothing is promoted and no membership of the application gets new rights. `Ready` is
  `False` with `ChangedWithoutEdit` and names the fields, the audit log has `SpecChangedWithoutEdit` (and `SpecChangedWithoutEditOver`),
  and part 1 of the evidence says so. That lasts until somebody edits the same part, such as `domains[shop]`. If that edit keeps the value,
  it counts as edited, and the event names every field that differs. What it took away closes at once.
  It destroys nothing either: no sandbox is removed for a `maxIdleDays` that nobody wrote (its condition `IdleWarning` says so), and such an
  `auditRetention` neither shortens nor lengthens how long Loki keeps the audit log. After an update of chorister that
  reads an object differently, or writes the hashes in another way, the audit log has `ApplicationReadDifferently` once, and the object works on. Limits: an edit before
  chorister has looked counts for everything that changed until then, and the event shows all of it.
  **A component belongs to the application and domain of its namespace.** Whoever edits a sandbox can write any `spec.application` and `spec.domain`, and with
  the names of another application could ask for the backup of its database. So the webhooks refuse a component of any kind that names others than its
  namespace, or that is in a namespace which chorister didn't make, and a promotion of a sandbox with one fails with `NamespaceRefused`. One that came while the webhooks were off is
  held: chorister starts and changes nothing because of it, its `Ready` is `False` with `WrongNamespace` (a ChoNetwork: `ValidationFailed`, and all its paths are closed), part 2 of the evidence of the
  application that it is in names it, and events about it are under that application. What its namespace is for says the annotation `chorister.dev/owner`, for a sandbox together with
  the labels that chorister writes in the same step. The rule `namespaces` of the API server keeps others from all of these.
  Nobody can change `spec.application` and `spec.domain` of a component later: the CRDs refuse that, also without the webhooks, because what runs is named after them. So one that is held is deleted
  and created where it belongs. When a ChoDatabase is deleted, chorister goes by the names on record in its status, should somebody have taken that rule out of the CRD. One that was held from the beginning takes nothing
  along: "c" of the domain "a-b" has the same SGCluster as "b-c" of the domain "a". So chorister looks at nothing under these names for it and notes nothing, also if nobody can tell what its namespace is for.
  Tried on a cluster with one of each of the six kinds in a sandbox of one application, with the names of another. With the webhooks on, all were refused. Without them, they got no workload, no volume, no
  SGCluster and no gateway, the other application stayed reachable as before, and only the evidence of the application where they were named them.
  **Production runs what a promotion put there.** Each controller compares a component with `status.promoted` of the application right before
  it writes a workload. If somebody changed it by hand, or its kind, it is held: chorister starts and changes nothing because of it, what ran before goes on
  running, and `Ready` is `False` with `NotPromoted`. The next promotion ends that.
  A database that is held like that gets its backups all the same: one a day, a last one when its domain is taken out of the application, and its bucket back after there was none.
  chorister writes only `spec.configurations.backups` of the SGCluster for that, and nothing that comes from the changed ChoDatabase. Once the domain is taken out no promotion can put the component right,
  and `Ready` says so: it is deleted with its domain. Tested with a fake StackGres, not tried on a cluster.
  If production has a component with another domain in its spec, from while the webhooks were off, a promotion can't put one with its name in its place. The request fails for that with `CantReplace` before
  anybody approves it, and before anything is copied if it came later. With another name in the sandbox, or without it, the promotion deletes or archives the one in production.
  What chorister made before is still compared with what chorister wrote last (`held_look.go`), here and in every other look after which chorister changes nothing: in the archive, with a refused disk or Secret, an invalid
  size, in another domain's namespace, and for a queue that became `streaming`. A change goes into `status.altered` and the audit log like any other, with who wrote which fields, but
  without what they said before: chorister has only hashes. If somebody changes the same object again, that is another event, also if they only take something away, which the API server notes for nobody: then `metadata.generation`
  (or `metadata.resourceVersion`, for a kind without generations) is among the fields, and nobody is named for it. It isn't put right before the component goes on, so the emergency change of a Deployment stays. A foreign owner is taken off, but not in the archive. `AsWritten` says `AsLeft` then, and `Unknown`
  (`NotCompared`) if an earlier version kept no record. For a database that is so until the first look after an update that isn't held, and its Secrets aren't compared meanwhile. If something is gone and no other finding is about that, such as the SGCluster (`ProductionDatabaseLost` tells of it), it is Unknown (`Gone`) and names it. Part 1 of the evidence names each component in production of which that is so for five minutes or longer, since when, and what its `Ready` says, and also each that has no `AsWritten` at all and is older than that; `application.json` has all of them (`notCompared`). When that has lasted five minutes, the audit log gets `ComponentNotCompared` with since when, and `ComponentNotComparedOver` when it is over or the component is gone, so part 1 also names the times that are over. A time in a status that is still to come is none that chorister wrote: it hides nothing there, and chorister puts it right at the next look (conditions, `completeAt`, `access.checkedAt`, the changes of a database since its last backup, `scannedAt`). A look that ends with an error compares what it didn't get to in the same way.
  Tested with an API server only, and StackGres with a fake one. A new field with a default in a later version of
  chorister holds nothing, but another default for an old field would (`TestDefaultsStayTheSame`). Production in a cluster of its own is held
  too, all of it: the chorister over there has its own application, and the promotion is only on record in the first cluster. In a sandbox a component runs with such a value,
  but a promotion of it fails with `ChangedWithoutEdit` and names the fields, until somebody edits them. One that chorister hadn't looked at before
  goes through: there the approvers see the change. In the ChoCluster `dns`, `observability`, `databaseBackups` and `withoutAuditLog` go on as somebody wrote them last (`status.audited.written`), and
  its other fields count as they are now. A membership goes on, and ends, as somebody wrote it last too (`status.audited.facts`): if its
  end is gone without an edit, access still ends on time, and an end that nobody wrote ends nothing. Until somebody edits that part, `Ready` is `False` with `ChangedWithoutEdit` and no approval
  counts by it. Limits: writing the status takes such a field out of etcd for good, so the end has to be written again even when the kind is right. If the kind had lost the field
  before somebody wrote the membership, or before chorister looked, nobody can know that there was an end. Sandboxes aren't compared yet.
- **Switching the rules or the webhooks off leaves a trace**, also if it was for a second or while chorister
  wasn't running. chorister has the UID and the generation of each policy, binding and webhook configuration on
  record. The audit log gets `WebhooksMissing` and `WebhooksRestored` (or `AdmissionRulesMissing` and
  `AdmissionRulesRestored`) with from and until as far as known, and part 1 of the evidence says so. `until` is when the last
  rule was made or written, also if chorister looked hours later. If somebody only took out what had been added while chorister
  wasn't running, Kubernetes notes no time: then there is no `until`, and `untilUnknown` says so. A gap that comes again and again has its end
  in the log up to ten minutes later; the evidence takes it from the ChoCluster until then, without a look at the seal of that note. That is so too for a whole gap of which the log has nothing yet, and then the evidence says so. All other events that only a status has (of the application, its sandboxes, ChoNetworks, memberships and requests, and of the ChoCluster) are in the bundle under `notLogged`, and part 1 names them as not checked. The webhooks
  are put back at once (condition `WebhooksInstalled`), and so is a policy or a binding that is there with another content; the
  event has what was changed. One that was deleted stays away until `chorister setup`, because taking a binding away is how an
  administrator gets past them in an emergency. Nobody can tell who it was: Kubernetes only notes the program,
  and only after a change, not after a deletion. A new version of chorister with other rules is
  `WebhooksUpdated` or `AdmissionRulesUpdated` instead; the event says how often each rule was changed, but a
  change by hand just before an update isn't told apart from it. If a changed rule could be an
  update, the event comes after 30 seconds, or up to two and a half minutes while a new controller starts.
  This record is in `status.audited` of the ChoCluster and has a seal, `status.seal`. If somebody changes it, the audit log
  gets `ClusterRecordRefused`, or `ClusterRecordMissing` if it is gone, and chorister starts a new one.
  After `chorister uninstall` and `setup` the evidence says who deleted the ChoCluster and from when to when there was no record.
  The applications that have no end in the audit log yet are in ConfigMap `cho-system/chorister-audit-head`, with a seal and
  the time each was last there. Every minute the controller compares them with the cluster. One that somebody took away past
  chorister is `ApplicationGone`, with the times between which it went, also if it was made again with the same name. If somebody
  changes the list, the log gets `ApplicationRecordRefused`, and chorister makes a new one of those that are there.
  `WebhooksRecorded` and `AdmissionRulesRecorded` say when chorister first had them on record. Part 1 of the evidence names the objects that
  could have been changed during a gap, see `SECURITY_COMPLIANCE.md`. The records of what the log has about other objects have no seal,
  but the notes about who did something do: each one in the annotation `chorister.dev/edits` and in `status.deletions` of an application or a sandbox
  is sealed by the webhook for its object. One that somebody else wrote names nobody: the event is by "unknown", has the name as `claimed`, and says why.
  Which records have a seal, and why others have none, is in `internal/vouch/records_test.go`. A new one can't be left out there.
  An Ingress or route that somebody made while the admission policies were off isn't
  reported. A sandbox in another cluster is only looked at once an hour. A policy that poses as
  the rule of a ChoNetwork that doesn't exist is deleted without an event.
  The condition `AsPromoted` of the application compares production with what promotions left there, in both directions.
  It names components that somebody made or changed while the rules were off (audit log: `UnpromotedComponentFound`), which start
  nothing new, and those that are gone although no promotion took them away (`PromotedComponentMissing`, later
  `PromotedComponentSettled`). One that somebody deleted and that a finalizer keeps, also a database that waits for its last backup, "is being deleted and still there"; when it goes, a second event
  says "is gone". An event about a missing one has the promotion that brought it and names who deleted it and when. chorister's webhook
  notes that before the deletion (`status.deletions` of the application). If the webhook wasn't asked, the event says "unknown" and between which times it went
  (never before the promotion that brought it), and only the audit log of the Kubernetes API server says who it was. One that was deleted and made again counts as missing,
  because its UID differs and its data is gone. An archived component counts until its time is over; after that its deletion
  is `ArchivedComponentDeleted`. With a queue, cache or storage chorister then deletes its volume claims too, and the event names
  them (`claimsDeleted`); the component goes only when the audit log has that. With a database it doesn't wait
  for the log, but for the last backup, and deletes only claims that are on record as this database's (in `status.volumes` of the application or `status.owners` of the database) and that have the
  name that Kubernetes gives those of its StatefulSet; it leaves any other one with its label and says so in its own log. Before the time is over chorister deletes none, whoever deleted the database. If
  production is in a cluster of its own, there is no such event, because nobody keeps a record of volumes there. If somebody else deletes the namespace of a domain, that is `DomainNamespaceGone`,
  and for the namespace of a sandbox `SandboxNamespaceGone`. Both come once, as soon as the deletion begins, and say so if the namespace is still there then. Part 1 of the evidence has both. All of
  this shows also if chorister wasn't running or the rules were off. What promotions put there, with the UIDs, is in
  `status.promoted` of the application, so a request can be deleted. Whoever may write there while the webhooks are off can hide a loss. If production is in a cluster of its own, `AsPromoted` is Unknown, because nobody looks there.
  The volumes of these components count too: a claim that was deleted, that is another one now, or that has no volume or another
  one behind it, is `ProductionVolumeLost`, and `ProductionVolumeSettled` once a promotion has put the component there again.
  Who deleted a claim is noted in the same way, by a webhook that the API server asks only about claims in production. If chorister
  doesn't answer, the claim goes all the same, and the event says "unknown". Who took away the volume behind a claim, an SGCluster or a whole
  namespace is never known. Tried on a cluster, with queues and caches.
  The same for the SGCluster of a database is `ProductionDatabaseLost` and `ProductionDatabaseSettled`. If somebody deletes the ChoDatabase, chorister deletes the
  SGCluster itself after the last backup. Then the event has who deleted the ChoDatabase, when (`deletionAskedAt`), and when chorister deleted the SGCluster
  (`choristerDeletedAt`). If somebody else deletes it while that backup runs, it is "unknown" as before. Not tried on a cluster like this yet.
  What comes in place of a lost SGCluster or claim can go too before a promotion has settled it. The evidence has one line for each of them, with its own times and who wrote its owner. The event about a claim has `went`, `owners` and `client` too, as far as chorister knows,
  unless somebody is on record who asked to delete it. If something is being deleted and a finalizer still keeps it, `went` says so, and for a claim or an SGCluster `keptBy` names the finalizer, also with a person on record. The evidence then doesn't say that it was deleted, but that it was still there. If a claim with the data is still
  there when something is found missing, the event names it as `dataStillOn`. If chorister then replaces the database as approved, what it deletes
  itself makes no event of these. Deleted by somebody else, it does. chorister notes on the ChoDatabase what it found there when it began.
  Until a promotion has put the component there again, its own `Ready` is False too (`DataLost`) and names the claim or the SGCluster.
  Not so for a database with `ha` that lost the claim of one of its instances: the other one has all the data (tried).
  Nor for a database that lost only its SGCluster: chorister makes the next one on the volume that is still there, with the rows and
  the login of before (tried with StackGres 1.19.8).
  While a pod or a finalizer still keeps the claim that somebody deleted, `Ready` says `DataBeingDeleted` instead: when it goes, and to save the data before. It says both also in a component of which
  chorister changes nothing, for example because its disk has to be encrypted. An owner that somebody writes on a claim that is being deleted stays there, and `AsWritten` and the audit log say so.
  `AsPromoted` also covers what chorister makes for these components: Deployments, StatefulSets, Jobs, CronJobs, Services, autoscalers,
  disruption budgets, the settings of a queue and the claims of a ChoStorage. chorister compares what the API server has with what it
  meant to write, right after writing and at each look, environment and added containers included. An autoscaler, a disruption budget or a Service under the
  name of a component that declares none is named too, also if somebody wrote the component there as its owner: chorister deletes it, and what it said is on record before. (So the Service of a ChoCompute
  also goes when its `port` does.) So a mutating webhook of somebody
  else that gives production another command shows, also after the webhook is gone. So does an object that somebody deleted and that a finalizer
  keeps: Kubernetes rolls out no new version of such a Deployment (seen on a cluster) and runs no Job in its place. `AsWritten` and `Ready` begin with that, and what somebody
  changes in it is put right like in any other, unless chorister changes nothing of the component now, see `NotPromoted` above. The component has `AsWritten=False` and
  `status.altered` with the names of all fields, what they said and say, since when, and who wrote these fields as far as Kubernetes knows (not who only put
  a label on it later; if they were several, who wrote which; for what somebody took away, such as the owner or a label, Kubernetes keeps nobody, and `by` says that. If that is all that is known, the field is `metadata.generation`, and nobody who
  only started new pods is named for it, also if something else was declared at the same time. It names a webhook, "something that changes what chorister writes on its way", only
  if the API server answered with that when chorister wrote); in
  production the audit log has `AlteredObjectFound` and `AlteredObjectGone` with the same, and part 1 of the evidence names it. An entry stays until that event is
  saved, also if it is right again for longer than a minute. If somebody changes the same object once more before that, `earlier` in the entry has the changes before, up to four and each in short, with a line
  that says so if there were more; the event of the last change has them too. Whoever writes the same as the one before, by the name of the program or the time that the API server keeps, is in an event of
  their own, which has the one before in `earlier`; if that goes on, the log has the first ones and then one every ten minutes, see `repeated` below. What decides what runs
  and what it may do comes first (image, command, rights, volumes), and labels last, so nobody hides another image behind twenty labels. The names take
  16 KiB at most and the values 24 KiB: what has no room is counted by what it is (`5000 spec.template.metadata.labels`), and a long value is cut and says by how
  much. What chorister wrote last is in `status.written` of the component, which the admission rules let nobody else write (of what the object says only a hash, and one with chorister's key where something can be a
  password, so that nobody can guess it from there; so is what `status.rules` of the application keeps about what others made), and not only in a note on the object: `kubectl replace` takes that off in the same step, and before, such a change was put right without a word. So it also counts when somebody only takes
  off the note or the owner, or gives the owner another name (a change of the object wakes chorister by that name, so nobody would see the next one), deletes the object (`metadata.uid`; chorister makes it again, and Kubernetes doesn't keep who it was) or changes it just when something else is declared (then
  `by` says that a field can differ because of either, and what it said before is missing). An object of somebody else in the place of chorister's is
  on record with all that it says, also if it doesn't say who made it (`by` is then `somebody, and nobody knows who`): whoever writes an object chooses
  that too, and also which name and time the API server keeps for it. A time that can't be true is marked in `by` and in the log's `client`, with why neither it nor the name can be relied on, and
  `from` is missing then: before the object was made, still to come, or before chorister itself last wrote the object (`status.written[].at`, by more than a minute, since clocks differ).
  A made-up time after that isn't noticed. chorister saves that it is about to make something again, so it takes only that one for its own. Before it changes something it asks the API server what
  will be there (a dry run) and saves a hash of that, so a change right after its own shows also if it couldn't save that it wrote. If a webhook of others refuses the question,
  `by` says that it was chorister itself or somebody else. What was there before the component, a Job too, is on record whatever its note says; if its owner is an earlier
  component with the same name, `by` says that it can be from that one. A promotion, an edit or a new version of chorister accuses
  nobody. Nor does `kubectl rollout restart`, which isn't on record. Whoever changes something and changes it back before chorister looks isn't noticed, except in a Secret.
  An owner that chorister didn't write (`metadata.ownerReferences`) is taken off at the next look, which such a change starts, and `by` names who wrote the owner, not who wrote something else later.
  Kubernetes deletes what names only owners that are gone, so whoever writes one deletes the object without being named. That holds for all that a component of any kind
  consists of, for the component itself in production, and for a database also for its SGCluster, SGScript, SGInstanceProfile, SGObjectStorage, SGPostgresConfig and SGPoolingConfig, its
  SGBackups, its StatefulSet, its volume claims and its Secrets, also while it is archived. The namespaces of chorister and the parts of the monitoring stack, Loki's volume claim too, are covered as well.
  Owners that StackGres and Kubernetes write there accuse nobody.
  The owners that were there before stand beside it, also if somebody wrote the whole list anew. If chorister hadn't looked at that object before, it doesn't say what was there. A login gets the right owner back, and so do the
  volume claims, the StatefulSet and what else StackGres made, if chorister had seen that owner (`status.owners`) and it is still there. If it isn't, or somebody
  is deleting it, it goes in the same write as the foreign one, also in the archive and before a promotion: with only owners that are gone, Kubernetes would delete the object. `blockOwnerDeletion` isn't put back.
  Only one owner can be the controller. If another right one is that by now, the one that is put back isn't. If the API server or StackGres refuses the change, the rest of the component is looked at all the same, `AsWritten` says that it
  isn't put right yet, and chorister tries again within a minute.
  Whoever only takes the right owner off a volume claim, the StatefulSet or what else StackGres made, and writes no other, would keep that running after its database is gone. That owner is put back in the same way, at most once
  a minute, and is on record without a name: the API server doesn't note who takes something out, and it can have been StackGres or Kubernetes itself. chorister leaves it off if Kubernetes takes it off by rule: a
  StatefulSet that keeps its volume claims (`persistentVolumeClaimRetentionPolicy`), or an owner that is being deleted. Not tried on a cluster yet.
  The volume claim of a ChoStorage names the storage as its owner. If somebody takes that off or writes another one, it is put right and on record in the same way, also in the archive and while chorister changes nothing of that storage,
  for example because its volume isn't encrypted and has to be. A claim that chorister has no record of having made can be from an earlier storage with this name: its owner stays as it is, unless somebody wrote another one beside it. Then both go, and the data stays.
  The volume claims of a queue or a cache have no owner, so that their data outlives both. The queue, the cache or their StatefulSet on one of them is a foreign owner too: the data would go as soon as somebody deletes that one. Kubernetes writes the
  StatefulSet there by itself if somebody has it delete its claims, and `by` says so. chorister puts that StatefulSet right first, also in the
  archive and while the disk of the component is refused, where it changes nothing else of it. Not tried on a cluster yet.
  When the rules are off and the owner is gone already, the garbage collector is faster than that. Then the object is lost, but the last state that the watch gives with the deletion says who wrote the owner. So for the SGCluster and
  the other objects of StackGres, an SGBackup, the StatefulSet, the Secrets of a database, also the login of a consumer, and everything that chorister makes again, `status.altered` and the audit log name the writer, with
  "Kubernetes has deleted it for that owner". `ProductionDatabaseLost` has the actor "unknown", because a writer can call itself anything, and `client` with what it called itself, `owners` and `went`. If chorister took the owner off when Kubernetes had begun to delete the SGCluster or a volume (`ProductionVolumeLost`) for it, up to 10 s before, the event has the same three, and `went` says when it took it off. Whoever is noted for an owner only when it was being deleted already isn't named as the cause; `ownerWrittenAfter` has that name. A name is given without a doubt only if that one wrote the owner in an earlier second than the one in which the deletion began, and nobody else is noted for a foreign owner of it, also not later: the API server keeps only the last time of each writer, so whoever is noted later can have been there before too. Otherwise all that are noted are named, and that it isn't known for whose owner it went. For one from the same second it says that nobody knows what was first, also if the garbage collector deleted it, since that one can have put another owner in place of the one that it went for. An event has that in `ownerDoubt` too, and the evidence says it. `uid` is that of the SGCluster that went; if one before it was lost already, that one is `lostBefore`. The name of an SGBackup made by hand need not say of which database it was, so then each
  database of the namespace names it. This is only in memory, for an hour: if chorister wasn't running, starts again before it has saved it, or missed it because the watch was interrupted, nobody is named. Not tried on a cluster yet.
  An owner counts only if it is there with that kind, name and UID. An owner that says it is the SGCluster or StatefulSet of the same database can be gone without anybody having done wrong: an SGCluster
  that was lost is made anew, and the volume claims name the StatefulSet of the one before. So `status.owners` of a ChoDatabase has the owners that chorister saw on each object while they were
  there, and only those may be gone. Any other one is on record with who wrote it, also one that had been there once and that somebody writes again later. If chorister hadn't looked at
  the object before, `by` begins with `nobody knows whom, and whether anybody did wrong`. That is so for the volume of a database that somebody deleted past the rules and that is made again. An owner that
  came and went while chorister wasn't running is on record too, and `by` names StackGres or Kubernetes then. An SGBackup has no owner: neither chorister nor the script of StackGres gives it one.
  The login of a consumer (`<domain>--from--...`) is looked at in the same way. The rule `chorister-parts` lets Kubernetes delete neither that one, nor an SGBackup, nor the login of a database or the key
  of its backups for an owner: chorister deletes the last two itself when the database goes. If somebody takes chorister's finalizer off a ChoDatabase past the rules, they stay.
  The same holds for the address of a cache or a queue: the rule can't look whether an owner is there, so it lets Kubernetes delete it for none, and chorister deletes it itself when the cache or the queue goes. The other parts
  of a component are different: with an owner of `chorister.dev` that never was, Kubernetes may delete the settings of a queue before chorister looks. chorister makes them again, and says who wrote the owner if it was running.
  Not tried on a cluster yet.
  For the ChoCluster, a ChoApplication, a ChoNetwork, memberships, sandboxes and requests the webhook refuses an owner, and the rule `chorister-declarations` refuses that Kubernetes deletes one of them
  for an owner. An owner written while the webhooks were off is taken off, and `ForeignOwnerFound` in the audit log says who wrote it. For a ChoVulnerabilityReport the
  owner stays until the log has taken that event. Only a request to open something has an owner, its application. chorister deletes it itself before its application is gone, so Kubernetes may
  delete it for no owner, also not for one with the right name and a UID that never was. If somebody takes chorister's finalizer off an application past the rules, its requests stay, and open nothing for the next one with this name.
  Its namespaces stay then too, and what runs there goes on. No component in them starts or changes anything (`NotPromoted`), until there is an application with this name and namespace again and a promotion.
  Their network rules stay, but nobody repairs them if somebody changes them; `Ready` of each component says that too.
  In chorister's own namespace the same holds for the ConfigMap `chorister-audit-head` and the Secret `chorister-seal-key`: chorister takes the owner off, `MadeByChoristerChanged` in the audit
  log says who wrote it, and the rule `chorister-own-namespace` refuses that Kubernetes deletes them for an owner. They still go with the namespace, and an administrator can delete them.
  Before the ChoCluster is on record for the first time, nothing takes it off.
  With the rules off the garbage collector is faster than that, about 0.1 s in a trial. Then the last state that the watch gives with the deletion has the owner and who wrote it, and
  `MadeByChoristerChanged` says that the object was deleted, for whose owner, or that it had none. While chorister runs, nothing is lost with either of the two:
  chorister puts the same key back from its memory, at once if there is a ChoCluster and otherwise within two minutes, with the condition `SealKeyKept` of the ChoCluster,
  and the log goes on after its last event, with `AuditLogEndPutBack`. That also holds if somebody puts an old copy of the end of the log back, also one with a higher number from before chorister began to number again, or if they change or empty it. The seal of that end also has the events
  that wait for Loki and how often it was saved, so nobody can take a waiting event out, and an old copy with the same last event is known as one. A copy put there before chorister has read the end once after a start is taken. To get a new key on purpose, stop chorister, delete the Secret and start it.
  What stays: chorister knows the last state, the key and the end of the log only in memory. If it wasn't running when somebody deleted them, it makes a new key, refuses what the old one sealed, begins
  the log again (`AuditLogBegunAgain`), and nobody is named. `SealKeyKept` is False then (`AnotherKey`) for as long as that key is there, and it and `MadeByChoristerChanged` say since when.
  Which key it was is on record as a checksum that takes the key to make (`sealKeyMark=` in `status.audited.facts`), so nobody can write there that it is the same. A record from an older version
  doesn't have it: if its seal doesn't fit either, `SealKeyKept` is Unknown (`NotCompared`). If the watch was interrupted just then, the key and the log go on, and the event says that nobody knows whether there was an owner.
  Hashes in a status that could give a password away take the key too. With another key, chorister goes on like this. An object that it made for a component and changes nothing of now, and that is still the
  same version, gets a hash with the new key. If it is another version, nobody knows what changed: `AsWritten` is Unknown (`NotCompared`) and names it, `ComponentNotCompared` is in the log for production, and nobody
  is accused. That stays until chorister compares it with what is declared, for example after the next promotion. What StackGres runs has no version that shows this, so there each object with a hash of that kind, such as
  an SGScript, is named like this. A finding from before stays, and says if nothing shows any more whether it was put right. Something in production that others made for StackGres gets one more event, with
  `doubt`. What changes later is found in all of them. Of a component that chorister looks after as usual, it finds what differs from what is declared; only if that changed at the same time, a change by somebody else can be missing.
  If somebody puts another key in place of the deleted one, chorister starts again with that one, `SealKeyKept` is False, and what it approved counts as forged. Not tried on a cluster yet.
  A Secret whose key is shorter than 32 bytes, or that has none, is as good as gone. While chorister runs, it deletes that Secret, because nobody can change what is in an immutable one, and puts
  the key from its memory back; until then `SealKeyKept` is False (`NoUsableKey`). A start makes a new key in its place (`AnotherKey`), because a chorister that doesn't start writes no evidence.
  `MadeByChoristerChanged` and an annotation on the new Secret (`chorister.dev/key-in-place-of`, with a seal) say what was there, when it was made, and how who wrote the short key calls themselves.
  Not tried on a cluster yet.
  The Secret with the address of a cache or a queue is one of these objects. Of it there are only the names of its entries (`data[host]`), who wrote each one and when, and
  never a value or a hash of one: whoever writes there can put a password into it. There, a change that was changed back is on record too, and two changes within a minute are both in
  `values`. A pod that started in between goes on with the address it got: start it again. If somebody writes `immutable: true` into a Secret or ConfigMap, chorister deletes it and makes it anew.
  A label that chorister gave the object itself (`metadata.labels[...]`) is on record like any other field, also if somebody changes it just when something else is
  declared, or before what isn't declared any more goes: `status.written` has these labels, because Kubernetes doesn't count such a change as a new
  version. The values say `not there` only if somebody took it off. Labels that others add to the object stay and aren't on record.
  Not there: the values of variables, labels, annotations and headers, and what looks like a password in any other field
  (docs/evidence.md says what that is). A condition names 20 fields and says where all are. chorister puts it
  right at once, and then once a minute until it stays that way. In between, what others made of it runs. After that, `AlteredObjectGone` waits until
  no pod of a Deployment or StatefulSet runs what others made of it (`status.altered.left` names them). Kubernetes stops replacing the pods of a
  StatefulSet at one that isn't ready; if that one still runs the altered version, chorister deletes it, one at a time. One that is ready while another pod
  with the right version isn't stays, and stays on record. The runs of a CronJob that began before aren't looked at. A Job and a claim can't be changed any more: delete
  them, and chorister makes new ones. The defaults of Kubernetes don't count; they are a list in `written.go`, and a new version
  of Kubernetes with another default would be reported until the list has it. Not compared: the size and class of claims, the SGCluster of a database and what else chorister writes for one, fields that this version of chorister doesn't know, and annotations
  other than those of the pods. A network rule of chorister that something changes on its way in is written again once a minute and is `ForeignNetworkPolicyFound` with the
  changed fields (`altered`) and what they said and say (`values`), and `NetworkIsolated` is False. When chorister puts a rule back, `NetworkRulesChanged` has both too.
  Events about network rules, roles, pods and objects of others have all that these say, up to 64 KiB each and 256 KiB for all that one look finds. Whoever makes
  one longer takes nothing away from the others, and the event says how much is missing and what the policy opens (`opens`). A RoleBinding comes with the rules of its Role, and comes again when somebody changes, deletes or makes that Role, with who wrote last. The rules of a ClusterRole chorister can't read. In between it stays there as altered: a rule for a declared path that is made too wide is open that wide.
  When others do the same to the same thing again and again (they change a network rule that chorister puts back, or something of theirs comes
  and goes), the audit log has the first ones as they come, about five, and then one every ten minutes with how often it was
  (`repeated`). If the last of them doesn't name all the rules that were away, `repeated.problems` has the others. In the same way `repeated.clients` has who else did it, at most ten of them. What says something new never waits. While something comes and goes, the log says that it is there.
  Nobody knows then how long it was there each time. So part 1 of the evidence says how often it came at least, and from when to when, and doesn't count that time as time in which it was there.
  What chorister remembers for that has 256 KiB for each object, so that nobody can fill the object by writing something new each second. What was quiet for longest is forgotten first, and goes to
  the log before that if it waits. The log can have more lines than it needs then, but nothing is missing.
  The rules, webhooks and kinds of chorister itself (`AdmissionRulesMissing`, `WebhooksMissing`, `SchemasMissing`) have the same limit.
  `PodsFromComponents` names pods in production that no component explains, with image, account, how long they are there
  and why nothing explains them. The event also has what they run and may do (`runs`), without the values of variables. A pod that isn't what its Deployment or the like says counts too, also for one more variable or volume (audit log: `UnexplainedPodsFound`, `UnexplainedPodsGone`; those of one Deployment or the like together).
  One more pod of the same Deployment or the like is no news, unless it runs something else (also in a health check), reads other volumes or variables, may do more, has another account, has its token mounted
  or the label by which the policies choose a component. What an operator names after each pod (a claim, a ConfigMap, a Secret, or the name in a variable) makes no difference, if
  the pod itself is named after its owner. The volumes, Secrets, ConfigMaps and addresses of a component always do, whatever the pod is called: whoever makes a pod chooses its name and its owner. A variable or an argument with a number of its own does (the ID of a Spark executor): each new pod is an event then. If a pod is another kind, the event comes again with `changed`, and `runs` has each kind once with the name of one pod (`pod`).
  What is left of a deleted database for a moment, and its backup pods that have ended, don't count.
  That goes by the UIDs of its SGBackups, which chorister notes when the database is gone, whether somebody deleted it before its time or after: a pod that only has the labels counts, and so does one that was made later.
  chorister follows the owners of each pod to its ChoCompute, ChoQueue, ChoCache or ChoDatabase, and compares what its programs are, read and may
  do (containers, variables, volumes, rights, account, names for DNS, health checks, ports of the node), CPU and memory with what the owner says. A pod that has the token
  of its account although its template says no counts too. It doesn't compare labels, annotations, other ports and the node, nor CPU and memory that the component doesn't set. So what a webhook of the cluster adds counts too. A pod that is gone before chorister looks isn't named. If chorister restarts in the seconds
  after a component was removed, it can name pods that Kubernetes is about to delete.
  `LimitsFromChorister` names quotas, LimitRanges, autoscalers and PodDisruptionBudgets in production that chorister didn't make, from
  before the rules or while they were off (audit log: `ForeignLimitFound` with the content, `ForeignLimitGone`; part 1 of the evidence).
  If somebody changes or deletes the quota or the LimitRange that chorister made for a domain, it is back within seconds, and `MadeByChoristerChanged`
  says what was changed, with which program and when (each for its own fields if they were several, and not who only put a label on it later), also if the quota isn't declared any more a moment later. A program isn't named for
  something that was only taken out, because the API server doesn't note that. The same amount written in another way (1000m and 1, 250000000 and
  250M, or less than a thousandth of a CPU, which the API server rounds up) is no change. One that somebody deleted and that a finalizer keeps still
  limits, so it is put right like before, and if it isn't declared any more, chorister takes out what it limits. Whoever writes under the name of
  chorister's program is on record too, as somebody whom nobody knows: chorister goes by the time of its own last write, which it keeps in its status. If chorister stopped after it wrote something and before
  it could save that, and what is there isn't what it wrote, the event says that it can have been chorister itself. What a webhook changes on the way into the cluster has an event that names nobody. The events about network rules
  and about what others made say it in the same way instead of naming chorister's program. Only
  a Role or a RoleBinding that is changed and changed back under that name isn't noticed. Tested with an API server, not on a cluster.
  Anybody with the rights may delete those. Scaling objects of other operators, such as KEDA's ScaledObject, aren't looked for.
  `DatabasesFromChorister` does the same for objects of StackGres that are there for no ChoDatabase, such as an SGStream, which copies a
  database elsewhere, or an SGDbOps (audit log: `ForeignDatabaseObjectFound`, `ForeignDatabaseObjectGone`). An SGBackup counts as chorister's
  by its label. Whoever deletes a database in the foreground (`--cascade=foreground`) leaves its SGCluster there until its pods have gone: for ten minutes nobody is
  accused of that one, which chorister knows by its UID, nor of what StackGres made for it before the deletion. If somebody changes or deletes an SGCluster, SGInstanceProfile, SGScript or SGObjectStorage that chorister made, it puts that
  right and `AlteredObjectFound` names the fields. The same event tells of a change in what StackGres filled into the SGCluster or made itself
  (SGPoolingConfig, SGPostgresConfig, its own SGScript, and the rules of the Roles that its RoleBindings give to the pods of the database): all fields that differ or are gone since then, and who wrote which, also if StackGres wrote something
  else later. It has a hash of each field only (`status.stackGresFields`), so it can't say what it said before. What can be a secret has a
  hash that takes the key of chorister to make, so nobody can try passwords with it. chorister can't put that right, so `AsPromoted=False` names it until it
  says again what it did when chorister first saw it. That first look is in the audit log with who wrote what (`DatabaseFirstSeen`): it can't
  tell what somebody changed before. If StackGres has a new version, chorister takes the new content for right after one report.
  If chorister gets another key, it can't compare what can be a secret either, and takes that as it is. This is in the audit log once (`DatabaseNotCompared`),
  with the fields and who wrote them last.
  If somebody writes the annotation `stackgres.io/reconciliation-pause: "true"` on the SGCluster or an SGScript that chorister made, StackGres leaves the database alone: what somebody changes in what it made
  stays so. chorister names who wrote it, in the same event and in `AsWritten`, for as long as it is there, and leaves it: StackGres' runbook for repairing a volume begins with it, and going on in the middle of that could cost the data.
  It looks at these labels and at this annotation also while it changes nothing of the database. It doesn't look for the annotation on what StackGres made, such as the StatefulSet. Tested with a fake StackGres only.
  A pod on the network of its node reaches every pod there, whatever the policies say. chorister doesn't refuse those,
  because every cluster has some: `chorister admin access` and the evidence list them (part 1 has how many, and which are new in the period), and the ChoCluster puts each new one on record
  (`NodeNetworkPodsFound`), once for each DaemonSet, Deployment or static pod with the same programs, volumes, variables and rights, not for each pod or node, and with what they run and may do.
  It is forgotten a day after its last pod went (`NodeNetworkPodsGone`).
  If a new version of chorister looks at other fields of a pod, it can't compare its record. Then one event of its own (`NodeNetworkPodsRecorded`) lists all of these with what they run now,
  and says that a change by somebody during the update isn't told apart from it.
  `RightsFromMemberships` of the application or sandbox names RoleBindings that no membership
  gives and no database needs (audit log: `ForeignRoleBindingFound`). Until somebody deletes them, they
  give their rights to whoever has a token. `from` in the event is when somebody last wrote who has the rights (or when the Role was made, if that was later), as far as the API server
  notes that. If the RoleBinding is older, `made` says since when it is there. The API server has one time for each program, not for each field, so the rights can be older than `from` if the same
  program wrote something else there later. Without such a note there is no `from`. The evidence says who was added or taken out later, and when. Only the bindings of StackGres are known: those
  of other operators are named too. A sandbox in another cluster is looked at once an hour.
  **What is being deleted counts until nothing is left of it**: anybody who may write a RoleBinding or a policy can put a finalizer on it, and
  then it is still there and gives its rights or opens its ways after somebody has deleted it. The conditions say so with the name of the
  finalizer, and `ForeignRoleBindingGone`, `ForeignNetworkPolicyGone` and `MonitoringGuestGone` come when it is gone. That is so in a whole namespace too, whether somebody
  deletes it or its domain left the application: pods, limits, components and altered objects that are on record stay there and in the conditions until they are gone. chorister finds nothing
  new of these there, because the components go first, and their own pods would look like somebody else's for a moment. The same holds for what chorister itself takes away: a membership ends in the log
  (`MembershipRemoved`, `MembershipExpired` and the like), and a ChoNetwork (`NetworkDeleted`, `closed`), only when no RoleBinding or rule of it allows anything any more.
  chorister takes no finalizer of others away. If one keeps something that chorister wrote and deletes, chorister empties it: a RoleBinding without subjects, a policy that opens nothing and
  goes on closing what it closed, an HTTPRoute on no gateway. So the access has ended, and `HeldObjectEmptied` says which object is still there and why (`held`). If somebody puts something
  into it again, chorister empties it again and the event has that (`found`); in a RoleBinding of a membership that has ended it is a `ForeignRoleBindingFound`. Only if emptying fails too (a webhook of others, for instance) the access goes on: after
  a minute `RemovalHeld` says so, and so does Ready. A policy of an application that nobody declares any more is a `ForeignNetworkPolicyFound` with `held` then.
  With the API server of Kubernetes a RoleBinding emptied like this gives no rights (SubjectAccessReview). What Cilium does with such a policy, and the gateway with such an HTTPRoute, wasn't seen on a cluster yet.
- **ChoDatabase** runs, and a compute reads and writes in it. chorister picks an encrypted StorageClass and makes an `SGCluster`, an
  instance profile and an `SGScript`; StackGres does the rest. All of this was seen with StackGres 1.19.8 on 2026-12-25, unless it says otherwise.
  - **`Ready`** means that a compute can use it: an instance takes writes, and PostgreSQL knows the login in the Secret. That comes about a
    minute after the start. If it isn't so, the message says what is missing, with the latest warning of StackGres. The condition `Applied` says
    whether it runs the way its spec says, and a promotion is `Completed` only then. chorister looks every minute, and at once when a pod stops.
  - **The login** is in the Secret `<domain>--database--<name>-credentials`, with the keys `uri`, `host`, `port`, `database`, `username` and
    `password`. A compute names it in `env` (`valueFrom.secretKeyRef`). Other Secrets it may name are those of its queue and cache, and what
    somebody made for the application. Refused are names that start with `<domain>-` (StackGres' own, such as the superuser's), what a label or
    owner of `chorister.dev` or `stackgres.io` marks, and tokens of service accounts: by the webhook as far as the name says it, and by the
    controller (`SecretRefused`), which then starts nothing. Database and user are called `<domain>-<name>`, at most 44 characters. The user may
    do everything in that database, but isn't its owner and no superuser: extensions have to be installed with StackGres first, and `ALTER DATABASE` is refused.
  - **Two instances:** with `ha: true` StackGres runs a second one, which has to be on another node. While one of the two is missing, the database is
    `Ready` and says so, `Applied` is `False` (`InstanceMissing`), and a promotion waits for both. With a single node it fails after ten minutes (read,
    not tried). Tried with both on the one node of the test cluster, which chorister itself never allows, and one write a second: when the
    primary's pod was deleted, the program could write again after 21 seconds, and when its processes were killed, after 29. No row was lost that
    the database had confirmed. That isn't promised: the second instance gets the changes a moment later (`async`), so when a node is lost with its
    volume, the last moment can be missing. docs/limits.md, each request for a promotion with such a database, and the check of the backups in the
    evidence say so (`SecondInstance` in `internal/validation`). chorister sets no way of copying: `async` is what StackGres takes by itself. A new password, the isolation of the domain and the backup before a deletion work with two.
    Tried once each on 2026-12-26 with two machines and about eight writes a second, no confirmed row was missing on either instance: `ha` for one that runs already
    (the first instance didn't start again, the second had all rows; the first lacks only the rule that no two instances run on one machine until it starts again, and `Ready` doesn't mention that), a new size (writes were refused for six
    seconds when the other instance took over; nobody grew the volume for real, the test only said that it had grown), and a restore into one with `ha`. While the
    sandbox had a database of the same new size, no machine had room for the second instance, and the promotion waited until the sandbox was deleted.
  - **A lost machine:** tried on 2026-12-25 on a cluster with two worker machines, one of them stopped without warning (`docker stop -t 0`),
    with a few writes a second. Few runs on a busy computer, so the times are no limits:

    | What was on the lost machine | What happened |
    |---|---|
    | The primary of two instances (2 runs) | programs wrote again after 53 and 51 seconds, no confirmed row was lost. In the first run the login of another domain got in again too, and the old primary was the second instance 48 seconds after its machine came back |
    | The second instance (1 run) | no interruption |
    | The only instance (1 run) | away until the machine is back, and 45 seconds more. No confirmed row was lost. Nothing starts it elsewhere: its volume was on that machine |
    | Loki with the audit log (1 run) | taking a way to a database away and `admin isolate` worked within two and seven seconds. A new way, a sandbox and a membership waited, and came by themselves within two minutes after the machine was back. The log was complete, without a gap |

    For the first 50 seconds or so `Ready` still says that the database runs: Kubernetes takes that long to notice. Then `Ready` or `Applied`
    names the machine, and `AccessAsDeclared` says that chorister can't check the rules there, and the audit log as well. `admin access` and the evidence
    say it from the first second, because they ask each machine (tried with one that was off and with one that was frozen). Evidence that was
    collected 5, 80 and 350 seconds after the loss passes `evidence verify`. If the audit log is on the lost machine, the evidence isn't
    complete, says so and doesn't pass. An outage of a database in that time gets on record later, once and with the right times.
  - **A machine that never comes back** (`kubectl delete node`, tried once): Kubernetes gives its pods up after about 45 seconds. The only instance of a
    database has no node then, and `Ready` names the machine that has its data. With `ha` the other instance goes on, and `Applied` says it.
    How to give the lost instance a new volume is in docs/restore-a-database.md, "When a machine is lost for good" (tried).
    A single instance gets its backup back by a promotion with `spec.restoreFrom` (tried three times), because its data can't come back: its machine isn't in the
    cluster any more, or Kubernetes doesn't know its volume any more and no pod uses it. The approvers see the time of the backup and what is given up, `DatabaseBeginsAgain` in the audit log has it, and
    chorister deletes only the claims that they gave up. Also when an administrator, with `chorister-parts`
    taken away, deleted its SGCluster after the approval and before the log had that: one `DatabaseBeginsAgain`, and all 22788 rows (tried on 2026-12-26). With a machine that was only off, and with one that came back before the approval, the promotion failed
    and the data stayed (tried). As long as an instance takes writes, or a pod
    has a claim whose PersistentVolume somebody deleted, the promotion is refused (tried; before, it deleted a database that ran). A machine that somebody took
    out of the cluster while it runs counts as gone once its database doesn't say any more that it takes writes, so the
    promotion is refused until its volume is on `Retain`: then the data stays on that disk (tried with `Retain`; the refusal only in tests).
  - **A database that was away** is in the audit log, for production: `DatabaseAway` with since when and why, and `DatabaseAwayOver` with until when and
    which instance takes writes now. Since when is when the primary instance last said that it is one (it does so every ten seconds). `DatabasePrimaryChanged`
    is there when another instance took over, or the same one began anew, without chorister seeing the database away: it doesn't know for how long that was. If
    chorister had it start again for another `size`, the event says so and names the promotion, and else the actor is "unknown": chorister doesn't see what made it go.
    There is none when chorister takes the database away together with its application or its domain.
  - **PostgreSQL that doesn't run** although its pod is ready: Patroni writes that into its pod, and chorister reads it as soon as it changes. `Ready` is `False` then, and it
    counts as away. If PostgreSQL can't start, the message names a full volume as the usual cause, says that chorister can't see that, and gives the
    command that shows it and what helps. Tried with a volume of 2 GB while the bucket was away: PostgreSQL stopped at 03:32:32, chorister saw it 14 seconds later, and the log has one
    event for the beginning and one for the end. With more room alone it was still down five minutes later: before it starts, Patroni tries to send each file that
    waits, and gives each two minutes. 20 seconds after the bucket was back too it ran, with all 307 confirmed rows. Without a primary instance or with a pod that isn't ready, `Ready` says that first.
    There is one event each, also if the log is away meanwhile. Part 1 of the evidence has one line for each database. While it is away, `DataLinks` is `False` (`DatabaseAway`)
    in each application that has a way to it. A database that never ran, or in a sandbox, has no such events.
  - **Another `size`** starts the database again, in a sandbox at once and in production when it is promoted. It is away for 15 to 40 seconds,
    and approvers read that beforehand in `warnings`. While a backup runs, and for up to a minute after that, StackGres takes no change: the
    promotion waits, says so, and its time limit begins when that is over. The webhook and the promotion refuse a size whose volume is smaller than
    the one that is there, or bigger while the StorageClass doesn't let volumes grow (`allowVolumeExpansion`). If the volume doesn't grow for another
    reason, the database runs with the new CPU and memory and the old volume, `Ready` quotes StackGres, the promotion fails after ten minutes, and
    the way back to the old size is open. The volume in that cluster can't really grow: somebody wrote the new capacity by hand. Only a new
    size makes chorister start the pods again. If StackGres says that something else waits for a restart, such as a new version of itself, `Ready` says so too.
  - **A new password** in production: write `<domain>/<database>` into the annotation `chorister.dev/new-password` of the application. A name that
    production in this cluster doesn't have is refused. chorister makes the password once the audit log has who asked
    (`DatabasePasswordRequested`) and the database runs, and takes the name off again. Until then `Ready` says what it waits for. The database takes it
    within about a minute. In that time the old one works and `Ready` stays `True`, but `Applied` is `False` (`NewPassword`), and a promotion or
    another request waits. When the new one works, the audit log says so, with who asked (`DatabasePasswordWorks`), and chorister starts the computes
    of the domain that name the Secret again, a quarter of their pods at a time (at least one) and never fewer than `replicas`, so there has to be
    room for these pods beside the others. If the database is archived or deleted before that, `DatabasePasswordRequestEnded` says so, and the request
    is over: ask again if the database comes back.
    What a program notices: open connections go on until its pod stops. New ones with the old password are refused until the pod is replaced, because
    PostgreSQL keeps one password for each user: with three pods, all of them for 5 seconds and the last one for 17, on a very busy machine 12 and
    24. More pods take about four such rounds (not measured). A pod that starts for another reason just before gets the new password too early and is
    refused until the database has it. So a program should try again when it can't connect, and end open work when it is told to stop. A `job` that
    runs isn't started again, and a `cronjob` has the new password at its next run.
    **Changed by somebody else:** in production, whoever writes into the Secret of the login, into that of a consumer in another domain or into the one with the key of the bucket,
    or deletes one, is in `status.altered` of the ChoDatabase and in the log (`AlteredObjectFound`), with the entries, the program and the time, never with a value or a hash of one.
    That is so too under the name of chorister's own program, because chorister keeps when it wrote last. While it runs it also remembers
    what was in there. Only somebody who writes another password while chorister doesn't run, and then puts the notes of the API server back as they were, isn't noticed.
    Address, user and key are put right at once, and then once a minute until they stay that way. chorister keeps no password, so it can't put an earlier one back: the one that
    somebody wrote opens the database from then on, and the log says so. For a deleted login it makes a new password. If somebody puts a Secret of their own in the place of a consumer's,
    chorister says so and leaves it alone.
    The Secret also says when its password changed, whether that one works and who asked for it (`chorister.dev/password-...`). chorister keeps what it wrote there
    in `status.passwordNotes` and goes by that. So whoever changes such a note, takes it off or puts back an old one of somebody else is on record too, also under the name of chorister's program.
    chorister puts the note right in the same look, and the log names the one who really asked. If a note changes, the programs of that domain can start again once or twice until then.
    In a sandbox, delete the Secret, or write another `password` into it: visible ASCII, up to 128 characters, anything else is
    replaced, and so is what somebody writes into its other keys. Queues and caches have no password.
  - **Backups, in production only:** `spec.databaseBackups` of the ChoCluster names a bucket that speaks the protocol of S3, and a Secret in the
    namespace of chorister with the keys `accessKeyId` and `secretAccessKey` (tried with s3mock in the cluster). chorister starts a backup of each
    database once a day, the first as soon as it runs, and the changes in between go to the bucket at least once a minute while there are any (`archive_timeout`, in an
    SGPostgresConfig of chorister's own; a database that runs already gets it without a restart). After one failed, the next one starts an
    hour later (five minutes, if there is none at all). A backup may take 15 minutes and one more for each GiB of the volume; if that wasn't
    enough, twice that from then on, but at most a day. One whose pod never runs or is lost ends five minutes later. StackGres keeps as many as the
    archive time has days, and then deletes the oldest, in the bucket too. The changes between a deleted one and the next go one backup later.
    Without a bucket there are no backups. When `databaseBackups` is taken out again, the database goes on without a restart, the key of the bucket goes from
    its namespace, and what is in the bucket stays there, for good. That holds for an archived database too. When the ChoCluster names a bucket again, chorister writes it back into the SGCluster
    also of a database that it otherwise leaves alone, because it is archived, is being deleted or lies on a volume that isn't encrypted and has to be, for as many days as before, so that it can get a last one before it is deleted. StackGres goes on with the folder of before, by its sources (tested with a stand-in for StackGres; not yet tried on a cluster). `BackedUp` is then `True` again
    if the last backup from before is still there and the bucket was taken out only after the database was archived. While there is no bucket, `status.unseen` has that last one, so that chorister
    sees if somebody deletes it meanwhile, and `status.lostBackup` keeps what was lost before. If the bucket is back and doesn't answer, `BackedUp` stays `False` (`NotSeen`) and says that chorister couldn't look and why.
    Until it could, no backup counts as the last one, however complete StackGres says it is, and a deletion in production waits (or an administrator gives the data up). The same
    for each new one: it counts only once chorister saw it in the bucket that the ChoCluster names now, so also after that named another one for a while. As long as the bucket doesn't answer about
    a new one, `BackedUp` goes by the last one that chorister saw, and says so. chorister needs its own way to the bucket for that, not only the databases. If the ChoCluster gets another endpoint for a bucket
    with the same name, what chorister saw at the old one counts until the new one answers.
  - If the API server or StackGres refuses the request for a backup that is due, for example because of a quota, `BackedUp` is `False` with `NotAsked` and what was answered. Before, it stayed as it was. Tested with a fake StackGres.
  - **What says so:** `BackedUp` and `Ready` have the last complete backup and where it lies, that one failed and why (the last error of wal-g that says something), that it is older than two days,
    or that there are none. While a database is left alone because its volume isn't encrypted, its backups go on (seen on 2026-12-26 for the last
    one before a deletion; the daily one only in a test). For an archived database, `BackedUp` says how a backup that was running ended, and that the next one comes when
    somebody deletes it. When its SGCluster is gone, is being deleted or names no bucket, none comes: `BackedUp` and `ChangesSaved` say so and why. While it still has a volume, it can be deleted only when an administrator gives the data up.
    When the ChoCluster names no bucket any more, chorister takes it out of the SGCluster. If somebody else does that while chorister tries, or within five minutes after an attempt that got no answer, that counts as done by
    chorister. Once there is a bucket again, or that time is over, it goes on record as a change of somebody else.
    `Applied` of an archived database is `Unknown`, because chorister doesn't look, or `False` without an SGCluster (in tests; not yet seen on a cluster). The audit log has `DatabaseNotBackedUp` with the reason, and `DatabaseBackedUpAgain` when that is over; part 1 of the
    evidence says from when to when. The check `databases-backed-up` fails without a recent backup or when a later one failed, and for an archived
    database whenever its `BackedUp` is `False`. Whoever asks for a promotion
    or approves it reads which database gets no backups, or has a problem with them.
    `ChangesSaved` and `status.changes.until` say up to when all changes are in the bucket. chorister lists the files there once a minute, with the key of
    the backups, and compares them with how far the database is. Each time it counts all of them since the last backup, so it notices when somebody deletes one
    (tried). After another instance took over, a file of the old timeline doesn't count for the new one (tried). It goes only by its own clock, not by
    those of the database's machines. That makes `until` a minute or two older than what is really there. With more than 50000 files since the last backup it says that
    it can't look. So the bucket has to be open for chorister too. At the same time it looks whether the last backup is still there: the note with which it is
    listed, and as many bytes of data as StackGres counted. It opens no file, so it doesn't notice one that was changed. If the backup is gone, `BackedUp` is `False` with the reason
    `BackupMissing`, `status.lostBackup` names it, everything counts from the latest one before it that is there, and chorister starts another one, at most
    one an hour. If only its data is gone, or none is left, nobody can restore the database until then, and both conditions say so.
    The same when somebody deletes the SGBackup, which StackGres needs to restore from it: it stays on record as `lostBackup` and never reads as "no backup yet". If somebody deleted
    the ChoDatabase by hand and then the application goes, chorister still says that there is no last backup, and names the last complete one that StackGres has of it. Neither is tried on a cluster.
    Tried on 2026-12-26 with the whole backup deleted, and with only its data: noticed within 70 seconds each time. Tried too, with six minutes in
    place of the hour: the next backup began by itself when they were over. And with an application that was gone: a restore doesn't start while the latest backup is still listed without its
    data, and begins with the one before once that note is deleted too, with all 8116 confirmed rows. When what was written five minutes
    ago isn't there, or a file is missing in between, or chorister can't look, the condition is `False` and says why, the audit log has
    `DatabaseChangesNotSaved` (`DatabaseChangesSavedAgain` when it's over), part 1 of the evidence has the time, and `databases-backed-up` fails.
    It stays `False` when somebody takes the bucket out of the ChoCluster, or the database is archived: then chorister only doesn't look any more. With a bucket again, it is over after two looks that find all of them.
    A file that is missing in between usually never comes: when the primary's machine is lost while the bucket is away, the other instance goes on
    with all rows, but counts the files of before as sent (tried). A restore then ends before the first of them without saying so: in a trial, where one file was taken out of the bucket by hand,
    1207 confirmed rows of three minutes were missing. So if a file is still missing a minute after chorister found that, `ChangesSaved` is `False` with the reason
    `FileMissing`, and chorister starts a backup, at most one an hour. Tried with a machine that was lost while the bucket was away: about two minutes after it was back
    chorister found the file missing, a minute later the backup began, and after another one `ChangesSaved` was `True` again.
  - **Room on the volume:** with the bucket there, PostgreSQL keeps up to 1.5 GB of files that are sent (`wal_keep_size`) and usually up to 2 GB for its next
    checkpoint (`max_wal_size`), which fits the smallest volume of 10 GiB (by the settings, not measured to the end). While the bucket is away it keeps all of
    them, and each takes 16 MB: at one a minute that volume would be full after about nine hours. Tried with a volume of 2 GB: PostgreSQL stopped, and did
    not start again when the bucket was back and all files but one were sent, only with more room. No confirmed row was lost. So once the files of a file a
    minute would have taken a tenth of the volume (an hour with 10 GiB), chorister sets `archive_timeout` to an hour until files arrive again. Tried
    with four minutes in place of that hour: PostgreSQL took it without starting again, and `AsWritten` stayed `True`.
    It does so too if only chorister can't read the bucket. A database that writes much fills its volume anyway. `ChangesSaved` says that a full one stops it.
  - **Restoring:** `spec.restoreFrom` takes the path that `status.lastBackup` names. A promotion brings it, and production begins with all changes that
    reached the bucket, also with everything else gone, the application too. Only a backup of the same application, domain and
    database is taken, and never over data that is there (for data that can't come back, see "A machine that never comes back"): then the promotion fails and says how to go on, also if only the volume claim is left. With a path that isn't in the bucket the database doesn't
    start, and never begins empty. Approvers see the path first, the events of the promotion and part 3 of the evidence name it, and `status.restored`
    says when it was done. That goes by what the database began with, also if another promotion took `spec.restoreFrom` out or changed it while the backup was still being read
    (tried on a cluster on 2026-12-26, twice, with 1500000 and with 20777 rows: the next request had no warning about it any more, and after its volume was lost,
    the database began again with its own last backup and all 21278 rows). `DatabaseRestored` names the request that brought the backup, also if later ones wanted the same or something else in between (tested only: before, it named the latest or none). chorister notes it on the ChoDatabase when it copies, and on the SGBackup that the database begins with. A sandbox begins empty.
  - **As it was at a certain time:** with `spec.restoreTime` beside it, chorister takes the newest backup in that folder that was complete by then and still has its
    data, and StackGres has PostgreSQL stop at that time (`pointInTimeRecovery`). The request (`restorePoints`), the page, the CLI, the events and the evidence name
    the time and the backup, and `status.restored` keeps both. A time in the future, before the end of every backup, after the last file in the bucket, or behind a missing file is refused.
    Tried with PostgreSQL 16 alone: before the end of the backup it gives later changes too without a word, and if no change after the time is there, it doesn't start.
    chorister can't see that beforehand if the last file arrived after the time, so `Ready` explains it. While the bucket is away, approvers are warned, and
    the database isn't made before chorister could look. Tried on a cluster on 2026-12-26 (StackGres 1.19.8, one instance): two rows deleted after the time were
    there again, later ones not, with a later backup in the same folder and with the bucket away during the request and the approval. The request can't name the backup
    then, so `DatabaseRestored` in the audit log does, once the database runs with it, and part 3 of the evidence shows that under the request (seen on a cluster on the same day). A time without a change after it: PostgreSQL ends with that error again and again, and Patroni leaves `data.failed` and no `initialize`
    note. Not tried: `ha`, and a machine that was lost.
  - **One that never began:** after a wrong path or time, another approved promotion with another `spec.restoreFrom` or `spec.restoreTime`, or without, takes its place, and
    chorister deletes it with its volume claims. The same folder in another bucket counts as another backup, and an SGBackup that an
    earlier try left is written again before the next one begins, so StackGres gets the backup that was approved (tested only). It does so only if nothing says that it ever ran: not chorister's own status and record, not the notes of Patroni and
    StackGres, not its folder in the bucket (the one it was made with: another one in the ChoCluster by now is a doubt), not the age of its volumes, which a StorageClass has to have made for it, and only after a try to start it failed. Any doubt keeps it, and the refusal names the doubt. All of this again right before
    it deletes, and if a doubt comes up only then, the request is `Failed` (`NotReplaced`) with it. As long as chorister can't delete yet because the bucket is away, the request waits without a limit, and
    a promotion that would archive the database waits until it is replaced. `NotReplaced` is only tested. The other two were tried on a cluster on 2026-12-26: with the bucket away for eleven minutes
    the request waited and was `Completed` 65 seconds after it was back, with all 20777 rows. And with the database taken out of the sandbox while its replacement waited, the second request said that it waits for the first,
    and then archived the database with all its rows (the first one is `Replaced`). It doesn't wait for the restore to end, and `status.restored` stayed empty. chorister now looks once a minute whether an archived database runs with its backup, and notes it then (tested only). `DatabaseBeginsAgain` names what is deleted, before it is, also for a lost machine whose SGCluster was gone already. Tried on a cluster on 2026-12-26 (StackGres 1.19.8, Patroni 4.1.5, one instance), after a wrong time and after a path with nothing in it: with the right
    path all rows were there a minute and a half after the approval, and without one it began empty. Refused as they should be: during the first try, with the bucket away, for a database that ran, also while its pod was gone, and
    for an older request from before it ran. The Endpoints of Patroni can't be deleted by hand, `chorister-services` refuses that for administrators too. If the bucket is away when such a
    promotion is approved, it waits (`DatabasesSettled`), changes nothing, and goes on by itself. The approval is only for the beginning that the approvers read: while chorister deletes on it, a promotion
    with another one waits, so production can't begin empty in place of the approved backup. Both tried on a cluster on 2026-12-26, also with the bucket away only once the deletion had begun: all rows were there, by count and checksum. While it waits like that, `Ready` says
    that it hasn't begun again yet, and that chorister can't look into the bucket. Not tried: `ha`, and a volume that an administrator made.
  - **A few rows, while it runs:** chorister does nothing for that. What an administrator can do is in docs/restore-a-database.md, tried on the same day.
  - **Before a deletion** of an application, a domain or an archived database, chorister makes a last backup of each database in production that goes
    with it. Only one that began after somebody asked for the deletion counts, and only once it is complete in the bucket. Until then no namespace
    goes, and `Ready` is `False` (`NoLastBackup`) with the names, how the backup is, and what to do. While it can't be made, because the bucket is away or the
    database doesn't run, it waits for as long as it takes, and starts again five minutes after one failed. The way of the database to the bucket follows the ChoCluster meanwhile, also to
    one that is named again or for the first time (tested with an API server only). A database that can get none, for example without a
    bucket, isn't deleted: the webhooks refuse it, and if they were off, chorister waits. They name the last backup that chorister made, and a later one that somebody made
    by hand, which doesn't count: anybody could have written that it is complete. An administrator gives a database up by name, in the
    annotation `chorister.dev/delete-without-backup` of the application (`<domain>/<database>`), and chorister takes the name off when it is gone. That
    counts for the database that is there at that moment, and never for a later one with the same name. It takes the webhooks: without their note of who it was
    and of the UIDs, nobody has given up anything. For about a minute after
    an archived database was deleted, its volume is still there, and deleting the application is refused as if the data weren't saved. The event
    of the deletion (`DomainNamespaceDeleted`, `ArchivedComponentDeleted`) and part 1 of the evidence name the last backup, or who gave one up and when.
    That is one event with the person: the SGCluster that chorister deletes with the database and the claims that Kubernetes collects after that have none
    of their own (seen on a cluster at six regular ends on 2026-12-25). Those that somebody deletes by hand do.
    Tried on 2026-12-25 with an SGCluster that an administrator deleted, with `chorister-parts` taken away, just before the database: two events, one with the person who deleted the
    database, and one for the SGCluster with the actor unknown. The database then came back from its backup with its rows, on a busy machine, and no alarm followed.
    If somebody else's finalizer keeps the database after that, its `Ready` names it, and after ten minutes `ArchivedComponentDeleted` says that the
    SGCluster is gone and the database is still there (not tried in a cluster).
  - **Its way to the API server:** the network policy `databases` lets the pods of a database, and of nothing else, reach the Kubernetes API server on
    its own port, because Patroni keeps its state there. The way is in the access matrix. While a domain is isolated it is closed too, so its database
    stops within about 30 seconds, also for its own domain, and says so in `Ready`. Afterwards it works again within seconds, with its data.
- **ChoCompute / ChoQueue / ChoCache / ChoStorage** → Deployments/Services/
  PDB, NATS and Dragonfly StatefulSets, PVCs. No buckets.
  NATS, Dragonfly, kube-bench and the monitoring stack run in a fixed version, held by its digest
  (`internal/controller/images.go`), so a tag that somebody moves changes nothing. A cluster without internet
  needs them in its mirror with all platforms, or the digest is another one. Only a version that the ChoCluster names in
  `observability.versions` has no digest, unless it is written there: `3.5.5@sha256:...`.
  Their pods meet the "restricted" pod rules that the namespaces enforce. So an
  image that starts as root, or names its user instead of giving a number, needs
  `runAsUser` in the ChoCompute. `Ready` of a ChoCompute, ChoQueue or ChoCache
  means that its pods run, and otherwise says why not. For a cron job it only
  means that it is scheduled.
  chorister tells a cache and a queue how much memory their pod has. Dragonfly takes 80% of the limit for data, then it refuses to write
  and goes on answering, and at 90%, everything counted, it refuses as well. It gets no more threads than the limit has CPUs, and one for
  each 256 MiB at most. The pod is ready when it has loaded what was saved. NATS stays within 80% if it can, and streams in memory
  hold 60% together, then it refuses more of them. Streams on the disk get three quarters of what NATS finds free there. Tried on
  2026-12-26 with both images in Docker: a small cache was filled up, saved, started again and filled with
  values of other sizes. On a cluster (cgroup v1) the update that brought this: a small cache with a volume kept its 5000 keys and had 204.8 MiB for data, and a queue
  its 100 messages, with 153.6 MiB for streams in memory. There too, two small caches filled up refused to write after 228000 keys of 1 kB and went on reading and
  deleting, one of them came back with all 228342 keys six seconds after its pod was deleted, and a queue refused after 153 MiB in memory and still took messages for its
  disk. Nothing restarted. A cache without a volume begins empty, as after each start. What isn't counted can still end them: many large values on their way at once, such as 400 of 1 MB in a
  small cache, or streams in memory full of messages of less than about 200 bytes. Without a limit in `resources` both go by the machine.
  A job runs again when its image, command, arguments, environment, resources or user
  are edited, also by a promotion. The version before is stopped first if it still runs,
  so an edit can interrupt a migration.
- **Sandbox → promotion flow** → `apply` targets sandboxes only (no prod
  path exists in the CLI) and tries the whole file on the server before it writes anything. It refuses
  a file that has a key twice in one document, as when a `---` is missing, and names the line. It refuses
  a field that doesn't exist, such as `replcias`, with its name, also when only the chorister in the cluster doesn't know it. Then
  `ChoPromotionRequest` approval state machine, resource copy to production, orphan archival with a 30-day retention floor.
  A ChoCompute or ChoNetwork that the sandbox no longer has is deleted from production.
  A database, queue, cache or storage that it no longer has is archived, with its data. The request
  (`status.content.archives` and `removes`), `approve`, the web UI and the audit log show both
  before the approval: first what is archived and until when it is kept at least. What isn't shown there stays as it is.
  A cache that gets fewer instances, or keeps nothing on a disk any more, leaves volume claims behind. They are kept like something
  archived, for the same time from that promotion. The request (`leaves`) says so, and `status.volumes` of the application has the
  time (`deletableAfter`). After it, chorister marks the claim and anybody with the rights may delete it. If the instances come back
  before somebody does, they find their data, and the request says that before the approval (`startsWith`), like the events about it. The
  same goes for anything that starts with data that is there already: something that comes back from the archive, or something new
  with the name of an earlier one ("ChoQueue/jobs starts with the data of ..."), but not for databases: a new one isn't made (`NotCreated`)
  until the SGCluster and the volumes of the one before it are gone, about a minute after that was deleted. If that
  changes before the promotion starts, it fails (`OldDataChanged`). If production is in a cluster of its own, nobody keeps a record
  of volumes there: the request shows both all the same, but such a claim gets no mark.
  A promotion that archives something while a compute in production goes on using it fails before anybody approves
  (`ArchivedDependency`, with the names). A use is seen where a compute names the Secret or the address in its
  variables, command or arguments. Nothing in a compute can name a ChoStorage yet.
  So does one that archives what another domain uses: one whose `consumes` names it, one of another application
  with a link to it that this one agreed to, or one of those whose compute in production names its address.
  A `consumes` or a link counts only on the port of its kind (5432, 6379 or 4222): on another one, or in a restricted domain, nobody gets to it.
  It also counts only while it is open: not while it waits for approval, nor when the other application is a new one with the name of the one that was approved.
  The other way round too: a compute that newly names the address of something that such a domain has archived.
  A promotion is `Completed` when the copied resources run in production. Until
  then it stays `Executing`, and the condition `RolledOut` says what it waits for. If a later request puts its own content into the domain in the meantime,
  the first one ends as `Replaced`, with the name of the later one (audit log: `PromotionReplaced`).
  After 10 minutes it is `Failed`; the copied resources stay in production. While a backup runs or a database is replaced, that time doesn't count. So is a
  promotion whose image somebody else changed before it ran. It waits for a database until a compute can log in. For
  storage nobody checks whether it is there, and the message says so.
  What counts are the rules of the application when it copies: stricter ones and an isolation
  end it at once (`PolicyChanged`, `DomainIsolated`), also after it was approved. An isolation also
  stops it between two resources while it copies. A promotion that ends halfway says what is in production
  as approved and what is missing; a new one does the rest. While the
  audit log doesn't have the latest change of the application or of an approver's membership, the promotion waits (condition
  `ChangesRecorded`). The events name the generation of the application whose rules let it through.
- **What was approved is what runs**: when the controller first sees a request,
  it records what the sandbox holds in `status.content`: kind, name and image
  of every resource, and a hash over their names, labels and specs. Approvals
  are refused until that is there. `approve` shows it and asks for `--confirm`,
  the web UI lists it, and every promotion event names it. If the sandbox has
  changed since, the request fails and has to be made again.
- **Approvers see what changes in production**: `status.content.changes` has every
  field of every component that the promotion writes differently, with the old and
  the new value: image, variables, command, limits, labels, and any field that a later
  version adds, because the comparison knows none by name. `promote` shows it to
  the requester, `approve` and the web UI to approvers; the events and part 3 of the evidence
  have it too, but of variables, commands and labels only that they change. Components that stay the same are only counted. What looks like a
  secret is hidden, and a new value of it shows as "another value, but not shown".
  That goes by names and usual forms: a password in a variable called `COLOR` is
  visible. Long values and lists say how much they leave out. If another promotion or an
  administrator changed production in the meantime, so that this one would change something
  that the approvers don't see, the request fails with `ProductionChanged`.
- **What is approved is a digest**: an image tag is replaced by its digest when
  the request is first seen (`name:tag@sha256:...`), with the pull secrets of the
  sandbox's `default` service account. That is what is approved, recorded,
  scanned, copied to production and run, whatever the tag stands for later. If the
  registry doesn't answer, a `standard` or `regulated` request can't be approved
  and shows why in the condition `ImagesResolved`; an `essential` one goes on with
  the tag, and the condition, `approve` and the event detail
  `imagesWithoutDigest` say so. An HTTP proxy in the environment of the
  controller is used; a registry has to have a certificate the controller
  trusts.
- **Private images** are scanned with the pull secrets of the `default` service
  account: that of the sandbox for a promotion, that of the production namespace for
  the daily scan. An administrator puts them there, in both, because a promotion doesn't
  copy secrets and production needs its own to start the image. trivy gets only the login
  for the registry of the image, in a file that only the controller can read, in memory
  (`/dev/shm`), and that is gone after the scan. A new pull secret is used at
  the next scan: after a failed one, within the hour, or at once with `admin scan`.
  An address with a login in it (`user:password@registry/app`) is refused, with a hint at pull
  secrets. If one gets in while the webhooks are off, conditions, log and scans show `***` there.
- **Approval integrity** (2026-08 hardening):
  - CLI `approve` derives the approver from the authenticated caller
    (SelfSubjectReview) and the role from the caller's own active
    `ChoDomainMembership`. The `--approver`/`--role` flags are gone.
  - An approval by a role that the application's `allowedRoles` don't count is
    refused with the roles that count. CLI and web say so before they send
    it, if the approver may read the `ChoApplication`; else the webhook does.
  - The requester can never approve their own request, and no service account can: it takes a person. Each identity counts
    at most once (enforced in CLI, web, controller counting, and webhook).
  - An approver whom the requester made with a membership after the request doesn't count, also if the requester only
    changed that membership then. If they did it before, the approval counts, and `status.approvals[].remark` and the event
    `PromotionApprovalGiven` say so. Only the event names the membership and who wrote it: members of all applications in the namespace read the request. A service account that asks and writes the memberships too (GitOps) gets the same remark, whenever
    that was. If chorister doesn't know who wrote a membership, it counts for nobody until it is made again.
  - Whoever changed or deleted something in the sandbox since the last promotion from it was completed can't approve the next one,
    also if somebody else asks for it. chorister keeps the names in `status.editors` of the ChoSandbox and puts them
    into the request (`status.content.editors`), where the approvals are sealed with them. A membership that such a person wrote after their
    first change doesn't count either. If a service account changed the sandbox, or somebody while chorister's webhook was off
    (`unknown`), an approval counts with a remark that says so, because nobody can tell who it was. Tested with an API server, not on a cluster.
  - `status.editors` has a seal, together with the record of what is in the sandbox. If somebody takes their name out while the webhooks are off, or
    puts an older status back, chorister adds `unknown`, so approvals get that remark until the next promotion is completed, and the log gets
    `SandboxEditorsRefused`, which part 1 of the evidence shows. A ChoNetwork whose finalizer somebody took away counts as that, too. One that was deleted just before a
    request for a promotion doesn't any more: before, 3 of 120 on a cluster, now none of 160 with a request every half second, while one whose finalizer an administrator took away still does.
    Nor does a sandbox that somebody deletes and makes again under the same name at once: it waits until the earlier namespace is gone, and its condition Ready says so (tested with an
    API server, not on a cluster yet). It doesn't tell that a sandbox was made long ago if its whole status and its namespace are gone.
    A domain that is put back into an application while its namespace still goes waits the same way: Ready of the application is `False` with
    `NamespaceGoes` until chorister has made a new one, the rest of the application goes on, and memberships there wait (tested with an API server, not on a cluster yet).
    If somebody changes or deletes a component while the webhooks are off and writes that somebody else did, that is `unknown` too: such a note has no seal.
    Tried on a cluster on 2026-12-26 with an edit and a deletion: the log has `unknown` for both and the invented name as `claimed`, the approval got its remark, and part 1 of the
    evidence says that nobody can tell whether somebody approved their own change.
  - `status.content` of a request has a seal of its own (`status.contentSeal`). If somebody takes their name out there while the webhooks are off, the webhook
    refuses every approval, and the request fails with `ContentRefused`. So does one that is open during the update that brought this seal: ask again.
    On a cluster, also one that somebody asked for with the new version already, three seconds before the new controller had updated the kinds: it works for about five
    seconds with the old ones, and the API server drops the seal.
  - The ChoPromotionRequest validating webhook intercepts **status**
    subresource writes: appended approvals must name the authenticated
    admission user, must be backed by a live membership holding the claimed
    role, and existing approvals are append-only.
  - `spec.requestedBy` must be the user who creates the request, and the spec
    can't change afterwards. The webhook notes that user in the annotation `chorister.dev/asked-by`, with a seal, and keeps it. A request made while
    the webhooks are off has none: whoever made it can have written another name to approve it themselves. The audit log says then that `unknown` asked,
    with the name as `claimed`, nobody can approve it, and it fails with `RequesterUnknown` (tried on a cluster, part 1 of the evidence names the request). So does one that waits during the update that brought this: ask again.
    Seen on a cluster: all eleven that waited failed so, once each. The reason that such a request shows doesn't name the update: it says that the note "did not come from chorister".
    What was deleted in a sandbox and not in the log yet when the update came is there once, by `unknown` with the name as `claimed`. After it, no event of a sandbox, a promotion, an approval or
    a deletion named `unknown`, also with `generateName`.
    A rejection names the authenticated user in
    `status.rejection` and needs a live membership in a role that counts, as an
    approval does; requesters may withdraw their own request whatever their role. Nobody but the controller can
    set any other phase or status field.
  - **Only what the webhook admitted counts**: it puts a seal on each approval and rejection it lets
    through, over the person, the role, the time, the request, what the request covers and the
    generation of the application whose rules applied. The key is in the Secret
    `chorister-seal-key` in chorister's namespace; the controller makes it. What somebody writes into
    the status while the webhooks are off has no seal: the controller takes it out, says so in the
    condition `DecisionsAdmitted=False` and records `PromotionApprovalRefused` or
    `PromotionRejectionRefused` with the name that was used, which part 1 of the evidence shows. That isn't proof that somebody
    forged it: what was sealed with a lost key looks the same, so the event says when the key was made. The person named can then still decide.
    A request marked as rejected like that ends as failed. If the Secret is lost, open requests need
    their approvals again. Without webhooks (`ENABLE_WEBHOOKS=false`) no approval counts.
  - A membership that is being removed or isn't valid no longer allows
    approving, and one whose latest change the audit log doesn't have doesn't yet.
    Rejecting doesn't wait for the log.
  - **An approval ends with the role it was given in**, until the promotion copies: when the membership
    ends, is deleted, stops being valid or gets another role. It is taken out, the condition
    `ApprovalsStand=False` says whose and why, without the name of the membership or of who wrote it, and the log has `PromotionApprovalEnded` with these names. A pending request then waits for
    another approval, also by the same person once they have the role again. One that was approved
    already fails (`ApproverLostRole`), unless enough others are left.
- **Production RBAC lockdown**: memberships bind the member's role only in
  sandbox namespaces they own; the production (domain) namespace gets a
  view-only binding for every role including org-admin. Legacy full-role
  bindings in production are actively removed.
- **Rights for promotions**: a membership also gives its holder a Role in the
  namespace where it is itself (`cho-system`): read promotion requests, create
  them unless the holder is a viewer, withdraw their own, and approve or reject others if
  the application's `allowedRoles` count the role. For that they may write the status of
  requests, and the webhook decides what they may write there and in which. Nothing else
  there, but they can read their own membership and their own sandboxes. RBAC can't tell applications apart, so members see
  the requests of all applications in that namespace.
  In the namespaces of domains and sandboxes no person can change a Role, but an administrator can change this one, with the admission rules on too. chorister puts it back as soon as it sees that, and `MadeByChoristerChanged` has what was changed and with
  what. A rule against it would promise more than it holds: administrators have to be able to give each other rights in `cho-system`, so a second RoleBinding beside it would give the same, and the evidence doesn't show who has those.
  Creating sandboxes, applications and memberships stays with platform admins, and so does destroying a sandbox, also
  for its owner. `sandbox destroy` says so.
- **Editing in the own sandbox**: chorister's component kinds are part of the
  Kubernetes roles `edit`, `admin` and `view`, so a developer can `chorister apply`
  to their sandbox and read production without a role made by hand.
- **A sandbox that nobody uses** is removed after `policy.sandbox.maxIdleDays`. A webhook notes in
  `status.lastApplyTime` when somebody makes, edits or deletes a component there, with any tool,
  and refuses the change if it can't. For at least a day before the end, the condition `IdleWarning` says
  when that is; the owner sees it with `chorister sandbox status`. What chorister can't know
  doesn't count as idle: the days start again when the configurations of the webhooks were changed or
  taken away, also by a new version of chorister with other webhooks. Without webhooks or a
  ChoCluster, and on another cluster, no sandbox is removed, and `IdleWarning` is Unknown.
  Another number of days, another budget and money that a sandbox of the same domain leaves count within seconds; for what
  changes on another cluster it takes up to an hour.
  Running pods, `kubectl exec` and traffic don't count as use.
- **Access that ends**: when a membership is deleted, expires, changes identity,
  role or domain, or stops being valid (it has no `expiresAt` and its domain turned restricted
  or its application regulated, its domain was removed, its application is deleted), its RoleBindings are deleted in every namespace. A
  finalizer keeps a deleted membership visible until that has happened. Who saves a membership without
  `expiresAt` where it needs one gets a warning, and its `Ready` is False (`ExpiryRequired`).
  None of it waits for the audit log, and an end is kept to the second also when the last try
  failed. When a sandbox gets another owner, the rights of the old one in it end before the new owner is on record.
  Rights in an idle sandbox end the same way; its namespace goes once that is on record.
  Each RoleBinding carries the namespace, name and UID of its membership, so one
  of the same name in another namespace isn't touched. Whoever changes or deletes one, or the Role for promotions in the
  namespace of the membership, where no admission rule is about it, wakes chorister: a second later it is as declared, and
  `MadeByChoristerChanged` in the audit log says who was added or what the Role allowed, with which program and when, also if
  it was changed back or the membership ended meanwhile. If the status can't be saved, chorister takes the access away
  all the same, gives it again only once it can, and has the event then (after a restart in between it is lost). Tested with
  an API server, not on a cluster. New access waits until the audit log
  has the change it comes from, also one of the application (a role that counts, a domain that
  is no longer restricted: `Ready` is False, `WaitingForAuditLog`) or of a sandbox (its owner:
  the message of `Ready` names the sandbox). While the application changed although nobody edited it, the reason is `ChangedWithoutEdit`: the
  log has that, and access waits until somebody puts it right. A later end counts once the log has it: until then the
  access goes at the one on record, and comes back after.
  A member of a new application waits until the namespace of the domain is there (`WaitingForNamespace`). The event about the access
  names who asked for it, also if chorister had to refuse it first and gave it later.
- **`chorister setup`** installs all of chorister from the binary alone: the objects of
  `config/default`, then the ChoCluster `default` if there is none. It needs a cluster administrator
  and checks that and the requirements before it changes anything. It ends when the API server reaches the webhooks, the new controller
  has taken over the work from the one before it and the audit log takes events. If the log doesn't within two minutes, for example because no node
  can pull the image of Loki, it says that the log isn't there yet, though not why, and ends without an error. What was the quick start of the README then ran on 2026-12-26, but for the build of the image, on
  an empty Kind cluster with a plain Cilium. Run again, it changes nothing; a newer one updates, and puts back rules that
  are missing or changed. An existing ChoCluster stays as it is, and so do the image, replicas, arguments,
  environment and resources that people set on the controller's Deployment (`--force` puts
  back all but the image). Any other change to that Deployment stops it. `--dry-run` says what it would do.
  Objects that only an older version had are named and stay.
- **`chorister uninstall`** deletes what setup installed, after `--confirm`. It refuses while anything
  is declared or a namespace of an application exists, lists what, with the commands that delete it, and says so if all of that is on its way out. The namespaces of chorister
  and of the monitoring stay with the audit log, and it prints how to collect evidence from there and how to delete them.
  `admin evidence collect` and `admin audit` then take the log from `--loki-url`.
- **Certificate of the webhooks**: chorister makes it itself, keeps it in Secret
  `cho-system/chorister-webhook-cert`, tells the API server to trust it and renews it 30 days
  before it ends. cert-manager isn't needed. To renew it at once, delete the Secret. The metrics
  use the same one.
- **Validation**: 15 validators + 13 fail-closed validating webhooks
  (wildcard egress rejected, unauthenticated internet routes rejected,
  compliance escalation rules, dependency cycles, retention floor).
- **CLI**: ~70 commands including a real OIDC device-code `login`, and
  `serve`, which hosts the local web dashboard (`internal/web`).
- **Access matrix**: `admin access --app X` compares declared with allowed
  paths, for NetworkPolicies and both kinds of Cilium policies, and fails on what
  is open and not declared or can't be judged. A domain that was taken out is in it until its namespace is gone: while
  chorister makes the last backup, only what its databases need counts as declared. Compared with real traffic on
  Cilium 1.18 for 21 hand-made policies. Between two machines on 2026-12-25: 34 pods of three applications and
  their sandboxes, on both, tried 3230 connections: to each other on a declared and another port, to services, the
  Kubernetes API, the machines, and two hosts outside by name and by address. Open was what `admin access` calls declared and
  nothing else. A link that only one of two applications declares was closed, whichever it was. Not compared with
  traffic: the gateway. Whether Cilium enforces them at all is
  read from the logs of its agents (Cilium 1.18), which list the settings they started with. For
  that, chorister may read logs in `kube-system` and nowhere else. Logs get cut, so it keeps
  the settings that matter in `status.cilium` of the ChoCluster, sealed: under 10 kB for 200 nodes. What
  somebody else writes there doesn't count, and the audit log gets `CiliumSettingsRefused`. The controller compares every
  application about once a minute (`AccessMonitor`): condition `AccessAsDeclared`, `status.access`, and
  `AccessDifferenceFound` / `AccessDifferenceGone` in the audit log, once for each reason and not
  for what is over within a minute or two, nor for a path that chorister itself keeps closed until the audit log
  has what declares it. It reads the cluster once for all of them. With 50
  applications of 5 domains and 750 pods a round took 1.5 s and 1.6 s of CPU time. It grows with the
  square of the number of applications, and never takes more than a tenth of the time.
- **Evidence bundle**: `admin evidence collect --app X` writes the access matrix,
  policies, promotions, memberships, scans, compliance checks and the raw audit
  log of a period, with checksums and a summary for people without knowledge of
  Kubernetes. It begins with the answer to "were only declared links open?", now and in the period, and names the time for which
  nobody can say it. Then comes what is wrong now, one line for each cause, then what
  was and is over, then what couldn't be checked. What happened several times is one line
  (how often, how long in all, first and last), and part 8 has every single time. Tried on a real cluster. It shows the state at
  one moment; only the audit log covers the period. The top says how often chorister compares, and what no bundle can show.
  The answer at the top names each open path (at most three) with from, to and how long. A path that took two network policies, one that lets
  out and one that lets in, is one line, open while both were there. chorister compares within seconds after a policy of somebody else comes or
  goes, so a path that was open for a minute is on record; one that was open for about ten seconds or less may be there only as the policy.
  Nine changes that an administrator made past the rules were tried on a cluster on 2026-12-26; CHECKLIST.md has what the evidence still lacks.
  A log of 100,000 events with 20 applications and 2,000 requests took 10 s to become a bundle and 10 s to check, with up to 870 MB of memory (measured with
  made-up events, without the time that Loki takes to send them). That grows with the length of the log, and not with its square.
  An application with thousands of requests of which none was ever carried out, all from one sandbox, still takes the square: each of them copies all changes before it.
  What was wrong or not known in the cluster and over before the application was made is one sentence in part 1, with the number and the kinds, and has a part of its own near the end. It counts neither in the
  first lines nor in the answer. If there was an earlier application with that name, everything since that one was made counts.
  The answer for the period is a plain "yes" only for the time in which chorister looked: it isn't if chorister was away, lacked rights or couldn't check
  every path, if its rules, webhooks or kinds were changed, or if the audit log has a gap. One table of tests has each of these.
  A table in part 2 says which links between domains and applications were declared or taken back in the period, by whom and when, and between
  which times each can have been open. It comes from the audit log alone, so links that are gone are there too. It says what
  the log can't tell. If chorister found a link closed, or something open after it was taken back, the line of that link says from when to when: the one
  whose program and port the event names, not another link between the same domains. Seen in a bundle of a real cluster.
  Somebody can take a link back and declare it again before chorister has written either, because the audit log was full or chorister didn't run. That is one event,
  and it says what was taken back, by whom and when (`takenBack`), and what is in force after it (`inForce`). So the table has a line for each time the link was open. (tests; not tried on a cluster)
  Part 4 says the same of access: which role of whom was gone from when to when, who took it away and who gave it back, and also of the owner of a sandbox.
  Who was only declared, and taken back before the log had that, has the line "Nobody had it", an owner of a sandbox too.
  chorister takes such rights away at once, also while earlier events wait for the audit log, and notes that behind them (`MembershipReplaced`, `MembershipExpired`,
  `SandboxOwnerRemoved`), once. What the membership says by then comes with `MembershipGranted` when the log has room. So a role that was taken away and given back
  meanwhile is there, and so is an end that came while a later one waited. If chorister didn't run, nothing was gone; then part 4 says who took what back in the object (`takenBack`).
  Tried on a cluster on 2026-12-26 with a full log: a developer made viewer and developer again, an end that was moved after it had come, and a sandbox that changed hands and back. `kubectl auth can-i` said no
  in between, and part 4 had a line for each with both times. With chorister stopped instead, only in tests.
  While that waits, `kubectl get` shows `Expired` once the end has come, and `Waiting` if somebody changed the role, the person or the domain: what the new role gives isn't there yet, and what both roles
  allow in production goes on. Another role was tried on a cluster with Loki away: `kubectl auth can-i` said no in the sandbox and yes in production, and all was there again when the log was back.
  The rest is only tested.
  It says of each link who approved it, and which still wait. One that is in force without an approval in the log, or that somebody
  approved who had changed the application, is wrong (part 1).
  The summary is there as a page (`SUMMARY.html`: one file, no scripts, nothing from elsewhere) and as Markdown. On a narrow screen each row of a table
  is a list of its own. Looked at on a wide and a narrow screen and as a PDF, in Chromium. The page is made from the
  Markdown, both are among the checksums, and `verify` makes both again. Its last part says how to check the bundle.
  `admin evidence verify` checks one offline, with a digest or an Ed25519 key that
  the auditor got in another way, and says what it doesn't prove. Without either it
  fails as `Unverified`. Both compare who
  asked, who approved, role, checksum and images in the requests with the audit log.
  Part 3 says what each request changes, archives and removes in production, which volume claims it leaves behind and which old data it starts with.
  Part 3 has who changed the sandbox beside who asked and who approved, and behind an approver what chorister remarked about them. The first
  answer says for how many approvals of the period chorister checked that whoever gave it didn't ask and isn't on record as having changed the
  sandbox, for how many it doesn't know everybody who did, and how many have a remark. It goes by the events: if they don't have
  who changed the sandbox, as before chorister looked at that, it says that they don't show it.
  Part 3 also names, from the audit log, what each of them changed there. It says so when an approver is one of them, which can only
  be from before that check. That is wrong (part 1) only if the application asked for two or more approvals
  and too few are left without theirs.
  For an application that was deleted, the bundle is made from the audit log alone: who deleted it, what
  happened, who approved and who had access. It says what can't be shown any more, and `verify` accepts it only
  if the log in it has the deletion, in a line that chorister wrote for sure. A line that somebody added to Loki, or one missing before the
  deletion, is named and doesn't stop the bundle; one missing after it does. That is tried with tests, not on a real cluster yet.
- **No secrets in the log or a bundle** (`internal/redact`): values of environment
  variables, commands, headers, annotations and logins in addresses are replaced by
  `***` before an event is written, and in the files of a bundle. Names stay. The commands
  and arguments of a Deployment, pod or the like that somebody changed or made past chorister are shown, because they are what ran, but not those of a
  component (ChoCompute) that nobody promoted. In them, what may be a secret is hidden up to the end of its word (`redact.Command` reads
  them like a shell does): `NAME=value` if the name sounds like a secret, what comes after `-p`, `-u name:` and the like, logins in addresses,
  headers, and the word that some programs take as the password without any name (`rabbitmqctl add_user app x`, `redact.places`).
  docs/evidence.md says what it can't recognise, such as a password that is only a word of its own. In
  free texts only the usual ways to write a password or token are recognised, also in a sentence: `password: x`, `the password is x`. There the word
  after the name decides, so that `password: not set` and the names of Secrets stay (`redact.prose`).
  In JSON each string is looked at on its own, so nobody can write something into one that takes others away
  with it, and a spec that the evidence can't read is named in part 1 as not known.
  Where a text names several things (fields, people, rules), each is cleaned on its own first, and one that looks like the beginning of a password,
  such as a variable with the name `token:"`, gets a quotation mark at its end, so that it hides nothing after it (`redact.Join`, `redact.Sprintf`).
  SQL is read piece by piece, so that a comment or a text in it such as `'password=x'` hides no statement after it. In a file of a ConfigMap that
  is neither SQL nor a script for a shell, the rest of a line after such a name is hidden still, also if it is a program.
  `echo x | sudo -S sh` hides x, although a shell may run it if sudo asks for no password.
- **Audit**: events go to Loki synchronously, fail-closed once Loki has taken
  a first one; until then to stdout, delivered later (`--audit-sink=auto`).
  Started without the log it had (`--audit-sink=none`), or with another Loki that doesn't have the last event, chorister goes on as if
  the log were down, unless `spec.withoutAuditLog` of the ChoCluster says otherwise. A time without a log, allowed or from
  before the first one, is on record afterwards (`AuditLogOff`) and in part 1 of the evidence. Tried on a cluster on 2026-12-25.
  Events are chained by hash; `admin audit verify` finds changes, a missing
  start and events the cluster never wrote. A check of a period also looks for the last event before it, so the first ones of the period can't be taken out unnoticed (without a cluster). A clock that was set back while the period began isn't taken for missing lines (without a cluster). A line that somebody adds takes no real event out of the evidence and replaces none (tested with 20 sorts of lines, without a cluster). That also holds for one from before the period with a number whose real event retention has removed:
  the evidence reads the whole log back to it, 4000 lines in 3 s with a real Loki 3.5.5, and relies on nothing that the end of the log doesn't lead to. In the period it counts what stands before a gap, and says that it isn't proven. Such events end nothing that is wrong. Where one gives access, approves a request or a link in force, makes the rules easier, or differs from a request in the cluster, the evidence names whom or what that is about, as not proven. If the log says nothing at all about what is in force, or about an isolated domain, part 1 names it, for a link with the request and the approvers that the cluster has (without a cluster). If a line is missing where something would stand that takes an accusation back (a promotion that was done before, a new sandbox, an approval, who gave access), part 1 doesn't accuse: it names the person, what it is about and the missing line under what nobody knows. That holds for each single line of a log of 49 events that was taken out or changed, also if the period begins later, and whoever takes out one line of 12 sorts of wrong things is still named, and of 6 more unless it is the only line that says it (without a cluster). Neither they nor lines with a number from before there was a Loki take an accusation out of part 1, also if they say that a request was asked for again or replaced, or that the application is in another namespace: then at least the name stands under what nobody knows (18 sorts of wrong things with random added events, 3000 logs of each, without a cluster). It can't tell Loki's retention from
  somebody who removes the oldest events, so that fails until it is accepted. If the retention was stopped halfway, older lines are left while newer ones
  are gone (read in the source of Loki 3.5.5). The check fails then until its next run, and accuses nobody. It
  names the oldest event left and when it was filed, to compare with the retention.
  The log is read day by day, with retries and progress on stderr. 90 days with 50,000 events, read and checked:
  5 to 6 s with chorister's own Loki, 53 s with Loki's default settings. Tried on 2026-12-25 with Loki 3.5.5 on a busy machine
  with 4 cores. Before, a log of more than 1000 events could lose some while it was read, and count as tampered with.
  With Loki's default message size (4 MiB) and long events the check ends too: 300 events of 20 KB took 65 s, of which 60 s
  are one question that Loki never answers (it ended in an error before), and 30 events of 256 KB 22 s. Tried on 2026-12-26 with the same Loki.
  A Loki that is only slow for a moment is asked for fewer lines at a time, and for more again once it answers: 1500 events are 47 questions if
  it is silent 4 times first, not 3037. If the event before a period is missing in a log of 5 years, the check finds that out with 139 questions, not
  1953. Both with a stand-in for Loki, no real one.
  Loki asks for 100m CPU and 256 MiB, so that it goes on while other pods use up the node. Grafana, Mimir and Alloy ask for nothing.
  A write that is repeated within the next 256 events is stored once.
  A later repeat, after chorister was stopped, has the same ID: the evidence and `admin audit verify`
  count it once and say so. While the API server saves no status, as in the first seconds after a
  start, what others change in the network rules is still undone at once and logged once.
- **What is recorded**: one event per real change, not per reconcile: promotions
  (requested, each approval, an approval that ended, rejected, approved, executing, completed, failed,
  deleted), memberships (granted, changed, expired, deprovisioned, invalid,
  refused, removed),
  sandboxes (created, changed, destroyed, auto-destroyed), applications,
  clusters and ChoNetworks (created, changed, deleted), each path that a ChoNetwork opens
  or closes (`opened`, `closed`: host and port, or path and port "without a login"), also when
  its application is the reason (`NetworkPathsChanged`), domains isolated or restored, domain namespaces deleted, and a
  namespace refused to an application or sandbox because it isn't theirs. The
  controller saves an event in the object's `status.audited`, writes it to the
  log, and then marks it as written. So a change that is undone while the log
  is down shows as two events, and nothing gets lost if the controller stops in
  between. If the write fails, the change waits and `Ready` is False. Three
  things don't wait: people's access is taken away, network paths nobody
  declares any more are closed, and Loki itself is deployed and repaired, also with a changed spec, as
  that may be the repair (the rest of the monitoring stack waits). An
  application or sandbox that is being deleted declares none: only the traffic inside
  each of its namespaces goes on, and changes by others are undone, until the log has the
  deletion and the namespaces go. An application takes along the memberships, promotion
  requests and sandboxes that name it, rights first. Each leaves its event, under the name of
  whoever deleted the application and with that as the reason; a promotion under way ends as
  `Failed`. The application is gone when they are.
  What somebody makes and deletes within a second is in the log with both, too, for every kind but the components
  of a sandbox (see below): the webhook adds the finalizer at the creation, so the object stays until the log has it. The
  names of the events say that nothing came of it. A membership has `MembershipEdited` and `MembershipRemoved`,
  as nobody got anything, a sandbox `SandboxEdited` and `SandboxDeleted`, as there was no namespace, and
  a promotion request `PromotionRequested` and `PromotionDeleted`. A sandbox that was refused has `SandboxDeleted` as well when
  it goes. A dry run and a refused creation leave nothing. What is made while the webhooks are off, and deleted before the
  controller sees it, leaves nothing either. Tried on a cluster on 2026-12-26: 80 ChoNetworks and 20 each of memberships, requests and sandboxes, made and
  deleted at once, and the same during an update. Each creation and each deletion was in the log once and nothing was left over. Then the log named `unknown` for a membership or a
  sandbox beside who really made it, if it couldn't take the first event or chorister ended right after that. That is mended, and tried on the cluster the same way: 120 such objects while Loki
  started again and 80 while the chorister at work was killed, each with its real name and with nobody else. The log took such a burst one event after the other, two to four a second
  on a busy machine, and a request for a promotion made meanwhile waited for it: a minute and a half to almost three minutes. Since then events
  that wait at the same time go together. In a test with 20 ms more for each request to the API server and 50 ms for each to Loki, one after the
  other are 5 a second instead of 3, and 8 that write at once get 15 to 19 a second. A burst like that one in four queues took 16 seconds instead of 56 for the
  last request. One controller still writes one object after the other. Not tried on a cluster yet.
- **What people do in a sandbox**: making, editing or deleting a ChoDatabase, ChoCompute, ChoQueue,
  ChoCache or ChoStorage there is `SandboxComponentCreated`, `...Changed` or `...Deleted`, with who, when, the
  names of the fields that changed and the content, without values of variables, commands and labels. Several edits
  of one component within 10 seconds become one event for each person with their number, and only the last content
  is in it. A request for a promotion ends that: chorister first writes out what is in the sandbox by then, with who made
  it, and only then takes the checksum that people approve (`readAt` in the request and its event). So an edit before a request
  and one after it are never the same event, and a request waits while the log is down.
  A component that is made and deleted within a second is in the log too, with who did both: for a ChoNetwork the webhook adds the finalizer
  at the creation, so the object stays until the log has its `NetworkCreated`, with the content, and `NetworkDeleted`. (Before that a cluster
  had 31 of 80 such ChoNetworks in its log. On 2026-12-26 it had all 80, three times.) For the other kinds the note about the deletion names both,
  but the content isn't in the log then: `the controller did not see the component as this person left it`. Only while the webhooks are off can a component come and go unseen.
  Labels and annotations of the component aren't content. Nothing in the sandbox waits for this: while the log is
  down, the names wait on the objects and in the status of the ChoSandbox. Only the namespace
  of a sandbox that somebody deletes stays until the log has everything. In production a promotion makes
  these changes, and its event has them. chorister changes no component in a sandbox by itself, so a change with its own account
  is an event too (`account`): somebody has the token of its pod. Part 1 of the evidence has it as wrong. The same goes for applications,
  memberships, sandboxes, promotion requests and the ChoCluster: chorister makes and edits none of them, and deletes only
  idle sandboxes and what goes with a deleted application. Whoever has that token could also write the status of these
  objects, or stop chorister: only the log of the API server shows that. What happened while the webhooks were off has the actor `unknown`, and so
  does a deletion in a sandbox on a second cluster. Tested with an API server, not on a real cluster.
- **The network in production**: only promotions change a ChoNetwork, so its events also name the promotion and
  who requested and approved it (`promotion`, `requestedBy`, `approvedBy`). chorister notes these on the ChoNetwork, with a seal, and for
  which change. If somebody else wrote the note, or it is about an earlier change, all three are `unknown`, `claimed` has what it said and
  `promotionUnknown` says why: somebody may have used chorister's own account. The same goes for who asked for a new password.
  Events about a spec name what changed and show each changed part on its own
  (`changed`, `spec.policy`), with the whole spec and a hash over it. Nothing in an event is cut or left out because it is long: a
  long one takes several lines in Loki, each with its number and hash in the chain, and the check of the log, `chorister admin audit` and
  the evidence put them together. One line that is missing makes the check fail, and such an event
  counts as no approval and ends nothing in the evidence. Before, somebody could hide a change by adding 64 KB to it.
  An object can say 256 KiB, an application 192 KiB, and a promotion change 256 KiB; more is refused. So is an object that would take more than 1300 KiB with what
  chorister keeps of it, such as a hash of each link. One that is too big all the same, because the webhooks were off, isn't in force, and
  deleting it works. Tested with an API server and a stand-in for Loki, not with a real Loki.
  **Taking something back always has room.** Kubernetes stores 256 KiB of annotations with an object, and chorister keeps there a copy of all that is approved of
  an application, next to who changes it. An application of more than about 200 KiB could therefore only be made and approved: then every
  change was refused, a way less just as well, with `metadata.annotations: Too long`. With `kubectl apply`, which keeps a copy of its own there, 100 KiB were enough. Now an
  object may only get bigger as long as 64 KiB of annotations stay free, for names. The message says what takes the room. Taking something out, isolating domains and deleting are
  never refused for that, also when a hundred others have changed it and the log can't be written. Tested with an API server, with the biggest applications that
  the webhooks let in: many links, links to many applications, and as many domains as fit, about 270, all isolated and taken out at once.
  Somebody can take something out of an application of that size in time: both webhooks need less than a second of a processor, and no
  longer the square of the number of domains, services or programs (13,000 domains took 7 seconds, and the API server waits 10).
- **Who did it**: a webhook notes the authenticated user of every edit of a spec,
  isolation and deletion in the annotation `chorister.dev/edits` of the object.
  Nobody else can write that, nor the status of these objects, where chorister
  notes what the log has, which network rules it wrote and who holds a role: an
  administrator could otherwise change a network policy and then the note about it.
  The exceptions are approvals and rejections. A `ChoVulnerabilityReport` is the controller's altogether.
  Somebody with the right to can delete one, and `VulnerabilityReportDeleted` says who. The controller makes the notes the
  actors of its events, with the time of the edit (`editedAt`, `deletedAt`; `firstEditedAt` if one event has several). An event about something
  that went from production has two times: when somebody asked to delete it (`deletionAskedAt`) and when chorister noticed (`noticedAt`).
  The evidence says both. When
  several people edit before it looks, the last one is the actor of the change
  and each of the others gets an event of their own, such as `ApplicationEdited`.
  After 100 people and kinds of change without a chance to write an event, the
  next person is refused, unless they take something back, isolate a domain or delete the object. What chorister changes itself has the actor
  `system:chorister-controller`.
- **If other programs change what a person writes** (mutating webhooks and policies), chorister can't tell their part from that person's: some are
  asked before it, and nothing says what the object was before them. So the event names the person, and in
  `mutatingWebhooks` the webhooks of others that the API server asks about such an object, as they were at the time of the edit,
  and each `MutatingAdmissionPolicy` that has a binding, if the cluster has that kind (Kubernetes 1.36 has it by itself).
  Parts 3 and 4 of the evidence say so below the names. Which objects a webhook or policy leaves out isn't looked at.
- **Times in approvals and rejections** come from whoever makes them. The webhook
  refuses one that is more than 5 minutes off.
- **`AuditReady`** on applications and clusters rests on a check every minute: a
  test line that Loki has to take, in a stream of its own. The same check
  delivers events that are still waiting. Memberships, promotions and sandboxes
  have the condition only while a write of theirs fails; they try again within a
  minute of Loki coming back. The controller keeps the time of the last check
  that worked; if that is older than 5 minutes, `audit-log-stored` in the compliance report
  is Unknown.
- **Loki**: runs 3.5.5 with a generated configuration. Audit events are kept as
  long as the longest `auditRetention`, at least 2 years. Tested with the real
  image (`go test -tags docker -run Image ./internal/controller`), not in CI.
  With a bucket, tested against a stand-in for S3 only: real credentials, GCS
  and a real cluster are untested.
- **The log stays where it is**: `monitoringNamespace` can't change, nor a `cloudProvider` with a
  bucket. Loki doesn't move its data, so the next events would go to an empty log.
- **Who reaches the audit log**: only the controller, by NetworkPolicy, no longer Grafana;
  the other parts of the monitoring stack are open to their own namespace only.
  Tried with real requests in scenario 15. Whoever may write network policies in the monitoring
  namespace can still let somebody in. chorister deletes nothing there, but the condition `MonitoringClosed` of the ChoCluster names
  each network policy and RoleBinding that it didn't make, and the audit log has `MonitoringGuestFound` with the content, also of the Role, and later
  `MonitoringGuestGone`; part 1 of the evidence too. It doesn't know who it was. `audit-log-access` in the compliance report reads the
  policies: it fails if one lets anything but the controller to Loki, and names it. It also asks the Cilium agents whether they enforce them.
  Whoever changes or deletes one of chorister's own two policies there leaves `NetworkRulesChanged` with the content, and chorister
  puts it back within seconds, also while it can't write into the log.
- **Where the events go**: chorister writes to the address of the pod that its own Deployment of Loki made, and asks that one, not the name `loki`. So an EndpointSlice that somebody adds for the
  Service, a changed Service or DNS don't take events away. Such an EndpointSlice for a Service of the monitoring stack is still named in `MonitoringClosed` and as `MonitoringGuestFound` (where it
  leads, since when, which program wrote it), because whoever reads the log at the Service, the metrics and the login of Grafana can get there. It stays, like a network policy of somebody else.
  The same holds for a pod that has the label `app` of a part (such as `app=loki`) and that no Deployment of chorister made: the Service sends a part of the readers there. The rule `chorister-monitoring` refuses such a pod,
  so it takes somebody who had that rule off. It is named with what it runs, since it got the label, the pods of one Deployment together. A pod whose Deployment or ReplicaSet is gone is named only after a minute,
  because the pods of chorister are like that for a moment when somebody deletes or replaces a Deployment of it, and Kubernetes then ends them.
  **Not noticed:** one that says it is from Kubernetes (Kubernetes puts that right within a second), annotations of a Service that ask Cilium for the pods of other clusters, and what
  redirects traffic in the network itself, such as a CiliumLocalRedirectPolicy. A Loki given with `--loki-url` is still found by its name. Tested with an API server, not on a cluster.
- **Who changes the monitoring stack itself** (the Deployments, Services, ConfigMaps and volume claims of Loki, Mimir, Alloy and Grafana) is noticed, whether
  chorister's notes on the object stay or go: what chorister wrote last is in `status.written` of the ChoCluster, under its seal. It is put right, with
  `AsWritten=False` and `MonitoringPartAltered` with the fields, their values and the last writer, later `MonitoringPartRestored`; part 1 of the evidence of every
  application names it for that time. While Loki is what somebody else made of it, the log takes no event, until the right pod runs. Loki, Alloy and Grafana start again if somebody changed their files.
  The same goes for the two labels of its namespace, which the admission rules and the ways to the metrics go by, and for any other label `chorister.dev/...`
  that somebody puts there: `MadeByChoristerChanged`. A Pod Security level there is the administrator's.
  A restart, another version or another setting accuses nobody. If something changes it again each time, such as a mutating webhook, events go on, and the condition stays. Tested with an API server, not on a cluster.
  A running pod of them with another image, one more container (also with `kubectl debug`) or anything else that its Deployment doesn't say is named the same way, as `Pod`. The log
  isn't written to such a Loki, and chorister ends it; the others it only names. What a webhook makes of each pod is named once, as `Pods`, and events go on: chorister asks the
  API server for a pod without making one (dry run), and has the right to make pods for that. When the webhook is gone, `AsWritten` says so and chorister ends the Loki that still is like that. Tested with an API server only.
  A webhook can give what it adds another name in each pod (`token-1`, `token-2`). chorister asks for two pods and goes on with the real one only if it has all that the two have in common, and other
  text only where they differ too, between the same beginning and end. What decides what runs may never differ, and one more variable or mount (`LD_PRELOAD`, something over `/usr/bin`) isn't taken for the webhook's.
  The log has all that the first such pod has, with its values. **Not noticed in the log:** what stands where the two differ in a later pod, such as which `token-...` it is; the condition has it.
  If the answer doesn't show what the real pods get, because a webhook goes by who asks or leaves dry runs alone, chorister ends one pod of Loki, goes on with the next one if it came the same way, and says that
  nobody knows what does it. Somebody who makes such a pod themselves, with the ReplicaSet as its owner and twice in a row, gets that too, with all that differs on record.
  **Not noticed:** what somebody does inside a pod, a pod that somebody changed and changed back between two looks, a changed `kube-bench`, and what happens while the stack is switched off.
  Tested with envtest only.
- **Grafana asks for a login**: chorister makes the password (Secret `grafana-login`, docs/audit-log.md says how to read it). Whoever deletes the
  Secret gets a new one within seconds, and the log has `GrafanaLoginDeleted`, without a name. If somebody had written an owner there that Kubernetes deleted it for, `client` says who wrote that
  (`went` says whether chorister saw it go). Another password there stays, because chorister keeps no copy, and Grafana starts again with it; the log has `MadeByChoristerChanged` with who wrote it and
  never the password. Everything else in the Secret is put right, unless somebody made it immutable, and is in the same event. After an update from a version without this, chorister claims the Secret,
  so Grafana starts again once, and only who wrote there under another name is named (envtest).
  Tested with the real image and in a cluster: its default login admin/admin is refused, as is everybody without one.
- **Dashboards of people stay**: Grafana has no volume, so what somebody makes in the browser is gone when its pod starts again, users too.
  A dashboard in a ConfigMap in `cho-system` with the label `chorister.dev/dashboard` stays, and comes and goes without a new start.
  One with the title or the `uid` of another is left out, because Grafana would load none of them; the condition `DashboardsLoaded` says
  which and why ([docs/audit-log.md](docs/audit-log.md)). Not tried with a real Grafana.
- **Metrics**: Alloy asks every pod of a ChoCompute with `metrics` once a minute, in production only, and sends what
  it gets to Mimir, with the labels `application`, `domain` and `component`. chorister writes the list
  (ConfigMap `alloy-config`), so Alloy needs no rights in the Kubernetes API and has no token for it. It finds the pods by
  the DNS name of the headless Service `<name>--metrics`, so with `metrics` the name of a ChoCompute has at most 54 characters.
  Grafana shows them in the dashboard "Components", for an application and a domain that one chooses: how many pods answer,
  and each metric as reported. Whoever can log in sees all domains. There is no CPU, memory or network traffic, because nobody collects it.
  A change of the list starts Alloy again. Tested in a cluster, also with a restricted domain: the collector gets the declared path and
  nothing else on that port, and nobody else gets it. In another run the queries of that dashboard, sent through Grafana after its login, had both pods of a program with their own metric (nobody opened the page in a browser). Isolating such a domain and taking `metrics` away weren't tried there.
  The metrics stay for 30 days, or for `observability.retention.metrics`, on a volume of their own (`mimir-data`, 20 GiB of the default StorageClass),
  so they survive a restart of Mimir. With a bucket, too: they get there only every two hours. chorister never changes or deletes the volume,
  and it stays after `chorister uninstall`. The program of the pinned image, run with these settings as the same user on a root that can't be
  written: a value was there after `kill -9`, also from a block it had written. In a cluster the metrics from before were there after its pod was deleted.
- **A volume of Loki or Mimir that fills up** makes the condition `AuditLogHasRoom` or `MetricsHaveRoom` of the ChoCluster False from 80 percent on, `Ready` names it, and
  for the audit log `audit-log-stored` in the evidence fails. An `essential` application doesn't have that check: part 1 of its evidence says "The audit log fills up" from then on,
  and "The audit log takes no events" once it is full or away. Every ChoApplication has the condition `AuditLogHasRoom` with `False` as long as the ChoCluster says so (tested, not on a cluster).
  Part 1 also says, for every application, when its latest change isn't in the log yet (tests, not on a cluster). The evidence says nothing about the metrics. A container next to Loki and Mimir answers with `df`, so chorister needs no rights
  at the kubelet; if it gives no answer, the condition is Unknown. Files are counted by size only, not by number. A full Mimir ends.
- **A full Loki loses no event.** With less than 512 MiB left, chorister treats Loki as down: what opens or changes waits, events are kept and written later. It asks at most ten seconds before each event.
  If the disk is full nevertheless, Loki 3.5.5 answers that it took an event and keeps it in memory only, but counts that. chorister reads the count before and after each event, and lets nothing pass
  for written until Loki has made a checkpoint, once a minute: what comes behind the damaged end of its write-ahead log is lost with a kill, also with room again and after a new start.
  chorister and the real Loki 3.5.5 together, without a cluster, on a disk of 40 MB: filled, killed while full and with room again, the log had every event at the end, in one chain.
  On a cluster (Kind, Cilium, a volume of 1.5 GiB) it was tried too, with real changes. With less than 512 MiB left, a link that somebody took back was closed within two seconds,
  also right after chorister had started again, and one to open waited until 33 to 65 seconds after there was room. Filled to the last byte within ten seconds of the last look, and Loki killed
  (`kill -9`) while full: the change that Loki hadn't written was in the log afterwards, in one chain, and changes went on 127 seconds after there was room. Not covered: a node that goes down without a warning can take away the last seconds before that, because Loki
  doesn't wait for the disk itself. Nor that the disk fills up within ten seconds, Loki dies between taking an event and saying that it couldn't write it, and is killed once more before its next
  checkpoint: the new one doesn't know of the damage. A Loki elsewhere is asked for its count only, and `AuditReady` says so if it doesn't tell.
- **Mimir, Alloy, Grafana**: start and answer, in fixed versions tested the same way.
- **No program that chorister starts asks or tells its maker anything by itself**: reports of use, looks for new versions, news and pictures
  from the internet are off in Loki, Mimir, Alloy, Grafana and Dragonfly. NATS and kube-bench have nothing of the kind, by their source code.
  Dragonfly and Grafana, run in a network of their own, asked for version.dragonflydb.io and grafana.com before and for no name now, for as long as
  they were watched (8 and 60 seconds). A new image fails a test until somebody has looked. What is left, because it does the work or isn't chorister's:
  trivy fetches its list of vulnerabilities from mirror.gcr.io or ghcr.io, and each image from its registry; from a later version on it would also
  report its use, so the test fails for another one than 0.58. The operator of StackGres fetches its list of extensions from
  extensions.stackgres.io; that is a setting of its installation (`extensions.repositoryUrls`), which chorister doesn't make. The values of
  Tetragon's Helm chart name nothing of the kind. In Grafana a person can still open the list of plugins, or publish a snapshot of a chart to
  snapshots.raintank.io.
- **Traces: not built.** They would show the way of one request through several components. Nothing sends or takes them, so
  chorister runs no program for them (it did run Tempo, which nothing could reach).

## Honest-status rules now enforced

Status fields only claim what the controller verified:

- `ChoCluster.status.requirements` says what chorister uses and doesn't install itself: Cilium
  (without it nothing is closed, so `Ready` is False), a default StorageClass, Cilium's
  GatewayClass, StackGres and Tetragon. For each: `Works`, `Missing`, `NotWorking` or `Unknown`,
  what doesn't work because of it, and the commands that help. The controller looks again every
  5 minutes; `chorister admin cluster requirements` prints it. It looks at kinds, settings and
  pods, and sends no traffic. `observabilityReady` means that the Deployments are Available.
- A setting that nothing acts on is named in the condition `SpecEnforced`, see
  "What each field does". A bucket and a streaming queue don't exist, so `Ready`
  is False. A domain without pods is Unknown, not healthy. A registered cluster
  is `"Registered"`, never `"Connected"`: nobody calls it.
- Egress health is `"Unknown"` until real flow data (Hubble) is wired —
  no fabricated `Healthy / 0%`.
- FinOps reports say **"not estimated"** for production cost instead of a
  fabricated flat rate; totals are labeled "(sandboxes only)".
- The compliance report reads the cluster: Pod Security level and
  network policies of every domain namespace, every volume and the StorageClass
  it was made from, the memberships of restricted domains, or of all if the application is regulated, and every person with a
  RoleBinding there that no current membership gives them, every person with a
  ClusterRoleBinding that reaches into the domains, and the condition `AuditReady`. An end more
  than a year away doesn't count as one. Groups that everybody is in fail; other groups, service
  accounts with access and administrators are named, not judged.
  The evidence says what was looked at. What can't be checked (kube-bench
  results, loaded Tetragon policies, a StorageClass that doesn't mention
  encryption, a volume made by hand, a network rule for an address range or for namespaces chosen by labels
  other than their name, an API error) is `Unknown`, and an application with
  unknowns is `Unverified`, not `Passed`. Each check names the controls of SOC 2, ISO/IEC 27001:2022
  and the CIS Kubernetes Benchmark that it supports, and the report says that it doesn't satisfy them.
  Default-deny (`network-default-deny`) fails if a rule is open to anybody, also on one port. Internet
  ingress declared by a `ChoNetwork` passes and the evidence names it.
  It also reads Cilium's policies, those for the whole cluster too. A policy that is
  exactly what the application or a `ChoNetwork` declares now passes, one that is
  open to anybody fails, and any other that allows something is `Unknown`.
  Policies that nobody enforces close nothing: like `admin access`, the check asks the Cilium agents
  with which settings they started. It fails if they enforce nothing, and is `Unknown` without
  Cilium, without an agent on every node, for an agent that started less than five minutes ago, or
  for a pod that Cilium doesn't know.
  Every check of what is in the domains asks first whether the namespace of that name belongs to the
  application, and is `Unknown` if not. `pod-security-restricted` is `Unknown` if the namespace pins
  the rules to a version of Kubernetes other than `latest`.
  `images-scanned` reads the conditions of the daily scans (below) and how old the last
  scans are, and compares their reports with the images of all pods and `ChoCompute`s in the domains. It
  fails for a critical finding or a scan that failed, and is `Unknown` with the address of each image
  that runs and is in no report.
- **The scanner needs room**: trivy runs in the controller's container, one scan at
  a time, with up to 2 GiB of memory for both and an `emptyDir` for its database.
  It fetches images and its database over the internet.
  The controller asks for 100m CPU, so that its webhooks go on answering while other pods use up the
  node. If no node has that much left, an update waits, the old pod goes on, and `chorister setup` says why.
- **Images in production are scanned every day** for `standard` and `regulated`
  applications: a new image within a minute, all of them again after 20 to 24
  hours, one domain after the other, by the controller but not in a reconcile.
  `admin scan` asks for one now. The condition `VulnerabilityScanningReady` says
  whether everything that runs is scanned, else which image isn't and why; a
  failed scan is tried again after an hour. A critical finding that wasn't there
  at the last scan leaves the event `VulnerabilityFound`, and
  `NoCriticalVulnerabilities` is False for as long as such an image runs. Nothing
  is stopped because of it.
- **Scanned is what the pods really run**, and what a `ChoCompute` is about to start: also the images of
  databases, queues and caches, and of a pod that somebody started by hand. Where the node says
  which digest it runs behind a tag, that one is scanned. A finding in an image that the application didn't
  choose says with what it comes, chorister or StackGres, because only a newer version of that changes it.
- **Nothing to scan**: a domain without pods and without a `ChoCompute` has no vulnerability report,
  and the condition `VulnerabilityScanningReady` is Unknown with the reason `NothingToScan`. The scan before
  a promotion only looks at the images of its `ChoCompute`s; without one, `SecurityScanReady` says the same. If a promotion waits for longer than a day after its scan, the images are scanned again before it begins.
- A StorageClass counts as encrypted only when `encrypted: "true"`, with a driver that is
  known to act on it, or the `is-encrypted` annotation says so; a node-stage secret or
  `encrypted: "false"` no longer does.
- `volumes-encrypted` is `Unknown` with the name of every database, queue, persistent cache, and block
  or file storage that has no volume yet, and of every object storage.
  After "left behind:" its evidence names volume claims of databases that are gone, if nobody is going to delete them. Kubernetes makes one for a pod that starts again while
  its SGCluster is being deleted, and StackGres can have made one a moment before the deletion. chorister has no record of either, so it doesn't delete them. Somebody has to
  look at the data and delete the claim, past the rule `chorister-volumes`. A database that somebody deleted past the rules isn't named there: a promotion brings it back with its data.
- **Sensitive data only on such a class**: in a confidential or restricted domain, and
  in a sandbox of one, a database, queue, persistent cache or block and file storage isn't
  created without it (`Ready` False, `DiskNotEncrypted`). Other domains get a warning
  in the condition `DiskEncrypted`. Data that is on a plain disk already stays there and
  is reported. A domain that is made less sensitive gets new disks on another class only when the
  audit log has that change (`WaitingForAuditLog`). Object storage, backups and the volume of the
  audit log aren't checked.

## What each field does

**What a schema takes, chorister can read.** One object that Go can't read, and every list of its kind fails: chorister knows none of them any more.
The API server took such values: times in small letters (`2027-01-01t00:00:00z`), with an offset like `+25:00` or a letter for the dot, and a list
where a time belongs; a number of replicas over 2147483647; a quantity like `1e1.5`, or `1e2147483648`, with which Go is busy for hours. All schemas refuse them now, in
the status, too. The last step of `make manifests` (`hack/crdvalues`) narrows what controller-gen writes, and `config/values_test.go` tries values on
every field of every CRD. On a cluster, with chorister and its webhooks off, the API server refused a membership with small letters, with a list and with `+25:00`, and
all objects from before the update could still be read, and changed in a dry run (2026-12-26). A time may have an offset up to 14 hours. From the year 9000 on it has to be in UTC.

**No value keeps the webhooks busy.** The API server asks the webhooks that can change an object before it looks at the schema. A single request with a
quota of `1e2147483648`, even a dry run by somebody who may edit one application, took a CPU of chorister for good: Go works out such a number digit by digit, and
goes on when the API server has given up after ten seconds. 40 of them took a process with the webhooks to 2 GiB in a minute, the limit of a pod. By reading: when both
pods are killed for that, nobody can change any of chorister's kinds, because their webhooks refuse when nobody answers. Now (`internal/quantities`):
- No webhook gets such a quantity (more than two digits after the e, or more than 64 characters). The request is refused at once and names the field. All webhooks have it from
  their server (`NewServer`), and don't start with another one. The sizes of caches and queues, which are texts for the schema, are checked in the same way.
- What is stored already, from before the schema, stops nobody: chorister, the command line and the page read the nearest value that is fit for use, `9P` or `1n`, and
  the object can still be corrected and deleted.
- Other requests took longer than the ten seconds that the API server waits, because each item was compared with all others: a hundred thousand addresses without a space in a
  component, or as many claims or roles, or annotations that isolate a domain. The first two need a second or two now. All lists in a spec may have
  5000 entries together, and one request may change 500 such annotations.
- Tried on a cluster: 56 dry runs, 14 fields of the seven kinds that have such values, each with `1e2147483648`, `1e-2147483648`, `1e1000000000` and a number of 100000 digits. All were refused within
  a fifth of a second and kept no CPU busy. `1e99` is still taken; it was only tried as a dry run. Several at once, and a value that is stored already, weren't tried there.

Every field of every kind, followed to what acts on it. "Partly" and "not built" are the
early parts of chorister. `application` and `domain` of a component work in all kinds. A field that is set and marked with * is named in the condition
`SpecEnforced` (False, reason `NotEnforced`) of its object, and the check `spec-enforced` of
the compliance report is Unknown for it (not for a ChoCluster, which belongs to no
application). `Ready` doesn't depend on that condition. The list is
`internal/placeholder`; who builds a field takes it out there and here.

| Kind | Works | Partly | Not built |
|---|---|---|---|
| **ChoApplication** | `domains` (`name`, `sensitivity`, `consumes`, `supplies`), `links` (`name`, `target`, `targetDomain`, `port`, `consumers`, `computes`), `policy`: `auditRetention`, `archiveRetention`, `quotas`, `promotion` (`requiredApprovers`, `allowedRoles`, `requireSecurityScan`), `network.egress.allowlist` (`host`, `port`), `network.ingress.allowAnonymousRoutes`, `sandbox.maxIdleDays` | `owners`, `domains[].owners`: shown, give no access. `policy.compliance`: `standard` and `regulated` ask for scans, `regulated` also makes Tetragon policies; the rest is the same in all. `policy.network.ingress.allowedIdPs`*: limits what a ChoNetwork can name (none listed, none allowed), but nobody checks a login. `policy.sandbox.defaultBudgetPerDomain`: only with rates in the ChoCluster. Over budget no new sandbox is made; those that are there keep running | `policy.ha`*, `policy.promotion.requireTicketRef`*, `policy.network.egress.allowlist[]`: `criticality`*, `expectedLatency`*, `alertOnErrorRate`*, `policy.sandbox.budgetAlertThreshold`*, `domains[].sandbox`* |
| its status | `domainNamespaces`, `audited`, `rules`, `access`, conditions `Ready`, `Valid`, `LinksReady`, `DataLinks` (ways to data of other domains, and what they still need), `TrafficEncrypted`, `NetworkIsolated`, `PodsFromComponents`, `LimitsFromChorister`, `AccessAsDeclared`, `AuditReady`, `VulnerabilityScanningReady`, `NoCriticalVulnerabilities`, `SpecEnforced` | `phase`: always `Active`. `DomainHealthy-*`: whether the pods are ready, at any time, and False if a Deployment or StatefulSet has fewer than it should, with the reason if Kubernetes says one, such as a quota (not for jobs); Unknown if none should run. A pod that failed counts until it is deleted, also if its job went well at the second try | `egressHealth`: always Unknown. `sandboxSummary`: always empty |
| **ChoCluster** | `gatewayClassName`, `dns`, `databaseBackups`, `observability` (`enabled`, `monitoringNamespace`, `versions`, `retention`), `finops.rates`: `cpuPerHour`, `memoryPerGBHour`, `storagePerGBMonth` | `cloudProvider`: says where the buckets for logs and metrics are; chorister doesn't make them. `clusters`: see gap 5. `controllerRevision`: other controllers leave namespaces alone, but nobody starts one | `externalSecretBackend`*, `revisions`*, `finops.rates.postgres*`* |
| its status | `audited`, `observabilityReady`, `requirements`, conditions `AuditReady`, `SealKeyKept` (after somebody deleted the key), `RequirementsMet`, `AdmissionRulesInstalled`, `WebhooksInstalled`, `SchemasInstalled`, `OwnRightsComplete`, `WebhookServiceInstalled`, `MonitoringClosed`, `MonitoringRunning`, `AsWritten` (the monitoring stack says what chorister wrote), `DashboardsLoaded` (only with dashboards of people), `AuditLogHasRoom`, `MetricsHaveRoom`, `EncryptedStorageAvailable`, `SpecEnforced` | `Ready`, `phase`: chorister's objects are applied and what it requires is there; the message says which part of the monitoring stack doesn't run, and why, such as a node without room for Loki. `clusterConnectivity`, `ClustersReady`: whether the kubeconfig can be read, not whether the cluster answers | `cisBenchmark`: kube-bench is scheduled, nobody collects its results |
| **ChoDatabase** | `application`, `domain` | `engine` (only postgres), `size` small, medium or large, `ha`: a second instance on another node | `resources`*, any other `size`* |
| its status | `Ready`, `credentialsSecretRef`, `lastBackup`, `lostBackup`, `changes`, `lifecycle`, `archivedAt`, `deletableAfter`, conditions `DiskEncrypted`, `BackedUp`, `ChangesSaved` | `instances`: how many were asked for | |
| **ChoCompute** | `image`, `variant`, `replicas`, `port`, `schedule`, `resources`, `env`, `command`, `args`, `runAsUser`, `metrics` (`port`, `path`), `gpu` (`count`, `type`). Status `ready`, `readyReplicas` | `port`, `replicas`: not for jobs. `autoscaling`: an autoscaler that decides how many pods run; it needs the metrics server and `resources`, which nobody checks, and wasn't tried on a real cluster | `size`*, `gpu.memory`*, `gpu` for jobs* |
| **ChoCache** | `size` small, medium or large, `resources`, `persistence`. Status `ready`, `lifecycle`, `archivedAt`, `deletableAfter` | `replicas`: more than one* start, each with its own data | `ha`* (the same), any other `size`* |
| **ChoQueue** | `type` nats, `size` small, medium or large, `resources`, `storageSize`. Status `ready`, `lifecycle`, `archivedAt`, `deletableAfter` | `jetStream.maxBytes`*: limits only streams in memory, and no higher than 60% of the memory limit | `type` streaming* (`Ready` is False), `jetStream.retention`* other than limits, `jetStream.maxAge`*, any other `size`* |
| **ChoStorage** | `variant` block, `size`, `accessMode`, `storageClass`. Status `lifecycle`, `archivedAt`, `deletableAfter` | `variant` file: the same volume as block. An edit of an existing volume does nothing. `Ready`: Kubernetes was asked for the volume | `variant` object* with `objectBackend` (`Ready` is False). Status `endpoint`, `bucketName`, `credentialsSecretRef`: always empty |
| **ChoNetwork** | `egress.allowlist`, `ingress.from`, `ingress.port`, `ingress.routes[]` with `auth: none`. Status `ready`, `audited`, `rules` | Condition `JWTEnforced`: says that logins aren't checked; `Ready` is False then | `ingress.auth.jwt`*, `ingress.routes[].claims`*, `ingress.routes[].hmac`*: such paths stay closed. Not in `SpecEnforced`, because `JWTEnforced` says it |
| **ChoSandbox** | All of the spec. Status `phase`, `namespace`, `cluster`, `lastApplyTime`, `audited`, `components`, `deletions`, `rules`, conditions | `estimatedMonthlyCost`: what the components ask for, by `resources` or `size`, with volumes. 0.00 without rates, empty if it can't be calculated. A compute without `resources` counts as nothing | |
| **ChoDomainMembership** | `application`, `domain`, `identity`, `role`, `expiresAt`, all of the status | `source`: recorded | `oidcGroup`*: nobody looks whether the person is still in the group |
| **ChoPromotionRequest** | `application`, `domain`, `sandbox`, `requestedBy`, all of the status | `diff`, `externalRef`, `compiledWithRevision`: recorded as the requester wrote them, not checked | |
| **ChoVulnerabilityReport** | All. Made by the controller | | |

The Secrets that ChoCache and ChoQueue name in `credentialsSecretRef` hold an address and no
password: neither asks for a login. A changed address is put right and on record (`AlteredObjectFound`). `compiledWithRevision` is filled in for ChoCompute and
ChoPromotionRequest only.
`chorister admin upgrade --revision` only records a name; it doesn't start a controller.

## Known gaps (deliberate, tracked)

1. **No DSL.** The implemented
   input is plain multi-document CRD YAML via `internal/loader` (6 component
   kinds; `ChoApplication` is created via `admin app create`). The owner decided on 2026-12-28
   that it stays so for now.
2. **chorister installs no other operators**, on purpose. It says what is missing, see
   `requirements` above. The commands it prints for StackGres were run on a test
   cluster, without its web console and collector, and work. Those for Tetragon and the Gateway API come from
   those projects and weren't run on one.
3. **No OPA.** chorister doesn't use Gatekeeper. The compliance report checks
   `pod-security-restricted` against the Pod Security level of the namespaces instead.
4. **Rollback does not exist.** `promote --rollback` was removed from the
   CLI. Re-add only together with a real controller implementation.
5. **Multi-cluster is experimental.** Work for a registered cluster never lands in the home
   cluster: without a connection, a promotion waits (`ClusterConnected` False) and a sandbox isn't
   `Ready`, also when it is being deleted. An approval counts for the cluster that production was in
   when chorister first saw the request (`status.targetCluster`), and a sandbox stays where it was
   made. If no cluster is registered for a role, that is the home cluster. The rest is by hand or
   missing: a sandbox whose cluster is gone for good can only be deleted by taking off its finalizer
   while chorister's webhooks are away for a moment (its `Ready` says so). chorister doesn't make the namespace of a domain in another cluster, where
   nobody would write its network policies: the chorister over there does, for the same
   ChoApplication (same namespace and name). Until then, promotions fail with `NamespaceRefused`.
   A promotion reads its sandbox in the home cluster only, so one from a sandbox elsewhere fails.
   Remote sandboxes get only namespace + NetworkPolicy. Tried with two API servers without nodes. The admission
   policies would refuse chorister itself in a registered cluster, because the token
   in a kubeconfig belongs to no pod there: don't install them in that cluster.
   Nothing checks that a registered cluster runs Kubernetes 1.33 or later either.
6. **OIDC group sync is inactive** — `OIDCGroupChecker` is nil in
   `cmd/main.go`; expiry-based deprovisioning works, group-removal does not.
7. **The audit log says who only while the webhooks run.** With
   `ENABLE_WEBHOOKS=false`, or without the webhook configuration in the cluster,
   the actor of an edit or a deletion is "unknown", and the detail
   `actorUnknown` says why. Who removes a finalizer by hand is not recorded, and
   that lets an object go without an event. While the webhooks run, nobody but chorister gives an
   application, sandbox, membership, ChoNetwork, promotion request, scan report or the ChoCluster an
   owner, because Kubernetes would then delete it in that person's place.
8. **Nobody publishes an image of chorister.** `chorister setup` has everything else in the
   binary, but the image of the controller has to be built from the repository and named
   with `--image`.
9. **`admin isolate` has limits.** It closes every way in and out of a domain,
   also while the audit log is down, and cuts open connections. The node a pod
   runs on can still reach it, and so can pods on the network of that node.
   Sandboxes of the domain stay as they are.
   After `admin unisolate` its paths open again when the audit log has that, those of a
   ChoNetwork too, and promotions go on.
10. **E2E harness cannot pass as configured**: `hack/setup-test-cluster.sh`
    installs Cilium but never installs chorister CRDs, never deploys the
    operator, and never builds the `chorister` binary the tests shell out to;
    CI does not install helm/cilium CLIs. The scenario suite
    (`test/scenarios/`) is the real integration suite — it is not in CI yet.
    On an existing Kind cluster with Cilium, scenarios 01, 02, 03, 04, 05, 06, 07, 09, 10, 11, 12, 14, 15, 16
    and 17 pass. 04 and 09 try every path between their pods. In 08, 9 of 11 checks passed and
    two about Tetragon couldn't be made there. 13, with a second cluster, never passed. See `CHECKLIST.md`.
    Note: e2e approve steps also need a second identity now (see
    `cho_as`/`cho_grant_approver` in `test/scenarios/lib/chorister.sh`).
11. **What the seal of an approval doesn't hold against**: a cluster administrator who
    reads the Secret `chorister-seal-key`, who acts as the approver (`kubectl --as`), or who
    sends the webhook a made-up question of the API server, gets its seal, and writes that into the
    request while the webhooks are off. Kubernetes doesn't tell a webhook who asks it.
12. **License**: settled, Apache-2.0 (`LICENSE` and the file headers). Up to `551c68c`, `LICENSE` was MIT.
13. **Queues and caches run without an operator**: ChoQueue and ChoCache make plain
    `nats` and `dragonfly` StatefulSets.
14. **Pre-existing lint debt**: `make lint` reports ~130 issues (goconst,
    lll, errcheck on print calls, two pre-existing gocyclo in
    `choapplication`/`chosandbox` Reconcile). These accumulated while the
    build was broken and the lint gate could not run. They are style-level,
    not correctness issues — burn down in a dedicated pass so the lint CI
    job can be made blocking again.
15. **IPv6 was never tried.** Every test on a real cluster ran with IPv4. The network rules and the
    admission rules name pods, namespaces and hosts, and no IPv4 addresses, so they should hold for both, but nobody
    has seen it. That was read again on 2026-12-25, in the code and in the 28 rules of a cluster; the computer for
    the tests has a kernel without IPv6. Alloy of the monitoring stack listens on IPv4 only. `chorister setup` says so if
    pods have IPv6 addresses, or if no pod has an address yet, and goes on.
16. **What the network isolation doesn't cover** (all seen on a real cluster):
    - **Pods on the network of their node.** Cilium always lets a node reach the
      pods on it, so a `hostNetwork` pod reaches every port of every domain with
      pods on that node. chorister forbids such pods in its own namespaces only.
      Forbid them in all others too, for instance with Pod Security `baseline`.
    - **WebSockets into a restricted domain.** Once the service accepts one, both
      sides can send any bytes over it. HTTP/1.0 clients are refused with 426;
      nginx needs `proxy_http_version 1.1` to call such a domain.
    - **Closing can take 10 to 30 seconds** instead of about one, if a label of the
      namespace changes at the same moment, because Cilium first works out the
      identity of its pods again. Leaving labels that no policy uses out of the
      identity avoids that. chorister neither sets nor checks this. With this value
      for `labels` in the ConfigMap `cilium-config` (Cilium 1.18; restart the agents
      after the change) a changed chorister label no longer delayed it.
      Any other label still did:
      `!io\.cilium\.k8s\.namespace\.labels\.(chorister\.dev|pod-security\.kubernetes\.io)/`.
      Other people's policies that select namespaces by these labels stop matching.
17. **A lost machine stops chorister for a moment.** Two controllers run, on two machines if there are two: one does the work, and the webhooks
    of both answer. Tried on 2026-12-25 with two worker machines, the one with the working controller stopped by `docker stop -t 0`,
    on a busy computer, so the times are no limits:

    | | one controller, as it was before (1 run) | two (3 runs) |
    |---|---|---|
    | Nobody can change an object of chorister | for 417 seconds | not at all in two runs, 16 seconds in one |
    | A way that somebody takes out is closed | after 437 seconds | after 17 to 20 seconds |
    | `admin isolate` has closed the domain | after 447 seconds | after 18 to 20 seconds |

    In all runs what was closed stayed closed, and what was open stayed open. For about 50 seconds the API server can still ask the lost
    machine: then a change is refused after 10 seconds with `failed calling webhook`, and has to be made again. `admin isolate` does that by
    itself for a minute. Without any controller, the way under "Break-glass" in SECURITY_COMPLIANCE.md closed a way in 5 seconds.
    When an administrator empties a machine (`kubectl drain`), nobody waits: of 216 and 197 changes, two a second, none was refused, once with
    one controller on that machine and once with both. The next one led after 7 and 8 seconds. Only a database with one instance and the audit log are away
    until the machine is open again, because their volumes are on it.
    Limits: with a single worker machine both are on it. After a lost or emptied machine is back both are on the same one, and nothing moves
    them (tried). `chorister admin cluster requirements` says so (`two-controllers`) and which pod to delete, and the ChoCluster stays `Ready`.
18. **chorister being away is on record** as `ControllerAway`, with from when to when, if no controller was the leader for more than a minute: also if all were
    switched off on purpose, or if each one ended before it looked at the cluster. The end is when the one that puts it on record became the leader. The beginning
    is when the last one renewed its Lease (`cho-system/103673db.chorister.dev`), or gave it back. A new leader keeps that in the annotation
    `chorister.dev/unwatched-since` with the same write that makes it the leader, so nothing is written more often than before. If somebody deletes the
    Lease meanwhile, the event says that nobody knows since when; who changes the annotation or the time in the Lease isn't noticed. A controller that is the leader and can't do its
    work doesn't count as away. Part 1 of the evidence says that what others changed in that time was found only afterwards.
19. **What chorister sees when somebody takes from it what it needs for its own work** (tried on a Kind cluster).
    It asks the API server every 30 seconds which rights it has, and compares them with the ClusterRole that it was installed with. A missing one is in the
    condition `OwnRightsComplete` with what doesn't work then ("chorister can't close links"), in the audit log as `OwnRightsMissing` and `OwnRightsRestored`, and in part 1 of the
    evidence with from when to when. If it can't write anything down without the right, it does so afterwards. The event waits up to 30 seconds, or
    two and a half minutes during an update of chorister, because a new version may need less; the condition doesn't wait. The Service `chorister-webhook-service` is put back within a second and is on record as
    `WebhookServiceMissing` and `WebhookServiceRestored`, with the program that changed it (condition `WebhookServiceInstalled`). An EndpointSlice of somebody else for that Service is
    named and stays, like a network policy of somebody else. The report looks for itself (`chorister-can-work`).
    What it doesn't see: a right that was gone for less than 30 seconds; rights in single namespaces (its Role for the Lease, and the one for the log of Cilium); a right that nobody
    needs because the kind isn't installed; an EndpointSlice that says it is from Kubernetes and is gone within 3 seconds; what happened while no controller ran, for which there is only `ControllerAway`.
    If chorister is updated by its image alone, without the new ClusterRole, the rights that the new version lacks are reported, and that is right.
    `AuditReady` turns False when the end of the audit log can't be written. In an earlier trial it stayed True because only the ClusterRole was cut: the Role
    `chorister-leader-election-role` gives the same right in `cho-system`, so the end was still written.

## Open product decisions (not engineering tasks)

- Monetization / first design partner: no document currently says who pays
  or who the first real user is.
