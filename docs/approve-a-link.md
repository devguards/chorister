# Who approves a link

**When you need it:** you declared a way between two domains, or to a host outside, and it doesn't open. Or somebody asks you to approve one.

**Who does it:** an administrator declares the link, and somebody else approves it, usually an `org-admin`. To write a first link, begin with [Connect two domains](connect-two-domains.md).

A link lets one program reach another, or something outside the cluster. In production it opens only after a second person has approved it. Until then it stays closed, and what was open before stays open.

You declare links in the ChoApplication. You don't have to ask for the approval: as soon as something waits, chorister makes a request itself.

## What needs a second person

- a way between two domains (`consumes` and `supplies`) or two applications (`links` and `supplies.consumers`), also to another service or port, for more programs, or for writing into a database instead of reading
- a host that a domain may ask outside the cluster, and who may come in from the internet (`policy.network`)
- less protection: a lower `sensitivity` or `compliance`. A domain that is taken out and declared again counts as before, until its namespace is gone
- easier approvals: fewer people, more roles, or promotions that don't wait for the scan of their images

## What needs nobody

- **Closing.** Take a link back or make it narrower, and that counts at once. To open it again, somebody has to approve it again.
- **More protection**, and more approvals.
- **A sandbox.** A program there may ask the hosts that the application names, approved or not. No sandbox reaches another domain.
- **Isolating a domain, and ending that** (`chorister admin unisolate`). Only what was approved opens again.

## Step by step

This is the application `shop` from the [getting started](getting-started.md), with the domains `payments` and `web`. Olga is `org-admin` in it. If you have just done that page, this link is open already: here is what happened, step by step, and what else can happen.

**1. Declare the link.** An administrator lets `web` use the program `payments-api` of `payments`:

```bash
kubectl patch choapplication shop -n cho-system --type=merge -p '{"spec": {"domains": [
  {"name": "payments", "sensitivity": "internal", "supplies": {"services": ["payments-api"], "port": 8080}},
  {"name": "web", "sensitivity": "internal", "consumes": [{"domain": "payments", "services": ["payments-api"], "port": 8080}]}]}}'
```

Kubernetes saves it, and chorister says what doesn't open yet:

```
Warning: waits for approval: other domains of shop that declare it may reach payments-api in shop/payments, on port 8080 if it is a ChoCompute. Those that declare it now: shop/web. One that declares it later needs an approval for itself only
Warning: waits for approval: everything in shop/web may reach payments-api in shop/payments on port 8080
Warning: until somebody else approves, production stays as it was. See who can: chorister requests --app shop
```

**2. Find the request.** `chorister requests --app shop` lists it below the promotions. Its name is like `shop-opens-68c6550855`. Under `WAITS-FOR` it says who is missing:

```
1 more person with the role org-admin in any domain of shop
```

If too few of those who have the role can approve, it goes on with how many can't, why, and what helps:

```
1 more person with the role org-admin in any domain of shop. Too few of those who have the role can approve this: 1 because somebody who has a part in what waits wrote the membership after that. What helps: somebody who has no part in what waits gives one more person the role (chorister admin member add), or deletes one of these memberships and makes it again. Whoever may read shop and the memberships sees which: chorister requests --app shop --namespace cho-system
```

It gives no names, because members of all applications in the namespace can read a request. If you may read the ChoApplication and list the memberships, the same command names them below the table:

```
These can't approve shop-opens-68c6550855:
  the membership olga of "olga@example.com" doesn't count for this: ann@example.com wrote it, and also changed application "shop", before that. Somebody whom no author made an approver has to approve
```

The condition `OpeningsApproved` of the ChoApplication gives no names either, because a role that lets somebody read one application often lets them read all of its namespace.

**3. Look at it.** Olga runs `chorister approve shop-opens-68c6550855`. That approves nothing yet:

```
Application "shop" wants to open in production:
  other domains of shop that declare it may reach payments-api in shop/payments, on port 8080 if it is a ChoCompute. Those that declare it now: shop/web. One that declares it later needs an approval for itself only
  everything in shop/web may reach payments-api in shop/payments on port 8080
Changed since the last approval by: kubernetes-admin
Error: nothing is approved yet. If this is what should open, run it again with --confirm
```

**4. Approve it.** Olga runs `chorister approve shop-opens-68c6550855 --confirm`, reads the same again, and then:

```
Approval recorded by olga@example.com (role: org-admin). It opens as soon as nothing more is missing: chorister requests --app shop
```

Or Olga runs `chorister reject shop-opens-68c6550855`, and it stays closed. chorister asks again when somebody changes the application. To ask for the same once more, an administrator deletes the request (a membership gives no right to that): `kubectl delete choopeningrequest shop-opens-68c6550855 -n cho-system`.

**5. See whether it is open.** `chorister admin access --app shop` has a line for each way that is approved, and says whether it is open.

If somebody changes in between what the application opens, there is a new request, and approvals of the old one don't count for it.

## A link between two applications

Both sides declare it, and each side needs its own approval. Say `web` in `shop` wants to reach what `ledger` in the application `bank` supplies:

```yaml
# in shop
links:
- {name: ledger, target: bank, targetDomain: ledger, port: 8080, consumers: [web]}
# in bank, in the domain ledger
supplies: {services: [api], port: 8080, consumers: [{application: shop, domain: web}]}
```

There are two requests: `chorister requests --app shop` and `chorister requests --app bank`. The link opens when both are approved. It closes as soon as one side takes it back.

## What became of a request

`STATUS` in `chorister requests` says it, and `kubectl get choopeningrequests -n cho-system` too:

- `InForce`: all of it is approved and still declared. A link to another application is open only while that one declares it too, so look with `chorister admin access`.
- `PartlyInForce`: somebody took a part of it back since. The command says which part.
- `Closed`: nothing of it holds any more. It stays closed: if somebody declares the same again, that has a request of its own. While an older chorister can't check what a later one sealed, it is `Closed` too, and says so.
- `Rejected`: somebody said no. `Replaced`: the application wants something else now.

If you just declared a link and there is no request, look below the tables. chorister asks only once the audit log has the change. Until then the command says who changed the application, what will have to be approved and why the log doesn't take it. You have to be allowed to read the application for that.

An approval is for the application that is there, and not for its name. If `bank` is deleted and somebody makes another `bank`, the link stays closed, and the request in `shop` says who made the new one and when. Whoever made it counts as somebody who changed `shop`, so they can't approve it there, also if others changed `bank` since. Each application keeps a sealed note of who made it. If somebody changed it while chorister's webhooks were off, or the key below is new, chorister doesn't know that any more. Then nobody can approve the link to it until somebody has taken it out of `shop` and declared it again. If you approved the link before there was a `bank` at all, chorister asks once more when there is one. So make both applications first, and then approve.

## Who may approve

Somebody with an active membership in the domain, in one of the roles in `policy.promotion.allowedRoles`. Whoever is refused reads why if they had such a membership: that it ended, needs an end, or has a change that the audit log doesn't have yet. Refusals for promotions say that too. `requiredApprovers` says how many. If the change is about these rules, the ones from before decide. Asking for more people counts at once and takes nobody's approval, so somebody could write 1000. To go back, as many are enough as had to approve the last time, or 1 if nobody ever approved anything. Promotions wait for 1000 until that is approved. These can't approve:

- **Whoever changed the application since the last approval**, whatever they changed. If that is everybody who could approve, take the change back, wait for `kubectl wait choapplication/shop -n cho-system --for=condition=OpeningsApproved`, and let somebody else declare it.
- **A service account.** It takes a person.
- **Somebody whom the author made an approver after the change**, if the author is a person. If the author did it before the change, the approval counts, and the request says that an author wrote that membership. The audit log says which membership and who. So write the memberships before the links, or let another administrator write them. One person who sets up an application alone can't open its links.

For a promotion the same holds. Its authors are whoever asked for it, and everybody who changed or deleted something in the sandbox since the last promotion from it was completed. `chorister approve` shows their names. So a pipeline may ask for a promotion, but not approve one, and two people who both work in one sandbox need a third. If there is none, let one of them put the change into a new sandbox, and the other one approve that.

## With Argo CD, Flux or another program that applies from Git

chorister sees the account of the program and not who wrote the change. So whoever wrote it can approve it. The request says that: `Written by the service account …: chorister can't tell whether the approver wrote it.` If the same account also made the approver, with a membership from the repository, the approval counts too, whenever that was. Beside it stands: `The same service account changed application "shop" and made somebody an approver who approved: chorister can't tell who was behind it. A required review in the repository does.` So require a review by somebody else in the repository, for the files of the ChoApplications and of the ChoDomainMemberships.

## What chorister can't prevent

- **One person with two accounts**, or a friend who approves without reading. chorister knows names, not people.
- **An administrator of the cluster.** They can act as somebody else (`kubectl --as`), read the key below, give a second account a membership, or switch chorister's webhooks off.
- **Settings of the ChoCluster.** They hold for all applications, and changing them needs no approval. Give few people the right to do that.

## When chorister doesn't know what was approved

chorister puts a seal on each approval and on what is in force. It takes nobody's word for that but its own. So if somebody changed the application while chorister's webhooks were off, changed or removed `status.inForce`, or the key for the seals is new, then **every way of that application in production closes**. The rules from before go on if chorister still knows them, as when somebody changed only `status.inForce`. If not, **the strictest rules hold**:

- every domain is `restricted`, the compliance is `regulated`, and promotions wait for a scan
- 2 people with the role `org-admin` approve, or more if the application says so

Programs and databases go on running, but don't reach other domains or hosts outside. A program that uses a database of another domain loses its login there. When the way opens again, it gets a new one and starts again with it.

In a restricted domain, and in any domain of a regulated application, a membership without `expiresAt` gives no rights, so people lose their access to production and to their sandboxes until then, too. A database may say that its data has to move to an encrypted volume, and the application that it isn't `Ready`. That is about the strictest rules and ends with them, so don't move anything.

The audit log has `InForceRefused`, the condition `OpeningsApproved` says what to do, and nobody has to edit a Secret:

1. Save what the application declares, and read whether that is what you want. Somebody unknown may have written it:

   ```bash
   echo "[{\"op\": \"replace\", \"path\": \"/spec\", \"value\": $(kubectl get choapplication shop -n cho-system -o jsonpath='{.spec}')}]" > shop.json
   ```

2. Take out what opens something: every `consumes` and `supplies`, `links` and `policy.network`. If the strictest rules hold, declare them: `compliance: regulated`, `requiredApprovers: 2`, `allowedRoles: [org-admin]`, `requireSecurityScan: true`, and `sensitivity: restricted` for each domain. The condition lists those that differ. Then wait:

   ```bash
   kubectl edit choapplication shop -n cho-system
   kubectl wait choapplication/shop -n cho-system --for=condition=OpeningsApproved
   ```

3. See to it that two people other than you are `org-admin` in the application, with an `expiresAt`. An administrator who didn't change the application can make somebody that for a day. One domain is enough. If you are only two, it takes a third person for this once.

   A membership that they have already needs an `expiresAt`, too. If the condition says that chorister doesn't know who wrote it, delete it and make it again:

   ```bash
   kubectl create -f - <<Y
   apiVersion: chorister.dev/v1alpha1
   kind: ChoDomainMembership
   metadata: {name: shop-web-ben, namespace: cho-system}
   spec: {application: shop, domain: web, identity: ben@example.com, role: org-admin, expiresAt: "2027-01-31T00:00:00Z"}
   Y
   ```

4. Declare it again, and let those two approve it as above. Then the rules that you declared hold again:

   ```bash
   kubectl patch choapplication shop -n cho-system --type=json --patch-file shop.json
   ```

If a program applies the application from Git, do steps 2 and 4 there.

### When chorister is updated

An update closes nothing: a new version goes on with what an older one sealed. There is one exception. Links once had the fields `auth`, `rateLimit` and `circuitBreaker`. A link that was approved with `auth` was closed, and waits for a new approval, because it would open now. If an application with any of these fields was waiting for an approval during the update, all its ways close until somebody approves them, and `InForceRefused` in the audit log says that the seal doesn't fit. Nobody has to have done anything for that. An older version can't check what a later one sealed, so if you install an older one, every way in production closes within seconds, and the strictest rules hold. `InForceRefused` in the audit log and `WAITS-FOR` of the request then say that a later version may have made the seal. What helps is to install that later version again, and to change nothing in the application until then: what was approved counts again, nobody has to approve it, and the log has `InForceAgain`. A link that was still waiting has to be approved from the beginning, also by those who had approved it already. If somebody changed the application in between, or you want to stay with the older version, the steps above help.

During an update, one chorister can already seal an approval that the other one can't check yet. It stays in the request, and `WAITS-FOR` says that it doesn't count here and why. When the update is done, it counts. A rejection like that keeps the request closed. To ask for the same again, delete the request.

Anybody who may write a status can write the number of a later version into a seal. So if nobody installed an older version, take it as written by somebody else. It never opens anything.

### When the key is lost

The key is in the Secret `chorister-seal-key` in `cho-system`. If somebody deletes the Secret while chorister runs, chorister puts the same key back from its memory, and `MadeByChoristerChanged` in the audit log says so. The same holds for a Secret whose key is too short or missing: chorister deletes it and puts its own back. If that happens while chorister isn't running, put the same Secret back before it starts, if you have a copy. For a new key, stop chorister, delete the Secret and start chorister. Whoever has that copy can forge approvals.

If chorister starts without the Secret, or with one that has no key of at least 32 bytes, it makes a new key. Then no old seal is good, and all this happens **in all applications**. Only one that nobody changed since it was made keeps the rules that it declares. chorister also doesn't know any more who wrote the memberships. So first delete the ChoDomainMemberships of the approvers and make them again, with an `expiresAt`.
