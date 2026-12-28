# Add and remove people

**When you need it:** somebody joins, gets another task, or leaves.

A person gets access by a **membership**: who, in which domain, with which role, and until when. chorister doesn't make accounts. People log in to the cluster as they always do, and chorister goes by the name that Kubernetes knows them by.

## The roles

| Role | What it is for |
|---|---|
| `developer` | Works in their own sandboxes, looks at production, asks for promotions |
| `viewer` | Only looks, and can't ask for a promotion |
| `domain-admin` | Like a developer, with more rights in their own sandboxes. Approves only if the application counts this role |
| `org-admin` | The same. If the application counts this role, it approves in all domains of the application |

`policy.promotion.allowedRoles` of the ChoApplication says which roles approve. Nobody approves their own work, whatever the role. In production everybody only looks. [Who may do what](reference/roles.md) has all of it in tables.

## Before you begin

- You are an administrator of the cluster. No role above can give access.
- You know the exact name, such as `robin@example.com`. That person sees it with `kubectl auth whoami`.
- **The example** is the shop from [Getting started](getting-started.md). If you don't have it, [make it](example-shop.md#make-the-shop). Robin is new, and shall develop in the domain `payments`. The administrator types everything on this page.

## Add somebody

As the administrator:

```bash
chorister admin member add --app shop --domain payments --identity robin@example.com --role developer
```

A membership is for one domain. Do it again for each other one.

In a domain with `sensitivity: restricted`, and everywhere in an application with `compliance: regulated`, access has to end some day. Then add when, for example `--expires-at 2027-06-30T00:00:00Z`.

Somebody who develops also needs a sandbox, and only an administrator makes one. As the administrator:

```bash
chorister sandbox create --app shop --domain payments --name robin --owner robin@example.com
```

**Somebody who shall approve** has to be there before the change that they approve. If you write a link and make an approver afterwards, their approval of that link doesn't count, because otherwise you could choose who agrees with you.

## How you see that it worked

As the administrator:

```bash
chorister admin member list --app shop
kubectl auth can-i create chocomputes.chorister.dev -n shop-payments-sandbox-robin --as robin@example.com
```

The second one says `yes`, usually after a few seconds.

## Give another role

Remove the membership and add one with the other role. What the person approved with the old role, and isn't in production yet, no longer counts.

## Remove somebody

**1.** See in which domains they are. As the administrator:

```bash
chorister admin member list --app shop --include-expired
```

**2.** For each of them, first look, then confirm. As the administrator:

```bash
chorister admin member remove --app shop --domain payments --identity robin@example.com
chorister admin member remove --app shop --domain payments --identity robin@example.com --confirm
```

**3.** Look after their sandboxes. They stay, although their owner can't get in any more. As the administrator:

```bash
chorister sandbox list --app shop
chorister sandbox destroy --app shop --domain payments --name robin
```

`destroy` deletes everything in it, also databases.

**4.** Close their account where you keep accounts. chorister doesn't do that, and it takes away no rights that somebody gave them past chorister.

Their access ends at once, also while the audit log is down. `kubectl auth can-i`, as above, then says `no`.

## If it doesn't work

| What you see | What to do |
|---|---|
| `--expires-at is required` | The domain is restricted or the application regulated. Say when the access ends |
| The person has no rights | `kubectl describe chodomainmembership -n cho-system` shows `Ready` with the reason. Often the name isn't exactly the one that Kubernetes knows |
| `Ready` is `False` with `WaitingForAuditLog` | New access waits until it is written down. [The audit log](audit-log.md#where-the-events-go) may be down |

## Look over it now and then

`chorister admin member audit --app shop` lists access that has expired, that ends within 30 days, and that never ends where it should. chorister doesn't notice that somebody left your company or a group of your login.
