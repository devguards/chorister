# Who may do what

chorister knows four roles in an application, and next to them the administrator of the cluster. To give somebody a role, see [Add and remove people](../people.md).

A role is for **one domain**. Whoever works in two has two memberships.

## In production

| | `viewer` | `developer` | `domain-admin` | `org-admin` | Administrator of the cluster |
|---|---|---|---|---|---|
| See programs, databases, their state and logs | yes | yes | yes | yes | yes |
| See passwords (Secrets) | no | no | no | no | yes |
| Change or start something by hand | no | no | no | no | no, only with a [rule switched off](../../SECURITY_COMPLIANCE.md), which is on record |
| Ask for a promotion | no | yes | yes | yes | yes |
| Approve | if the application counts the role | if the application counts the role | if the application counts the role | if the application counts the role, and then in all of its domains | only with a membership that counts |
| Delete what is archived | no | no | no | no | yes |

`policy.promotion.allowedRoles` of the ChoApplication says which roles count, and `requiredApprovers` how many people it takes. Usually it is `org-admin` and one. `chorister requests` says for each request who can.

**Nobody approves their own work**, whatever the role: not what they asked for, not what they changed in the sandbox, and not a link that they wrote. An approver whom such a person made afterwards doesn't count either. A program (service account) can ask, and never approve.

## In a sandbox

People only get into a sandbox that they own, and only with a membership in its domain.

| | `viewer` | `developer` | `domain-admin` | `org-admin` | Administrator of the cluster |
|---|---|---|---|---|---|
| Rights in the own sandbox | `view` | `edit` | `admin` | `admin` | all |
| Sandboxes of others | none | none | none | none | all |
| Make a sandbox, or delete it | no | no | no | no | yes |

`view`, `edit` and `admin` are [roles of Kubernetes](https://kubernetes.io/docs/reference/access-authn-authz/rbac/#user-facing-roles). With `view` one only looks. With `edit` one makes, changes and deletes what runs, and reads Secrets. `admin` is a little more.

## In the namespace of the application

The ChoApplication, the memberships and the requests are in one namespace, usually `cho-system`.

A `viewer` has no rights there, unless the application counts that role for approvals. The others:

| | Members | Administrator of the cluster |
|---|---|---|
| Read the requests, of all applications there | yes | yes |
| Read their own membership and their own sandboxes | yes | yes, all |
| Read the ChoApplication | no | yes |
| Withdraw their own request | yes | yes |
| Change the application: links, hosts, rules, isolating a domain | no | yes. What opens something waits for somebody else |
| Give and take away access | no | yes |
| Read the audit log, collect evidence | no | yes |

Kubernetes can't tell applications in one namespace apart there. If members of one mustn't see the requests of another, put the applications into two namespaces.

## An end

`expiresAt` of a membership says when it ends. In a domain with `sensitivity: restricted`, and in an application with `compliance: regulated`, a membership without it gives nothing. When a membership ends, its rights end at once, and approvals given with it that aren't in production yet no longer count.
