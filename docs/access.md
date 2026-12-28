# Who can reach what

**When you need it:** you want to know whether only that is open which should be, after a change, in a pipeline, or because an auditor asks. Or a program can't reach another one, and you wonder why.

**Who does it:** an administrator of the cluster. It changes nothing. Here is how to begin, with the application `shop`:

```bash
chorister admin access --app shop
```

Read the first word of each line. If all of them say `declared-and-open`, only what was declared is open.

`chorister admin access --app myproduct` compares what an application declares with what the network policies in the cluster allow, whoever wrote them. It covers the paths into, out of and between its domains and sandboxes:

| Verdict | Meaning |
|---|---|
| `declared-and-open` | As it should be |
| `declared-but-closed` | Declared, but a policy is missing or refuses it, or the domain is isolated |
| `OPEN-BUT-NOT-DECLARED` | Nobody declared it, and a policy allows it or none closes it |
| `unknown` | A policy says something this command can't interpret, or nothing shows that the policies are enforced |

In production, a link that still waits for [approval](approve-a-link.md) counts as not declared: closed it gets no line, open it is a difference. What is closed and not declared gets no line. The command fails on `OPEN-BUT-NOT-DECLARED` and on `unknown`, so you can use it in a pipeline. It doesn't fail on `declared-but-closed`.

It also looks at paths nobody uses yet. A policy that lets in namespaces with the label `team=x` is reported even if there is no such namespace.

What it can't show:

- It reads policies and sends no traffic. Cilium can need half a minute to notice a new label on a namespace; the command counts it at once.
- The node a pod runs on always gets in, and so do pods on the network of that node. No policy applies to them. The command lists those pods, but doesn't count them as a failure unless they run in one of the application's namespaces.
- For ingress from the internet it checks the network, not the routes at the gateway.
- Whether Cilium enforces the policies depends on the settings each of its agents started with, not on what its ConfigMap or a CiliumNodeConfig says now. They are at the beginning of the agents' logs, which is gone after a while. So the controller looks every minute and keeps what it read, with its seal, in `status.cilium` of the ChoCluster, for as long as the agent runs. The command reads the logs itself. Where the beginning is gone, it goes by what the controller kept, and says so, because it can't check the seal. For an agent that started before chorister was there, both go by the ConfigMap, but only if nothing changed since the start and no other setting was in play. Otherwise the result is `unknown` until somebody restarts that agent.
- For a while after an agent of Cilium has started, paths can stay open that its policies close (seen: up to two minutes, after audit mode was switched off). So for five minutes after a start, the command and the compliance report say that it can't be told yet for that node. The condition `AccessAsDeclared` below doesn't wait: otherwise every node that joins would be a difference in the audit log of every application.
- Kubernetes takes 40 to 60 seconds to notice that a machine is gone, and calls its pods ready until then. The command and the evidence ask each machine for a log, so they already say then that the node doesn't answer. The condition `AccessAsDeclared` says it only once Kubernetes knows.
- What somebody changed inside a running agent, with a shell in its pod or on its node, shows nowhere outside of it (`cilium-dbg endpoint config` can turn off enforcement for one pod). Restarting the agents ends that.
- It knows the rules of Cilium. With another network plugin the result is always incomplete, and the command fails.

You need the right to read pods, namespaces, nodes and network policies in the whole cluster, and logs (`pods/log`) in the namespace of Cilium.

The controller makes the same comparison for every application about once a minute. The condition `AccessAsDeclared` of the ChoApplication says whether there is a difference, `status.access` has the reasons with some of the paths and since when, and the audit log gets `AccessDifferenceFound` and later `AccessDifferenceGone`, once for each reason. What can't be checked counts as a difference too, as `unknown`.

- A difference counts when two comparisons in a row find it, or two between the same places, so it takes one to two minutes. A policy that gets another name every minute counts too. `since` in the event is when chorister first found this reason, and `earlier` when it last found another one between the same places. chorister's own changes cause none that way. What a network policy of somebody else opens counts at once, and so does its end: chorister compares within seconds after it finds such a policy (`ForeignNetworkPolicyFound`) or finds it gone. Another difference that is over sooner isn't recorded.
- While the audit log can't be written, for example while Loki restarts, chorister opens nothing new. A path of a ChoNetwork that waits for that, that closed because somebody deletes the ChoNetwork, or that belongs to a domain that was isolated until now is `declared-but-closed` with that reason in `chorister admin access`, and there is no event about it: nobody closed it. A path that the log already has gets its event also in that time.
- The event is about the reason, for example a policy. When the same policy opens more paths later, `status.access` shows them and the log has the change of the policy, but there is no second `AccessDifferenceFound`.
- Paths of an isolated domain are closed on purpose and are no difference.
- chorister keeps the way to a database closed until the database knows the login of the consumer. That is no difference for the first ten minutes. After that it is one, and the event says what the way waits for.
- `status.access.checkedAt` is saved when something changes, and once an hour otherwise.
