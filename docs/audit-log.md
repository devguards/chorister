# The audit log

**When you need it:** you run the platform and want to know where the log of all changes is, how long it stays and who may read it. Or a change waits with `WaitingForAuditLog`, because the log is down.

**Who does it:** whoever runs the cluster. If you only want to know who did what, this is enough, once [the way to the log is open](prepare-for-an-audit.md#4-collect-the-evidence):

```bash
chorister admin audit --since 7d
```

The controller writes structured audit events to [Loki](https://grafana.com/oss/loki/) and waits until Loki has each one. If that fails, reconciliation stops, so that nothing changes without a record. The one exception: the `ChoCluster` controller keeps deploying and repairing Loki itself.

## Configuration

| Flag | Default | Description |
|---|---|---|
| `--audit-sink` | `auto` | `auto` (the Loki the ChoCluster runs), `loki` (the one at `--loki-url`), or `none` (discard, for trying chorister out; `noop` means the same). Anything else is refused at startup |
| `--loki-url` | `$LOKI_URL` | Loki base URL. Required for `loki`; with `auto` it replaces the detected address |

## The same change again and again

When somebody changes what chorister made, or puts something of their own beside it, each change is in the log at once. If the same change comes more than five times, the next ones wait: from then on there is one event every ten minutes. So if you look a minute after the sixth, you don't see it yet. What chorister puts right, it still puts right each time.

The event that comes then stands for all that waited:

- `repeated` says how often, for example `7 times since 2026-01-01T10:00:00Z`.
- `client` names the program that did it last, and `repeated.clients` the others, each with its time. There is room for ten of them. If there were more, it ends with `and others`.

Another change is in the log at once. After ten minutes without the same change it starts again from the beginning.

## While Loki isn't there yet

chorister deploys Loki, so at first there is none. With `--audit-sink=auto`, the controller looks for it again every minute and as events come in, at `http://loki.<monitoring-namespace>.svc:3100`. Until Loki has taken a first event, events go to the controller's standard output (its logs go to standard error), and the newest 256 KB are kept in the cluster and delivered as soon as Loki is up. After that first delivery, a missing Loki stops reconciliation, also after a restart.

With `--audit-sink=loki`, a missing Loki stops reconciliation from the start.

## Without a log

`--audit-sink=none` throws the events away, but only in a cluster where chorister never wrote into a log. The next start with a log says from when to when there was none (event `AuditLogOff`), and part 1 of the evidence shows that time.

Once there is a log, `none` is the same as a log that is down: what has to be closed is closed, everything else waits, and the events get into the log later. Otherwise whoever may edit chorister's Deployment could switch the log off for a minute, change what they like, and nobody would ever know. The same goes for `--loki-url` with another Loki: it has to have the last event that chorister wrote.

To go on without the log on purpose, set `spec.withoutAuditLog: true` in the ChoCluster. Then `none` throws events away, except those about the ChoCluster, which say who allowed it, and another Loki may be empty. As soon as there is a log, it gets `AuditLogOff` with the times, or `AuditLogMoved` with both addresses. Take the setting out again afterwards.

That there was a log is in ConfigMap `cho-system/chorister-audit-head` and in `status.auditLogSince` of the ChoCluster, both with a seal. If only the ConfigMap is gone while chorister runs, or somebody puts an old copy there, changes what is in it so that the seal doesn't fit, or empties it, the log goes on after its last event, which chorister has in memory, and says so (`AuditLogEndPutBack`). If chorister wasn't running then, it starts to number again (`AuditLogBegunAgain`). If it also made another key for its seals since the time that this event names, the event has that under `unproven`: nothing shows then that the time is right. The same if the record of the ChoCluster had no good seal, for example because somebody took the time out or wrote another one: chorister then takes the time from the ConfigMap, and only if that is gone too, the event says that nothing shows it, or that the log can have begun long before. If somebody then puts a copy from before that in place, the log goes on in the new numbers all the same, which is `AuditLogEndPutBack` too. If chorister also starts between the two, it goes on after the end in that copy, and says nothing. If it starts with an empty or damaged one, no event is written until somebody puts the right one back or deletes it: an empty end must not pass for a new log.

Kubernetes deletes an object when all its owners are gone, so somebody could write an owner on that ConfigMap, or on the Secret `chorister-seal-key`, to have it deleted in their place. chorister takes such an owner off, `MadeByChoristerChanged` says who wrote it, and a rule refuses that Kubernetes deletes the two for an owner.

## Where the events go

The condition `AuditReady` on `ChoApplication` and `ChoCluster` says so. Every minute the controller sends Loki a test line, in a stream of its own (`job="chorister-audit-check"`), so the answer is current even when nothing has changed for hours:

| Status | Reason | Meaning |
|---|---|---|
| `True` | `Loki` | Loki takes events |
| `False` | `StdoutOnly` | No Loki has taken an event yet |
| `False` | `Disabled` | `--audit-sink=none`, and there was no log before or the ChoCluster allows it |
| `False` | `Unavailable` | Loki took events before and doesn't now, its volume is full (see [below](#when-a-volume-fills-up)), or chorister was started without the log it had. The next change will wait |
| `False` | `AuditWriteFailed` | An event could not be written, a change is waiting |

If the controller stops, the condition stays as it was. So the controller also keeps the time of the last check that worked, as `checked` in ConfigMap `cho-system/chorister-audit-head`, and the check `audit-log-stored` in `chorister admin compliance report` is Unknown when that is more than 5 minutes ago.

There is no health check for Loki: Kubernetes would restart the controller for as long as Loki is down, and the controller is what repairs it.

## Events with a lot in them

An event has everything it is about, however long that is. Otherwise somebody could hide a change by making it big. Loki refuses lines above 256 KB by default, so a long event takes several lines of about 64 KB:

- Each line has a number and a hash of its own in the chain, and names the actor, the action and the object. `part` and `parts` say which one it is, and from the second on `first` is the number of the first. That is also the number of the event.
- The details are spread over the lines, the short ones first. One that goes on in the next line has the same name there: put its texts one after the other in the order of `part`.
- A name above 4 KB, such as that of the object or of a detail, is shortened in the lines and stands whole in a detail that begins with `in full: `.
- `chorister admin audit`, `admin audit verify` and the evidence do that. If a line is missing or was changed, the check fails and names the event as `incomplete`, and the event has the detail `linesMissing`.
- Events that wait at the same time go to Loki together, up to 64 of them. Each has its own line and number in the chain, in the order in which they came, and each change waits until all of them are there.
- If chorister is stopped between two lines, the change waits, and the next try goes on with the next line. If it can't, because the change is another one by then, the whole event comes once more. The check says so in a note, because nothing was removed.

In Grafana or with `curl`, these are the lines of event 17: ``{job="chorister-audit"} |~ `"(seq|first)":17,"` ``.

What chorister lets in is limited, so that the log can hold it: an object can say 256 KiB, an application 192 KiB, a request about what an application opens 1 MiB, and a promotion 256 KiB of changes and 1 MiB with everything else that its approvers see. More is refused, and the message says so. While the webhooks are off, somebody can store a bigger one. It isn't in force if chorister can't put it on record, and `AuditReady` says why.

For an application, 192 KiB are about 1,900 links like `orders-1` to `billing` with one consumer. The object then takes less than 1 MiB, all of them approved, and Kubernetes stores 1.5 MiB. Most of that is a copy of what is in force and a hash of each link and of its fields, which tell later what changed. Many very short things in an object take more of that than of their own length, so the webhook counts it too, and refuses what would take more than 1300 KiB together. An application of that size can still be changed: the webhooks need less than a second of a processor for it, so that nobody has to wait who takes something out of it. The one exception: if so many programs have ways of their own that nobody could store who may use what, the webhook refuses to make a way wider, and says so. Taking ways back is never refused for that.

The limit for an application is lower because of the annotations. Kubernetes stores 256 KiB of them with an object, and refuses any change of an object that needs more. chorister keeps two notes there: a copy of what is approved, which can be as long as the application, and the names of those who changed it until the log has them. So a change that makes something bigger has to leave 64 KiB for the names. These count:

- the copy of what is approved, with an ID for each other application that it has a link with,
- 600 bytes for each domain, so that somebody can isolate or take out all of them at once,
- all annotations of others. `kubectl apply` writes one that has the whole object once more, so with it only half as much fits, about 950 of these links. `kubectl apply --server-side` writes none.

Whoever takes something out, isolates a domain or deletes the object never has to leave room, whatever its size. Two changes can be refused at the limit although they close something, and the message says why: one that brings a long annotation with it, such as the first `kubectl apply` to an object that was made without it, and one that makes the object longer, such as naming programs where the whole domain had the way. To take the way out works in both cases, with `kubectl edit` or `kubectl apply --server-side`. If the log can't be written, a hundred different people can change an object, and then those who don't close anything have to wait. With very many names, the note of somebody who closes something can have less about what it was; who and when it always has.

An object that is too big to be put on record can still be deleted. The event about its last edit then goes to the log without waiting in the status first, and the one about the deletion follows.

What the log doesn't have, although it is short: values that may be secret (`***` stands there, for that value only: what is written into one field, and a name that somebody chose, never hides another one. A name that looks like the beginning of a password, such as `token:"`, has one or two more quotation marks at its end), and what happened between two edits that chorister had no chance to look at. The event says how many those were.

A Loki of your own (`--loki-url`) needs `max_line_size` of at least 100 KB, and `max_line_size_truncate` has to stay off: a line that Loki cuts doesn't match its hash. chorister sets `grpc_server_max_recv_msg_size` and `grpc_server_max_send_msg_size` of its own Loki to 100 MiB, because the default of 4 MiB is less than the lines that Loki reads at once. Set them for your own Loki, too. Without them, Loki 3.5.5 gives no answer to a question with a longer one: `admin audit`, `admin audit verify` and the evidence wait a minute, say so, and then ask for 50 lines at a time instead of 1000, or for fewer if that is still too much. A Loki that was only slow for a moment is asked for more again as soon as it answers, if the lines are short enough. The result is the same. If they give up after five such questions in a row, the error names the settings. Before there is a Loki, chorister keeps the newest 256 KiB for it. Older lines are in the controller's output only, and the check names their numbers. If Loki has a line with such a number all the same, it took it and answered too late, or somebody added it. Nothing shows which. So the check doesn't fail, but names the line in a note, and the evidence relies on nothing that it says. Compare it with the controller's output if you still have that.

## How long events are kept

Loki deletes logs after `observability.retention.logs` (14 days by default). Audit events have their own period: the longest `policy.auditRetention` of all applications, and at least 2 years. It only ever grows, so deleting an application doesn't delete the evidence about it. To shorten it, lower the annotation `chorister.dev/audit-retention` on ConfigMap `loki-config` in the monitoring namespace. The audit log then has `AuditRetentionAsked` with the period before and now. What counts is kept in `status.monitoring` of the ChoCluster, so deleting the ConfigMap shortens nothing.

## Where Loki keeps its data

- With `cloudProvider: aws` or `gcp`, in the bucket `cho-observability-<cluster>-logs`. chorister creates neither the bucket nor the access to it: create it, and `-metrics` for Mimir, and let the `default` service account of the monitoring namespace use it (IRSA, EKS Pod Identity or GKE Workload Identity). Without access Loki doesn't start.
- Otherwise, and on Azure, on its disk: PersistentVolumeClaim `loki-data`, 10 GiB from the cluster's default StorageClass. Without a default one, Loki waits. chorister never changes or deletes the claim, so enlarge it there if you need more.

With a bucket Loki still uses the claim, because events stay on the disk for up to two hours first. There is one Loki. While it restarts, reconciliation waits for it.

A Loki that began on its disk stays there when a `cloudProvider` is added later. Loki doesn't move its data, so the audit log would seem empty. To switch anyway, delete ConfigMap `loki-config`, which also forgets the period above.

## Where Mimir keeps the metrics

On its disk, too: PersistentVolumeClaim `mimir-data`, 20 GiB from the default StorageClass, made and kept like the one of Loki. They stay for `observability.retention.metrics`, 30 days by default. That fits even with as many metrics as Mimir takes by default, 150000 at a time. For a longer time and many metrics, enlarge the claim.

With a bucket (`cho-observability-<cluster>-metrics`) they go there every two hours, and until then they are only on the claim. When a `cloudProvider` is added later, Mimir doesn't move what it has: Grafana then shows no metrics from before.

## When a volume fills up

A small container in the pods of Loki and Mimir says how full their volume is, and the controller asks it at least every five minutes. From 80 percent on, the condition `AuditLogHasRoom` or `MetricsHaveRoom` of the ChoCluster is False, and `Ready` says it too: `kubectl get chocluster -o yaml`. For the audit log, `audit-log-stored` in the evidence and the compliance report fails then. An application with the compliance `essential` doesn't have that check: part 1 of its evidence says `The audit log fills up` instead. Within a minute each ChoApplication gets the condition `AuditLogHasRoom` with `False` and the same text, for those who may not read the ChoCluster. It goes when there is room again. For every application part 1 says when its latest change isn't in the log yet.

Enlarge the claim before it is full, for example `kubectl -n cho-monitoring patch pvc loki-data -p '{"spec":{"resources":{"requests":{"storage":"20Gi"}}}}'`. The StorageClass has to allow it (`allowVolumeExpansion`). A full Mimir ends, and starts once it has room.

**The audit log stops before it loses anything.** A full Loki still says that it took an event, but has it in memory only and loses it at its next start. So with less than 512 MiB left, however large the volume is, `AuditLogHasRoom` has the reason `Full`, and chorister acts as if Loki were down: what opens or changes something waits, what closes a way doesn't, and events are kept in the cluster and written later. A ChoDomainMembership whose role somebody changes then has the phase `Waiting`: the old role is gone, and the new one comes once the log has it. From 1 GiB on it warns, also below 80 percent. `AuditReady` says why (`Unavailable` or `AuditWriteFailed`). What to do:

1. Enlarge the claim. If the StorageClass keeps volumes on the disk of the node, as in kind, make room there: then everything else on the node can fill it, too. For production take one whose volumes have a size of their own.
2. A shorter retention helps only with old events: lower `chorister.dev/audit-retention` on ConfigMap `loki-config` (see above), if you may delete them. Loki deletes them two to three hours later. `observability.retention.logs` doesn't help, because there are only audit events in this Loki.
3. Nothing else. About a minute after there is room, chorister writes what it kept, and changes go on.

If the disk fills up faster than that, Loki counts what it couldn't write, and chorister reads that number after the events that it sends, and also before them if the last time is more than 10 seconds ago. An event counts as written only if it didn't rise. After that it takes up to four minutes from when there is room until changes go on: what Loki writes next to the damaged end of its own log would be lost too, so chorister waits until Loki has written that log anew. Don't delete Loki's volume or its files for this, as that would lose the log.

If nobody can tell how full the volume is, because the container that says it doesn't answer, `AuditLogHasRoom` is Unknown and the evidence says so. chorister goes on, because Loki still counts. A Loki elsewhere (`--loki-url`) counts too if chorister gets to its `/metrics`; if not, the message of `AuditReady` says that nobody knows whether events reach its disk.

Who can fill it: only chorister writes to this Loki. The output of applications doesn't go there, and a request that is refused leaves no event. An edit that is allowed does, with all of its content, so somebody with the right to edit an application could fill the volume with very many big edits: each takes up to about 1 MB before Loki packs it, and nothing but Loki's limit of 4 MB a second for all events together stops that. The warning comes first, and closing goes on.

If an event is missing nevertheless, `admin audit verify` and the evidence fail, and name the times of the events before and after the gap.

## What can't change

Because Loki doesn't move its data, `monitoringNamespace` can't change, nor a `cloudProvider` that is `aws` or `gcp`. To start with an empty log elsewhere, delete the ChoCluster, which is the last event in the old log, and create it anew with `withoutAuditLog: true`.

## Detecting changes

Every event has a number, a hash over its content and the hash of the event before it. The cluster keeps the number and hash of the last one in ConfigMap `cho-system/chorister-audit-head`. `chorister admin audit verify` reads the log back and fails if an event was changed, removed, swapped or added by hand. An event also counts as added by hand if the cluster doesn't know its number yet, if it carries the ID of another cluster, or if it has no hash although it is newer than the chain. Give each cluster a Loki of its own, since events of a second one fail the check.

Who can write to Loki can add a line that looks real, with a hash that fits. It doesn't hide anything. From the hash in the ConfigMap the check goes back line by line, because each names the hash of the one before. A line that is none of these, but has the number of one, was added by hand. The check names it, and the evidence counts the real event instead, whole. `chorister admin audit` only reads what you ask for, so it can't tell: it shows both, and says in `linesMissing` when there are several lines with one number. Below a missing line nothing shows which of two is real. The evidence has both then, each with `linesMissing`, so nothing relies on them.

An event of which a line is missing or was changed isn't lost: it stands in the table of the evidence, with `linesMissing`. But it proves nothing there. It is no approval, doesn't end what was wrong, and gives nobody access. What it doesn't say accuses nobody either. The evidence says then that nobody knows, and which event is the reason.

It takes nothing away either. What is wrong by the other events stays where it is, and the doubt stands beside it. So whoever adds or changes a line can't get rid of "somebody approved their own change", for instance. The same goes for a line with a number from before there was a Loki, which can be one that Loki took too late or one that somebody added. If only such a line speaks against a person, they are named under what nobody knows, not as somebody who did wrong.

The evidence for a period also has some events from before it, such as when a problem began. To see that they are real, it reads all lines from the oldest of them up to the period, which takes about as long as `admin audit verify` for the same time, and the bundle has the hashes that they have to have as `known`. If a line is missing in between, nothing leads to the ones before it. Either Loki lost it or its retention removed it, or somebody took it out, or somebody added the older one where retention had removed the real one. The check can't tell which, so it fails with `unproven` and names those lines, and the evidence relies on nothing that they say. If somebody takes out all that the log had from before the period about an application, no event of the period is missing. The evidence can't tell that from a log that is younger than the application. So it names every link that is in force, with the request and the approvers that the cluster has, and every isolated domain, if the log doesn't say how that came.

Some names look like a secret, or like the beginning of one: RoleBindings can be called almost anything, also `token:"`. The log hides such a part, or closes the quotation mark, so that it can't hide what comes after it. The evidence compares what is in the cluster with the log by the name as the log writes it. Two different names can look the same there. If the cluster has several such, part 1 has one entry that says how many. If it has one, the entry says that an event can be about another one that looks the same.

In the period, the events before a missing or changed line do count, because otherwise one lost line would leave nothing of all that is older. But whoever could take a line out could also have written those. So the check fails because of the gap and says in a note which numbers aren't proven, and part 1 of the evidence says it under what nobody knows. Such an event ends nothing: if it says that something wrong is over, or who deleted a request, that stays among what is wrong, with the number of the event. Nor does it turn something into something else: if it says that somebody asked for a request or a link again, that this was replaced, or that the application is in another namespace, whoever approved their own work before or after that is still named. If such events have the application in two namespaces, part 1 says so and names the event that it was deleted, which then ends nothing. Where such an event makes something right (it gives the access that somebody has, somebody else approved a request or a link that is in force, or the rules asked for fewer approvals), nobody is accused, because in a log that only lost a line it is true. But part 1 names the person, the request and the event under what nobody knows, those right before the gap first, and the tables in parts 3 and 4 have "not proven" behind the number. If such an event speaks against a request or a link in the cluster, or against somebody of whom chorister wrote for sure after the gap that they changed nothing, that is also only named there. An accusation by events that all stand before the gap stays where it is and says so. After a line is lost, the evidence can therefore name things as wrong that have been put right, unless the cluster shows that they are gone.

Much of what the evidence says against somebody rests on what the log does not have: that a change wasn't in production before, that nobody else approved it, that no event gives that access. If a line is missing where that would stand, the evidence accuses nobody. It names the person, the request or the access, and the missing line under what nobody knows. So a log that lost a line makes nobody look guilty. Whoever takes a line out to hide something is still named, unless that line was all that ever said it: that somebody took a request away, gave rights past chorister, ran something that nobody promoted, removed a component, or switched the rules off or used chorister's own account. Then only the gap shows, at the top, and the check fails. If the missing line can have said that a link came into force, part 1 names the request with who approved and who declared it, also if another link came into force after it. A missing line somewhere else changes nothing about an accusation.

Without `--since` the whole log is checked, and it has to start at event 1. Loki's retention removes old events, and nobody can tell that from someone removing them by hand. So the check fails when the start is missing, unless you say with `--accept-expired` that it was the retention. That accepts nothing but a missing start, and only in a log older than a day, because Loki keeps everything for at least that long. The output still names the missing events: check that they are as old as the retention period says. It also names the oldest event left, with its date and when Loki filed it. If that is from last week and the period is two years, it wasn't the retention. A period in which nothing happened is not a failure. A hole further back in the log is `missing`, whoever made it. Of one that is older than a day the output says that a retention that was stopped halfway can leave it too.

With `--since 30d` the check starts in the middle of the log, and the output says where. That its first event isn't event 1 is as it should be, so the events of the period alone can't show whether somebody took out the first of them. So the check also looks for the event right before the first one, which has to be in the log from before the period, with the hash that the first one names. The bundle of the evidence has it as `before`, and it counts as no event. If it isn't there but older ones are, the check fails, and `--accept-expired` doesn't accept that. It says `missing` if the older ones are from the last day, which Loki always keeps, and else `unproven`: Loki's retention goes day by day and begins with the newest that is due, so if Loki is stopped halfway, older lines are left while newer ones are gone. The older ones go with its next run that isn't stopped, and then the oldest are simply missing. If they stay, or if they are younger than the retention period, it wasn't the retention. If nothing at all is left from before the period although the log is older, that is a missing start like the one of the whole log, and `--accept-expired` accepts it. An event `AuditLogMoved` in the period explains it too: then the older ones are in the other Loki. A bundle that an older chorister collected doesn't have that event, and says in a note that this wasn't checked. If the clock of chorister was set back just then, some lines of the period are filed before it begins. If numbers are missing, the check looks for them up to a day before, and takes each that the next line names by its hash. Those are in the period then, also in the evidence.

What it can't tell: whether someone who can change both Loki and the ConfigMap rewrote everything. Against that, limit who can write to `cho-system` and keep the last event's number and hash, which the command prints, outside the cluster.

## Who reaches it

Loki has no login, so the network decides. chorister writes the NetworkPolicy `loki` in the monitoring namespace: only the controller gets in. Grafana doesn't, because whoever may use Grafana could read the log through it. People read the log with `chorister admin audit` through `kubectl port-forward`, for which they need rights in that namespace. The policy `monitoring` opens Grafana, Mimir and Alloy to their own namespace only. To let somebody else in, for example an ingress to Grafana, add a policy of your own next to them. Changes to these two are undone. A controller that runs elsewhere than in `cho-system`, or without the label `control-plane: controller-manager`, needs a policy of its own too.

The admission rule `chorister-monitoring` keeps others from running a pod there under the label of a part of the stack. This still leaves a way in for whoever may create policies in the monitoring namespace, and for pods on the network of the node Loki runs on. `admin audit verify` finds events they add. The check `audit-log-access` in `chorister admin compliance report` reads the policies: it fails when chorister's is missing or changed, or when another one opens Loki too, and is Unknown when it can't tell. The condition `MonitoringClosed` of the ChoCluster names every policy and RoleBinding there that chorister didn't make, and the audit log has `MonitoringGuestFound`. It also asks the Cilium agents, like `chorister admin access`: it fails when they enforce nothing, and is Unknown when nobody can tell.

chorister writes to the address of Loki's pod, and only if that pod comes from its own Deployment. So nobody takes events away by changing where the name `loki` leads. An EndpointSlice that somebody adds for a Service of the monitoring stack still leads others elsewhere: whoever reads the log at the Service, the metrics, and who logs in to Grafana. So does a pod with the label `app` of a part, such as `app=loki`, that chorister didn't make. `MonitoringClosed` and `MonitoringGuestFound` name it, with the addresses or with what the pod runs. chorister doesn't delete it. With `--loki-url`, the name you give decides.

## If somebody changes Loki itself

chorister puts right what others change of the Deployments, Services, ConfigMaps and volume claims of the monitoring stack. The audit log has `MonitoringPartAltered` with what was changed and who wrote it, as far as Kubernetes knows, and later `MonitoringPartRestored`. The evidence of every application names it, because the log went through something that somebody else had in their hands. Until then the ChoCluster has the condition `AsWritten=False`.

While Loki isn't the one that chorister wrote, nothing is sent there. What has to be in the log waits, as if Loki was down. If something changes Loki again each time that chorister writes it, such as a mutating webhook, events go on, and the condition stays until somebody takes it away.

A running pod can get another image or one more container while its Deployment stays as it is. So chorister compares each pod of the stack with its Deployment. One that differs is in the log as `Pod` with its name. chorister writes nothing to such a Loki and ends its pod, so that Kubernetes starts another one. The log is on a volume and stays. A pod of Grafana, Mimir or Alloy is only named: delete it yourself.

If a webhook changes each pod on its way in, for example to add a container or to take images from a mirror, chorister sees that by asking the API server what would become of a new pod (a dry run, no pod is made). The log then has `MonitoringPartAltered` once, about `Pods` with the name of the part, events go on, and the condition stays. If the webhook doesn't support a dry run, chorister ends Loki's pod once, and goes on if the next one is the same. If the webhook gives something another name or number in each pod, the event has those of the first one, and the next pod is no news as long as it differs only there. Anything else in it, such as one more variable or mount, is somebody else's: chorister names it and ends the pod.

A webhook can also change real pods and leave that question alone, for example one that goes by who asks. chorister ends the first such pod of Loki too, because the answer says that a right one would come. If the next one came the same way and nobody has changed it since, events go on, and `MonitoringPartAltered` about `Pods` has all that differs, with its values, and says that nobody knows whether it is a webhook, a policy or somebody who makes these pods in place of Kubernetes. When new pods stop getting that, chorister doesn't notice: delete the pod then. If each pod comes with something else in what runs, chorister ends three of them before it goes on. A pod that somebody changed after it was made is ended each time.

While such a pod runs, chorister asks again each time it looks, at least every five minutes. Once new pods no longer become that, for example because somebody took the webhook away, the condition says so. If it is still so a minute later, chorister ends Loki's pod, and the next one is what its Deployment says. Then the log has `MonitoringPartRestored` about `Pods`. A pod of Grafana, Mimir or Alloy you delete yourself.

## The login of Grafana

Grafana asks for a login, and nobody can sign up. chorister makes the password of its administrator and keeps it in the Secret `grafana-login` of the monitoring namespace. Nobody gets rights to that Secret from chorister, so only those can read it who may read Secrets there, such as cluster administrators:

```bash
kubectl get secret grafana-login -n cho-monitoring -o jsonpath='{.data.password}' | base64 -d
kubectl port-forward -n cho-monitoring svc/grafana 3000   # then http://localhost:3000, user admin
```

The dashboard "Components" shows, for an application and a domain that you choose, how many pods answer the collector, and each metric that the components report themselves. Nobody collects CPU, memory or network traffic. **Whoever can log in sees the metrics of all applications and domains**, also of confidential and restricted ones, so don't put data about people into metrics.

For a new password, delete the Secret. Within seconds chorister makes another one and starts Grafana again, and the audit log says that it was deleted (`GrafanaLoginDeleted`). If somebody writes another password into the Secret instead, Grafana starts again with that one, and the audit log has `MadeByChoristerChanged` with who wrote it, but not the password.

### Your own dashboards

What people add in the browser, such as users and dashboards, is gone after each start of Grafana, because it has no volume. So keep a dashboard in a ConfigMap in `cho-system` with the label `chorister.dev/dashboard`. Then it is there after each start, and can be kept in Git like everything else:

1. Build it in Grafana. The data source is Mimir.
2. Take its JSON from the export of the dashboard, in the classic form with `title` and `panels` at the top, and not the one for sharing with other Grafanas: that has a placeholder where the data source stood.
3. Put it into a ConfigMap. The name of the file has to end with `.json`; one ConfigMap can hold several.

```bash
kubectl create configmap orders-dashboard -n cho-system --from-file=orders.json
kubectl label configmap orders-dashboard -n cho-system chorister.dev/dashboard=true
kubectl wait chocluster --all --for=condition=DashboardsLoaded --timeout=1m
```

Grafana shows it after a minute or two, without a new start. Nobody can save changes to it in the browser: change the ConfigMap. Without the label it goes away again.

The condition `DashboardsLoaded` of the ChoCluster is False when chorister left one out, and says which and why. Two dashboards can't have the same title or the same `uid`, because Grafana would then load none of them. The one whose ConfigMap is older stays, and chorister's own "Components" always does. All together can have 1 MiB. chorister doesn't check whether Grafana can draw what is in them.

Only cluster administrators can write ConfigMaps in `cho-system`. There is no such way for users: everybody logs in as `admin`.

## Examples

```bash
# Explicit Loki endpoint
manager --audit-sink=loki --loki-url=http://loki.cho-monitoring.svc:3100

# Auto-detect from ChoCluster observability config
manager --audit-sink=auto
```
