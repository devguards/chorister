# Getting a database back

**When you need it:** a database in production is gone, or somebody deleted or changed rows that you need back. If a promotion took it out less than 30 days ago, you may not need a backup: a promotion that has it again brings it back with its data.

**Who does it:** a developer writes it into a sandbox, and somebody else approves the promotion. It only works if whoever runs the cluster [set up a place for backups](back-up-databases.md) before.

| What happened | Where to read on |
|---|---|
| The whole database is gone | [In five steps](#in-five-steps), right below |
| You want it as it was at a certain time | [As it was at a certain time](#as-it-was-at-a-certain-time) |
| Only some rows are missing, and the database runs | [A few rows, while the database runs](#a-few-rows-while-the-database-runs) |
| A machine is lost | [When a machine is lost for good](#when-a-machine-is-lost-for-good) |

## In five steps

For the ChoDatabase `main` in the domain `payments` of the application `shop`, which is gone from production. Dana develops and Olga approves: [who types what](example-shop.md#who-types-what).

**1. Find the path of the last backup.** Perhaps somebody wrote it down. If not, the audit log has it, with [a way to the log](prepare-for-an-audit.md#4-collect-the-evidence). As the administrator:

```bash
chorister admin audit --domain payments --action DomainNamespaceDeleted --since 30d --output json | grep lastBackup | grep /shop-payments/
```

It begins with `s3://`, and has `/shop-payments/payments-main/` in it: application, domain and database. If there are several, the newest is at the top. If it isn't there either, look [in the bucket](#what-comes-back).

**2. Have a sandbox with the database**, under the same names as before. If the application or the domain is gone too, make them again first. If only the domain was gone, your sandbox may still be there: `chorister get sandbox dana`. Then use that one, because `chorister sandbox create` refuses the same name. The other programs of the domain have to be in the sandbox as well, or the promotion takes them out of production.

The database in the sandbox and the one in production run at the same time, and a `small` one asks for about 1 CPU. If the cluster has no room for both, the one in production can't start, and its `Ready` says `Insufficient cpu`. Once it says that, an administrator can delete the sandbox with `chorister sandbox destroy`: the promotion goes on without it. After ten minutes without room the promotion fails.

**3. Name the path, and ask.** As Dana, with your path:

```bash
kubectl patch chodatabase main -n shop-payments-sandbox-dana --type merge -p '{"spec":{"restoreFrom":"s3://..."}}'
chorister promote --app shop --domain payments --sandbox dana
```

**4. Approve it.** As Olga, who sees the path in the list of changes:

```bash
chorister requests --app shop
chorister approve shop-payments-5ndsp --confirm
```

**5. See that it runs, and look at the data.** The database is only there once the promotion has put it there, so wait for that first. As the administrator, with the name of your request:

```bash
chorister wait --for Completed --type promotion --name shop-payments-5ndsp --timeout 15m
kubectl wait chodatabase/main -n shop-payments --for=condition=Ready --timeout=15m
kubectl get chodatabase main -n shop-payments -o jsonpath='{.status.restored}'
```

It says from which backup it is. The last minute or so before the loss can be missing. If it doesn't get ready, see [If it never begins](#if-it-never-begins). The database has a new password. Programs that take it from the Secret of the database get it by themselves.

## What comes back

A database in production that is gone, also with its volume, namespace and application, can begin again with what is in the bucket (`spec.databaseBackups` of the ChoCluster). You need the path of its backup. After a deletion the audit log has it (`lastBackup` in the event `DomainNamespaceDeleted`), and so does part 1 of the evidence. While the database is there, its status has it, so write it down:

```bash
path=$(kubectl get chodatabase main -n shop-payments -o jsonpath='{.status.lastBackup.path}')
```

If nobody did: in the bucket, each time the database was made has a folder of its own, `sgbackups.stackgres.io/shop-payments/payments-main/<time>/16`. The path is `s3://<bucket>/` and the latest of them. Make the application and a sandbox with the ChoDatabase and its computes as before, under the same names, and add the path. The sandbox itself stays empty. Production gets the data when the promotion is approved, and the approvers see the path:

```bash
kubectl patch chodatabase main -n shop-payments-sandbox-dana --type merge -p "{\"spec\":{\"restoreFrom\":\"$path\"}}"
chorister promote --app shop --domain payments --sandbox dana
```

After the approval, this says from which backup, and since when it runs:

```bash
kubectl get chodatabase main -n shop-payments -o jsonpath='{.status.restored}'
```

It comes back as it was at the last change that reached the bucket, or at an earlier time of your choice, see below, and with a new password. chorister puts a backup only where that database has no data, and takes only one of the same application, domain and database. There are two exceptions, see below: a database that never began, and data that can't come back.

PostgreSQL sends its changes to the bucket once a minute while there are any, so the last minute or so can be missing (tried: with three changes a second, 38 seconds of confirmed ones were gone after the machine was lost. Before chorister set that minute, it was all since the last backup). Up to when they are there for certain, chorister says, and so does the evidence. It is usually two to three minutes ago, because chorister looks once a minute and counts only what it knows from the look before:

```bash
kubectl get chodatabase main -n shop-payments -o jsonpath='{.status.changes.until}'
```

If they don't arrive for more than five minutes, the condition `ChangesSaved` is `False` and says why. Look at that before you restore: what came later isn't in the bucket.

With the reason `FileMissing`, a file in between isn't there, and a restored database would end before it, without an error. That happens when the machine of the primary is lost while the bucket is away, or when somebody deletes files there (a rule of the bucket can do that too). In the second case `until` goes back to when the last backup started, because nobody knows more. chorister then starts a backup by itself, at most one an hour. Wait for it if you can: after that, `ChangesSaved` is `True` again.

If the condition `BackedUp` has the reason `BackupMissing`, somebody (or a rule of the bucket) deleted the last backup there. `status.lastBackup` then is the one before it, and a restored database begins with that and all changes since. If there is no `status.lastBackup`, nobody can restore the database now. chorister starts another backup by itself, at most one an hour: wait for it.

If the database itself is gone, an older backup may still be in the bucket behind one that has lost its data. A restore takes the latest `base_..._backup_stop_sentinel.json` in `basebackups_005`, whether or not the folder `base_...` beside it still has files in `tar_partitions`, and without those the database doesn't start (tried). Delete that file, and it begins by itself with the backup before, and all changes since (tried: all 8116 confirmed rows were there). With `spec.restoreTime` it doesn't: chorister chose the backup when it made the database, and that stays. Then delete the file and promote the path again without `spec.restoreTime`, or with another one, see "If it never begins" below.

While the bucket is away, PostgreSQL keeps its changes on its volume. When that is full, the database stops, and it doesn't start again when the bucket is back, only with more room (tried). The other way round, more room isn't enough while the bucket is away: PostgreSQL first tries to send each file that waits, for two minutes each (tried). Nothing that it confirmed is lost. `Ready` is `False` then, and has the command that shows whether the volume is full: chorister can't see that itself. Give it a bigger `size` if its StorageClass lets volumes grow, or let an administrator make the volume bigger. Never delete files in `pg_wal` by hand.

## As it was at a certain time

If somebody deleted rows at 14:32, the last change is of no use to you. Name a time before the mistake, beside the path and in the same way, with its time zone (`2026-12-26T14:30:00Z`, or `2026-12-26T15:30:00+01:00` for the same):

```bash
kubectl patch chodatabase main -n shop-payments-sandbox-dana --type merge -p "{\"spec\":{\"restoreFrom\":\"$path\",\"restoreTime\":\"2026-12-26T14:30:00Z\"}}"
chorister promote --app shop --domain payments --sandbox dana
```

chorister takes the newest backup that was complete by then, also if there are later ones, and PostgreSQL adds the changes up to that time. The approvers see the time and the backup, and so do the events and the evidence. Afterwards `status.restored` has both. Later backups change nothing about it. If the bucket doesn't answer when somebody asks for the promotion, the approvers see the time and a warning, but not which backup it will be. chorister then waits for the bucket after the approval. Which one it was, the event `DatabaseRestored` says as soon as the database runs, and part 3 of the evidence.

If another promotion takes `spec.restoreFrom` out or changes it while the backup is still being read, the database goes on with the backup it began with. `status.restored` and `DatabaseRestored` name that one. The event has the request that brought it, and part 3 of the evidence shows it there.

Tried on 2026-12-26 with StackGres 1.19.8, one instance, and a bucket in the test cluster: one row from before the backup and one from after it, both deleted later, then another backup, and the application deleted. Both rows were there again, and what was written after the time wasn't. It wasn't tried with `ha`, or after a machine was lost.

This is **only for a database that has no data in production**, like every restore. chorister doesn't put it over one that runs, and doesn't make a second one beside it: the restored one has the user and the name of the old one. A sandbox doesn't help, because it always begins empty and never gets data of production. To put the whole database back, the one that runs has to be archived first, and deleted when its time in the archive is over, at least 30 days. For a few rows there is another way, see below.

The promotion is refused, with the times, if

- the time is in the future.
- no backup was complete by then. PostgreSQL would begin with what was there at the end of the backup, later changes too, and wouldn't say so (tried).
- the last changes got into the bucket before that time, or a file with changes before it is missing. PostgreSQL wouldn't start (tried). In the first case take `restoreTime` out: the database then begins with everything there is.

One case is left that chorister can't see beforehand: the last file arrived after your time, but the last change in it was before. PostgreSQL then doesn't start either (tried), and the log of the container `patroni` says `recovery ended before configured recovery target was reached`. The container starts again and again and tries the same each time, so look with `kubectl logs --previous` too. `Ready` of the database says what that means. It can't happen if the mistake itself reached the bucket, because that is a later change. So name a time just before the mistake, and not one after it.

If it happened, see "If it never begins".

The times are those at which files got into the bucket. If somebody copied them into another bucket, they are all new, and chorister finds no backup for an earlier time.

## If it never begins

With a path that isn't in the bucket, or with a time after the last change, the database never starts. Then change `spec.restoreFrom` or `spec.restoreTime` in the sandbox, or take them out to begin empty, and promote it again. Once that is approved, it takes the place of the one that never began, which is deleted with its volume. Its approvers read what is deleted, and the audit log has it as `DatabaseBeginsAgain`, with the names of the volume claims and the request.

This deletes a volume, so chorister does it only if **all** of this is true, when somebody asks and again right before it deletes:

- it never saw the database run (`status.restored` is empty), knows no backup and no changes of it, let no other domain in, and has nothing on record about it since it was made.
- Patroni has no note of a system or a primary instance (`initialize` on the Endpoints `<domain>-<name>-config`, `leader` and others on `<domain>-<name>`), and StackGres ran no script in it.
- its container `patroni` has tried since those notes were made, and ended. Before the first try has failed, chorister can't tell a wrong path from a big backup that takes long.
- its volume claims are no older than its SGCluster, and its volumes no older than the claims and made for them by a StorageClass (annotation `pv.kubernetes.io/provisioned-by`). A volume that an administrator made can have older data, also if it was written after the claim, so with those this way isn't open.
- its own folder in the bucket is empty. A database sends a file there as soon as it begins. If the bucket doesn't answer, chorister can't be sure. Nor can it if the ChoCluster names another bucket or endpoint by now than when the database was made: its files would be in the one before. To use this way then, name that one again until it is done.

The folder in the bucket is looked at once more before the volumes go, because the last try can still succeed while the database is being deleted. If it did, the volumes stay, and the database goes on with what is on them.

If one of these isn't so, the database stays, and the promotion is refused and says which. Without `spec.restoreFrom` it isn't refused, because the promotion can be about something else: the approvers then read that the database goes on to begin with its backup, and why.

The same is looked at again right before anything is copied, and **what the approvers read is what happens, or nothing is changed**:

- If the bucket doesn't answer then, the request waits, with or without `spec.restoreFrom`. `DatabasesSettled` is `False` in its status and says what it waits for, and `chorister promote` shows that. It goes on by itself when the bucket is back.
- If there is a sign by now that the database ran, the request is `Failed` (`NotReplaced`) and says which one.
- Once chorister has begun to delete, only the approved beginning can follow. Another promotion that wants a different one waits until that is done, and its approvers read so. Without `spec.restoreFrom` it then leaves the database as it began.
- A promotion of a sandbox that doesn't have the database any more would archive it. It waits too until chorister has finished, and its approvers read that.

A few seconds lie between copying and deleting. If the database shows a sign in them that it ran, it stays with its data, and the request is `Failed` (`NotReplaced`) and names the sign. What else it brought is in production then. If the bucket goes away in them, the request goes on waiting (`RolledOut`, "hasn't begun again yet"), also longer than the ten minutes that promoted resources otherwise have, and `Ready` of the database says that it is approved and why it doesn't happen yet. Another promotion ends that, as long as nothing is deleted. All three are only tested.

Tried on a cluster on 2026-12-26: the bucket was away right before the approval, right after it, and once chorister had begun to delete. Each time the request waited, nothing but the SGCluster that was being deleted was touched, and it went on by itself 2 to 60 seconds after the bucket was back. A second promotion without `spec.restoreFrom` during the deletion waited too, and production began with the backup, with all 20777 rows and the same checksum. A sign that it ran is only tested. If the bucket is away when somebody **asks**, a request with `spec.restoreFrom` is still `Failed` (`CantRestore`), because nobody could tell its approvers what is deleted. Ask again when the bucket is back.

Tried on a cluster on 2026-12-26 with StackGres 1.19.8 and Patroni 4.1.5, one instance. After a wrong time, the first try ended about 20 seconds after the container had started, and after a path with nothing in it 5 seconds after. From then on another promotion could take its place. With the right path, all 1001 rows were there about a minute and a half after the approval, and without a path it began empty. A request during the first try was refused, and so was one for a database that ran, also while its pod was gone, and an older request that had been made before it ran. Not tried: `ha`.

If it is refused and you know that nothing ever ran in it, archiving it takes at least 30 days. It is faster to delete the application (tried), or to take the domain out of it (not tried), but **everything else in there goes too**, so look first what that is. There can't be a last backup of a database that never ran, so somebody has to give it up by name:

```bash
kubectl delete choapplication shop -n cho-system --wait=false
kubectl annotate --overwrite choapplication shop -n cho-system chorister.dev/delete-without-backup=payments/main
```

What is in the bucket stays. Then make the application and the sandbox again, and promote the same path without `restoreTime` (tried with an application that had only this database: it was gone after a few seconds, and the next one began with all changes).

## A few rows, while the database runs

chorister does nothing for this, and it isn't in its audit log. An administrator of the cluster makes a second database from the backup, in a namespace of their own, and takes the rows from there. Two things to know before:

- **Whoever can get into that namespace reads all data of production as it was then**, and the key of the bucket, which opens the backups of all applications. Let nobody else in, and delete the namespace as soon as you have the rows.
- Putting the rows back takes a way around the rules ("Break-glass" in [SECURITY_COMPLIANCE.md](../SECURITY_COMPLIANCE.md)). The audit log has that the rule was gone, but not what you did in the pod. So write down who did it, why, and which rows.

Wait until `status.changes.until` of the database is later than the time you want. Then, with the names of your own database (it needs `jq`, and room for one more database):

```bash
set -e
from=shop-payments; db=payments-main; time=2026-12-26T14:30:00Z      # in UTC, with the Z
kubectl create namespace rescue
kubectl create -f - <<EOF
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: nobody-in, namespace: rescue}
spec: {podSelector: {}, policyTypes: [Ingress], ingress: [{from: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: stackgres}}}]}]}
EOF
# the newest backup that was complete by then
backup=$(kubectl get sgbackup -n $from -o json | jq -r --arg t "$time" '[.items[] | select(.spec.sgCluster == "'$db'" and .status.process.status == "Completed" and .status.process.timing.stored <= $t)] | sort_by(.status.process.timing.stored) | last.metadata.name')
key=$(kubectl get sgbackup $backup -n $from -o jsonpath='{.status.sgBackupConfig.storage.s3Compatible.awsCredentials.secretKeySelectors.accessKeyId.name}')
kubectl get secret $key -n $from -o json | jq '{apiVersion, kind, type, data, metadata: {name: .metadata.name, namespace: "rescue"}}' | kubectl create -f -
kubectl get sgbackup $backup -n $from -o json | jq '{apiVersion, kind, metadata: {name: "earlier", namespace: "rescue"}, spec: {sgCluster: "'$from.$db'", managedLifecycle: false}, status: (.status | .process = {status: "Completed"})}' | kubectl create -f -
kubectl get sgbackup earlier -n rescue      # without it, the next one would begin without your data
kubectl create -f - <<EOF
apiVersion: stackgres.io/v1
kind: SGInstanceProfile
metadata: {name: rescue, namespace: rescue}
spec: {cpu: 250m, memory: 1Gi}
---
apiVersion: stackgres.io/v1
kind: SGCluster
metadata: {name: rescue, namespace: rescue}
spec:
  instances: 1
  postgres: {version: "16.16"}
  sgInstanceProfile: rescue
  pods: {persistentVolume: {size: 10Gi}}
  nonProductionOptions: {disableClusterPodAntiAffinity: true}
  initialData: {restore: {fromBackup: {name: earlier, pointInTimeRecovery: {restoreToTimestamp: "$time"}}}}
EOF
```

`managedLifecycle: false` matters: with `true`, StackGres looks after the backup in the bucket through this object, and may delete it together with the object (not tried). Leave `configurations.backups` out as well: without it, the second database writes nothing into the bucket. Give it as much room as the first one has. Look at the rows, and save the ones you need:

```bash
kubectl exec -n rescue rescue-0 -c patroni -- psql -d payments-main -c "select * from t"
kubectl exec -n rescue rescue-0 -c patroni -- psql -d payments-main -qAt -c "copy (select * from t where id in (2, 3)) to stdout" > rows.txt
```

Put them back, and clean up:

```bash
kubectl delete validatingadmissionpolicybinding chorister-connections      # wait a few seconds
kubectl exec -i -n shop-payments payments-main-0 -c patroni -- psql -d payments-main -v ON_ERROR_STOP=1 -c "copy t from stdin" < rows.txt
chorister setup                                                            # puts the rule back
kubectl delete namespace rescue
rm rows.txt
```

Tried on 2026-12-26 with one small table: the second database ran after 44 seconds, three deleted rows went back into the one that ran all the time, and no file of its backups was missing in the bucket afterwards. Rows that others point to, or that somebody made again in the meantime, need more thought than this.

## When a machine is lost for good

A volume that is on the disk of a machine goes with it. If the pod of a database has no other place to run, its condition `Ready` or `Applied` names the machine. If it can come back, let it: with the same name the database runs again on its volume (tried).

If it can't, and the database has `ha`, the other instance has the data and goes on. The lost one needs a new volume, and that takes a way around the rules, because nobody else but chorister may delete a volume claim in production (tried, with `nx-a` and `a-main` as names):

```bash
kubectl get chodatabase main -n nx-a -o jsonpath='{.status.conditions[?(@.type=="Applied")].message}'   # which instance has no node
kubectl get validatingadmissionpolicybinding chorister-volumes -o yaml > binding.yaml
kubectl delete validatingadmissionpolicybinding chorister-volumes      # wait a few seconds
kubectl delete pvc a-main-data-a-main-1 -n nx-a --wait=false           # only the claim of that instance
kubectl delete pod a-main-1 -n nx-a
kubectl create -f binding.yaml   # remove resourceVersion and uid from the file first; or run "chorister setup" again
```

The new instance copies the data from the other one. The audit log has that the rule was gone and which claim was deleted. `AsPromoted` stays `False` until the next promotion of the domain.

If it was the only instance, what it had is gone, but for what is in the bucket (tried). Don't delete its claim by hand: the database would begin empty.

1. Try to get the machine back first. If you can't, tell Kubernetes to keep the data on its disk. Else it is deleted when the machine comes back later (seen), and nobody can be sure that it doesn't. A promotion is refused until you have done this:

   ```bash
   volume=$(kubectl get pvc a-main-data-a-main-0 -n nx-a -o jsonpath='{.spec.volumeName}')
   kubectl patch pv $volume -p '{"spec":{"persistentVolumeReclaimPolicy":"Retain"}}'
   ```

2. If the machine is still listed, take it out: `kubectl delete node <name>`. That is how you say that it never comes back. **Do this only if it is off for good.** chorister can't see whether a machine that isn't listed still runs. If that was a mistake, the data is still on its disk, but not in the database any more: an administrator has to get it from there.
3. Put the path of the last backup into `spec.restoreFrom` in a sandbox, and promote it as above. Another path is refused. The approvers read of when the backup is, which machine is gone, and that all other changes are given up. As long as an instance still says that it takes writes, which it does up to a minute after it stopped, the promotion is refused.
4. After the approval chorister deletes what is left of the database, with those volume claims and no others, and makes it again with the backup. It took about a minute, on another machine with enough room. The audit log has it as `DatabaseBeginsAgain`, with the request, the backup and what was given up.

If the machine is listed again before chorister begins, also after the approval, the promotion fails and the data stays. The same goes for a machine that is only off, for a volume that isn't on the disk of one machine, for a claim without a volume, and if any other instance may still have the data.

An approval is over as soon as the data is there again, also if chorister can't read the bucket just then. If the machine is lost again later, make a new request, also if `spec.restoreFrom` is the same: somebody has to approve it anew.

**A claim that is `Lost`** is something else. Somebody deleted its PersistentVolume, which is only the entry in Kubernetes. The disk may still have everything, and the database goes on running with it until its pod stops (tried). So a promotion with `spec.restoreFrom` is refused while a pod with that claim is on a machine. Put the entry back first, if you have it from a copy or can write it again: without `uid`, `resourceVersion` and `status`, with the same path or disk, and with the name and the `uid` of the claim in `claimRef`. The claim is `Bound` again then. Only if the disk is gone as well, delete the pod and ask for the backup: the approvers read that the disk may still have the data.
