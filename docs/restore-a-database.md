# Getting a database back

A database in production that is gone, with its volume, namespace and application, can begin again with what is in the bucket (`spec.databaseBackups` of the ChoCluster). You need the path of its backup. After a deletion the audit log has it (`lastBackup` in the event `DomainNamespaceDeleted`), and so does part 1 of the evidence. While the database is there, its status has it, so write it down:

```bash
path=$(kubectl get chodatabase main -n shop-pay -o jsonpath='{.status.lastBackup.path}')
```

If nobody did: in the bucket, each time the database was made has a folder of its own, `sgbackups.stackgres.io/shop-pay/pay-main/<time>/16`. The path is `s3://<bucket>/` and the latest of them. Make the application and a sandbox with the ChoDatabase and its computes as before, under the same names, and add the path. The sandbox itself stays empty. Production gets the data when the promotion is approved, and the approvers see the path:

```bash
kubectl patch chodatabase main -n shop-pay-sandbox-dana --type merge -p "{\"spec\":{\"restoreFrom\":\"$path\"}}"
chorister promote --app shop --domain pay --sandbox dana
```

After the approval, this says from which backup, and since when it runs:

```bash
kubectl get chodatabase main -n shop-pay -o jsonpath='{.status.restored}'
```

It comes back as it was at the last change that reached the bucket, not at a time of your choice, and with a new password. chorister puts a backup only where that database has no data, and takes only one of the same application, domain and database. The one exception is data that can't come back, see below.

PostgreSQL sends its changes to the bucket once a minute while there are any, so the last minute or so can be missing (tried: with three changes a second, 38 seconds of confirmed ones were gone after the machine was lost. Before chorister set that minute, it was all since the last backup). Up to when they are there for certain, chorister says, and so does the evidence. It is usually two to three minutes ago, because chorister looks once a minute and counts only what it knows from the look before:

```bash
kubectl get chodatabase main -n shop-pay -o jsonpath='{.status.changes.until}'
```

If they don't arrive for more than five minutes, the condition `ChangesSaved` is `False` and says why. Look at that before you restore: what came later isn't in the bucket.

With the reason `FileMissing`, a file in between isn't there, and a restored database would end before it, without an error. That happens when the machine of the primary is lost while the bucket is away, or when somebody deletes files there (a rule of the bucket can do that too). In the second case `until` goes back to when the last backup started, because nobody knows more. chorister then starts a backup by itself, at most one an hour. Wait for it if you can: after that, `ChangesSaved` is `True` again.

If the condition `BackedUp` has the reason `BackupMissing`, somebody (or a rule of the bucket) deleted the last backup there. `status.lastBackup` then is the one before it, and a restored database begins with that and all changes since. If there is no `status.lastBackup`, nobody can restore the database now. chorister starts another backup by itself, at most one an hour: wait for it.

If the database itself is gone, an older backup may still be in the bucket behind one that has lost its data. A restore takes the latest `base_..._backup_stop_sentinel.json` in `basebackups_005`, whether or not the folder `base_...` beside it still has files in `tar_partitions`, and without those the database doesn't start (tried). Delete that file, and it begins by itself with the backup before, and all changes since (tried: all 8116 confirmed rows were there).

While the bucket is away, PostgreSQL keeps its changes on its volume. When that is full, the database stops, and it doesn't start again when the bucket is back, only with more room (tried). The other way round, more room isn't enough while the bucket is away: PostgreSQL first tries to send each file that waits, for two minutes each (tried). Nothing that it confirmed is lost. `Ready` is `False` then, and has the command that shows whether the volume is full: chorister can't see that itself. Give it a bigger `size` if its StorageClass lets volumes grow, or let an administrator make the volume bigger. Never delete files in `pg_wal` by hand.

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
