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

It comes back as it was at the last change that reached the bucket, not at a time of your choice, and with a new password. chorister puts a backup only where that database has no data, and takes only one of the same application, domain and database.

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

If it was the only instance, what it had is gone, but for what is in the bucket. Don't delete its claim before you have decided that: the database would begin empty. Nobody has tried yet how to get the backup into a database that is still there.
