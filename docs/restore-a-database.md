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
