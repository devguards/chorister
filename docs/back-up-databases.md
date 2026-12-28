# Back up databases

**When you need it:** before the first database goes into production. Without this, chorister makes no backups, and what is lost is gone.

You name one bucket for the whole cluster. From then on chorister backs up every database in production once a day, and PostgreSQL sends its changes there about once a minute. Databases in sandboxes have no backups.

## Before you begin

- You are the administrator of the cluster. StackGres runs in it.
- **A bucket** in a storage that speaks the protocol of Amazon S3. chorister doesn't make it. Take one that is used for nothing else.
- **A key for that bucket** that may read, write, list and delete in it, and nothing else. It opens the backups of all applications.
- Outside the cluster, the storage has to answer over `https`.
- No rule of the bucket may delete files by age. chorister looks after that, and a missing file can make a backup worthless.

## Steps

**1. Put the key into a Secret** in the namespace of chorister. The two names before the `=` have to be exactly these. Write the values into two files first, so that they don't stay in your terminal. As the administrator:

```bash
kubectl create secret generic backups -n cho-system --from-file=accessKeyId=id.txt --from-file=secretAccessKey=key.txt
```

A line break at the end of a file becomes part of the key, so write them with `printf %s`. Delete the files afterwards.

**2. Name the bucket** in the ChoCluster, the settings for the whole cluster. There is one, called `default`, and `chorister setup` has made it. As the administrator, open it:

```bash
kubectl edit chocluster default
```

Add `databaseBackups`, with your own values, and leave the rest as it is. The whole object then looks like this:

```yaml
apiVersion: chorister.dev/v1alpha1
kind: ChoCluster
metadata:
  name: default
spec:
  observability:
    retention: {metrics: 30d, logs: 14d}
  databaseBackups:
    bucket: shop-backups
    endpoint: https://s3.eu-central-1.amazonaws.com
    region: eu-central-1             # leave it out if the storage has none
    credentialsSecret: backups       # the Secret from step 1
```

For a storage inside the cluster, `endpoint` is `http://<service>.<namespace>.svc:<port>`.

**How long they stay:** as many days as the application keeps an archived database, `policy.archiveRetention`, at least 30.

## How you see that it worked

The first backup starts as soon as a database runs in production. For the ChoDatabase `main` in the domain `payments`, as the administrator:

```bash
kubectl get chodatabase main -n shop-payments -o jsonpath='{range .status.conditions[*]}{.type}={.status} {.message}{"\n"}{end}'
kubectl get chodatabase main -n shop-payments -o jsonpath='{.status.lastBackup.path}'
```

`BackedUp` is `True` and names the last backup. `ChangesSaved` says up to when the changes are there. The second command shows the path of the last backup. **Write it down outside the cluster**: you need it if the whole cluster is lost.

`chorister admin compliance report --app shop` has the check `databases-backed-up`. It fails when a backup is missing or older than two days.

**Then try to get one back**, once, before you need it: [Get a database back](restore-a-database.md). An auditor asks for that, too.

## If it doesn't work

| What you see | What to do |
|---|---|
| `BackedUp` has the reason `NoBackups` | The ChoCluster names no bucket. Do step 2 |
| `NotSeen` | chorister can't look into the bucket. The message says why. Check the address, the key and what it may do |
| `BackupMissing` | Somebody, or a rule of the bucket, deleted the last backup. chorister makes another one |
| `ChangesSaved` is `False` | The changes don't arrive. The disk of the database fills up meanwhile, so look soon |

This was tried with a bucket in the test cluster, not yet with the one of a cloud provider.
