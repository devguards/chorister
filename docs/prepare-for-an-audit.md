# Prepare for an audit

**When you need it:** somebody from outside will ask who could reach what, who changed production, and who allowed it. The best time to begin is months before, because an auditor looks at a period, and nobody can write a log afterwards.

chorister makes nobody compliant. It collects what the auditor asks for, and [this table](../SECURITY_COMPLIANCE.md) says which controls it supports. It knows nothing of your laptops, contracts or trainings.

## Before you begin

You are an administrator of the cluster who may read its pods, nodes, network policies and logs. The administrator types everything on this page, except for the last check, which is the auditor's.

**The example** is the shop from [Getting started](getting-started.md). If you don't have it, [make it](example-shop.md#make-the-shop).

## 1. When the period begins

- **Choose how strict it is.** `policy.compliance` is `essential`, `standard` or `regulated`: see [Security and compliance](../SECURITY_COMPLIANCE.md). To make it stricter later is possible. To make it easier needs an approval.
- **See how long the log stays.** Set `policy.auditRetention` in the ChoApplication to the period and some months more. chorister keeps at least two years. Give the log a disk, or a bucket, that holds that much: [Look after the audit log](audit-log.md#where-loki-keeps-its-data).
- **[Turn on encryption](encryption.md)**, between machines and on disks.
- **[Set up backups](back-up-databases.md)**, if you have databases. [Get one back](restore-a-database.md), too. An auditor asks whether you tried.

## 2. Each month

As the administrator:

```bash
chorister admin compliance report --app shop
chorister admin access --app shop
chorister admin member audit --app shop
```

The first one checks the settings, the second one the network, and the third one who still has access. Repair what they find then, and not in the week before the audit. `Unknown` means that chorister couldn't check it. Look why. It is no `Pass`, and an auditor won't take it for one.

## 3. A few weeks before

Collect the evidence once for yourself, as below, and open `SUMMARY.html`. It begins with what is wrong, then what was wrong for a while, then what couldn't be checked. An auditor reads the same page. For each line, write down what happened and what you did about it.

You can't take an old finding out, and shouldn't try: a gap in the log is a finding of its own, and a worse one.

## 4. Collect the evidence

The audit log is inside the cluster. The first command opens a way to it from your computer, and has to go on running. As the administrator:

```bash
kubectl -n cho-monitoring port-forward service/loki 3100 > /dev/null &
sleep 3    # until the way is open
export CHORISTER_LOKI_URL=http://localhost:3100
chorister admin audit verify
chorister admin evidence collect --app shop --since 1y --output shop.tar.gz
```

`audit verify` says `intact` if nobody changed or removed an entry. `--since` has to reach back to the beginning of the period.

At the end stands `Digest: sha256:...`. That is a checksum of everything in the file.

If something couldn't be read, the file is there all the same, and the command ends with an error that says what. Repair that and collect again. `--allow-partial` only accepts it.

## 5. Give it to the auditor

- **The file.** It has names of people in it, and the log of the *whole* cluster, also of other applications. Send it only to those who may see that.
- **The digest, in another way**, for example by phone. Otherwise whoever can change the file can change the digest too.
- **How to check it.** They need the program `chorister`, but not your cluster. As the auditor:

```bash
chorister admin evidence verify shop.tar.gz --digest sha256:5c4c...
```

[Collect evidence for an audit](evidence.md) says what is in the file, what it shows and what it doesn't, and how to sign it with a key.

## If it doesn't work

| What you see | What to do |
|---|---|
| `audit verify` says that the oldest events are missing | If the log is older than the time that it is kept, that is normal: add `--accept-expired`. Otherwise somebody removed them. Find out who |
| The command can't reach Loki | The `port-forward` ended. Start it again |
| `verify` says `Unverified` | Nobody gave it the digest. It then only knows that the files fit together, not who made them |
| It says that there was no log for some time | Part 1 says from when to when. You can't fill that. Say why it was so |
