# Encryption

chorister doesn't encrypt anything itself. For domains with `sensitivity: confidential` or `restricted` it checks that the platform does.

## Between nodes

Cilium can encrypt what pods send to pods on other nodes, for the whole cluster. The nodes need a kernel with WireGuard (Linux 5.6 or newer, nearly always there) and UDP port 51871 open between them. With Helm, using the version and values you installed Cilium with:

```bash
helm upgrade cilium cilium/cilium --version <version> -n kube-system --reuse-values \
  --set encryption.enabled=true --set encryption.type=wireguard
kubectl -n kube-system rollout restart daemonset/cilium
```

IPsec works too, see [Cilium's documentation](https://docs.cilium.io/en/stable/security/network/encryption/).

Every five minutes the controller asks each node what it runs. An application with a sensitive domain is `Ready` only while all of them encrypt:

| `TrafficEncrypted` | Reason | Meaning |
|---|---|---|
| `True` | `Encrypted` | Every node encrypts |
| `False` | `NotEncrypted` | At least one node says that it doesn't. The message names it |
| `Unknown` | `CannotTell` | A node has no Cilium agent that is ready, or this isn't Cilium |

This is a check, not a lock: traffic goes on when encryption is off. The check `traffic-encrypted` in `chorister admin compliance report` asks the nodes again, and fails when one doesn't encrypt.

What Cilium leaves in clear: traffic between pods on the same node, to and from a node itself and pods on its network, and what enters or leaves the cluster. If that isn't enough for your data, use TLS in the services as well.

## At rest

chorister can't see whether a disk is encrypted, so it goes by what its StorageClass says. Either the class asks its driver for it, which counts for the drivers of AWS EBS, Ceph (also with Rook), Longhorn, Alibaba Cloud disks, Scaleway and IBM Cloud VPC:

```yaml
parameters:
  encrypted: "true"
```

or you declare it. Google Cloud and Azure encrypt every managed disk and their classes don't mention it. Any other driver needs this too, also with `encrypted: "true"`: a driver that doesn't know the parameter ignores it without a word and makes a plain disk. Do this only if it's true, because chorister and the compliance report take your word for it:

```bash
kubectl annotate storageclass <name> storageclass.kubernetes.io/is-encrypted=true
```

If the parameter says `"false"`, or `"true"` with one of the drivers above, the annotation doesn't count. Making encrypted volumes and keeping their keys is up to the platform.

| Domain | A database, queue, cache with persistence, or block and file storage |
|---|---|
| `confidential`, `restricted`, and sandboxes of them | Isn't created until its class is known to encrypt. `Ready` is `False` with the reason `DiskNotEncrypted` |
| Others | Is created. The condition `DiskEncrypted` is `False` or `Unknown` when the class doesn't encrypt or doesn't say |

A cache or storage uses the `storageClass` in its spec. Without one, a sensitive domain gets the default class if that encrypts, else another one that does. Databases do the same in every domain.

A volume can't change its class. When a domain becomes sensitive while its data is on a plain disk, chorister says so, leaves what runs alone, and applies no further changes to it until the data has moved. A database goes on getting its backups.

Not checked: object storage, backups, the volume of the audit log, and the disks of the nodes, where containers keep temporary files.
