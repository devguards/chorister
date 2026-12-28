# Encryption

**When you need it:** before the first promotion, if your cluster has more than one machine, because without encryption between them nothing goes into production. And before you store data that is `confidential` or `restricted`.

**Who does it:** whoever runs the cluster. If you only develop, you don't need this page.

chorister doesn't encrypt anything itself, it checks that the platform does: between nodes for every application, on disks for domains with `sensitivity: confidential` or `restricted`.

## Between nodes

Cilium can encrypt what pods send to pods on other nodes, for the whole cluster. The nodes need a kernel with WireGuard (Linux 5.6 or newer, nearly always there) and UDP port 51871 open between them. With Helm, using the version and values you installed Cilium with:

```bash
helm upgrade cilium cilium/cilium --version <version> -n kube-system --reuse-values \
  --set encryption.enabled=true --set encryption.type=wireguard
kubectl -n kube-system rollout restart daemonset/cilium
```

IPsec works too, see [Cilium's documentation](https://docs.cilium.io/en/stable/security/network/encryption/).

Every five minutes the controller asks each node what it runs. The answer is the condition `TrafficEncrypted` of every application and of the ChoCluster, and an application is `Ready` only while it is `True`:

| `TrafficEncrypted` | Reason | Meaning |
|---|---|---|
| `True` | `Encrypted` | Every node encrypts |
| `True` | `OneNode` | The cluster has one node, so nothing goes from node to node. Turn encryption on before you add another one |
| `False` | `NotEncrypted` | At least one node says that it doesn't. The message names it |
| `Unknown` | `CannotTell` | A node has no Cilium agent that is ready, some nodes use WireGuard and others IPsec, so they may not encrypt to each other, or this isn't Cilium |

If production is in another cluster, all of this is about the nodes over there, also for the application and the ChoCluster in the home cluster, and the messages name that cluster. chorister doesn't say then what the nodes of the home cluster do. Its account in the other cluster has to list nodes, pods and CiliumNodes there, and read the ConfigMap `cilium-config`.

**No promotion into production begins unless it is `True`** in the cluster of production. People can approve meanwhile: `chorister promote`, `chorister approve` and the page say what it waits for, and it goes on by itself, about half a minute after the last node encrypts. The nodes are asked again right before it begins, and its images are scanned again if the last scan is older than a day. A sandbox isn't held up.

**What is open or runs stays so.** Otherwise one node that starts anew would stop everybody. So traffic goes on in clear when encryption ends, and a promotion that has begun is brought to its end.

The audit log has each change once, by nobody, because chorister sees it and not who made it: `TrafficNotEncrypted`, `TrafficEncrypted`, `TrafficOnOneNode`, and `TrafficEncryptionUnknown` when a node couldn't be asked for 15 minutes. The first look is there too, and every 90 days that it is still so, because a log keeps events only for a time. When chorister hadn't asked for more than half an hour, for example because it wasn't running, the next answer says since when (`nobodyAskedSince`). So `chorister admin evidence collect` can say for each moment of its period whether all nodes encrypted each time chorister asked, or that nobody knows: because chorister was away, didn't ask for long or ran without its log, because the ChoCluster was deleted, or because events are missing in the log. For each time in clear or unknown it lists the promotions that began then. What was over between two looks isn't there.

The check `traffic-encrypted` in `chorister admin compliance report` asks the nodes again (it is `Unknown` with production in another cluster, which this command doesn't read), and `chorister admin cluster requirements` shows how to turn encryption on.

### What stays in clear

- Traffic between pods on the same node. It doesn't leave the machine.
- Traffic to and from a node itself, and pods on its network.
- What enters or leaves the cluster.

If that isn't enough for your data, use TLS in the services as well. chorister makes no certificates for that.

### Strict mode of Cilium

Cilium has to know that an address belongs to a pod before it encrypts what goes there. Its [documentation](https://docs.cilium.io/en/v1.18/security/network/encryption/#egress-traffic-to-not-yet-discovered-remote-endpoints-may-be-unencrypted) says that the first packets to a pod that has just started can leave a node in clear, if the sender may reach addresses outside the cluster. A policy that doesn't let it is one of the ways out that it names. By default chorister's policies let programs reach only what is declared, so this is left for domains that may reach addresses on the internet.

The other way is strict mode, which drops what would leave a node in clear. For Cilium 1.18, by the same page:

- Set `encryption.strictMode.enabled=true` and `encryption.strictMode.cidr=<the addresses of pods>`.
- It works with WireGuard only, not with IPsec, and with IPv4 only. IPv6 isn't protected.
- Unless Cilium routes directly and the addresses of nodes and pods are apart, it also needs `encryption.strictMode.allowRemoteNodeIdentities=true`, and then lets through in clear what goes to or comes from the address of a node.
- A pod that has just started can't be reached until the other nodes know it.

chorister neither asks for it nor checks it: it doesn't fit every cluster, a wrong range of addresses would protect nothing or cut something off, and nothing that a node says tells whether the range is right. Nobody has tried chorister with it.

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
