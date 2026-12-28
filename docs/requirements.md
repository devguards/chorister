# What your cluster needs

Read this before you install chorister into a cluster of your own. To try it on your computer, [Getting started](getting-started.md) has a script that makes a cluster with all of it.

Kubernetes 1.33 or later. When a namespace is deleted there, its pods go first and its network policies last. Older versions have no such order, so a pod that
takes long to stop could be open to everybody, and neither `chorister setup` nor the controller starts there. Leave the feature gate `OrderedNamespaceDeletion` on: chorister
can't see whether somebody turned it off.

chorister runs Loki, Mimir, Alloy and Grafana itself. It installs no other operators, but looks every few minutes whether what it uses is there and works. `chorister admin cluster requirements` shows it, with `--output yaml` also the commands that install it:

| | Without it |
|---|---|
| **Cilium**, required | Nothing closes the paths between applications. The ChoCluster isn't `Ready` |
| Encryption between nodes, a setting of Cilium | No promotion into production begins, and no application is `Ready`. With a single node nothing goes from node to node, so there it isn't needed. See [encryption.md](encryption.md) |
| A default StorageClass | Loki gets no disk, so the audit log is only in the output of the controller. Mimir gets none either, so there are no metrics |
| Cilium's Gateway API | Nothing can be published to the internet |
| StackGres | A ChoDatabase gets no database. With StackGres it runs. For backups, name a bucket in `spec.databaseBackups` of the ChoCluster |
| Tetragon | Nobody logs which programs run in restricted domains and regulated applications |

Queues (NATS), caches (Dragonfly) and image scans (Trivy) need no operator.

## Install it

Nobody publishes an image of chorister yet. [Build it](getting-started.md#1-build-it), push the image to a registry that your cluster can pull from, and as an administrator of the cluster:

```bash
chorister setup --image registry.example.com/chorister:1.0
```

It looks at the cluster first, and changes nothing if something necessary is missing. Then [begin with your own application](begin-with-your-own-application.md).
