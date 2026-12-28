# Sizes

What `size: small`, `medium` and `large` of a ChoDatabase, a ChoQueue and a ChoCache are. Without a size, or with another name, it is `small`. For a ChoCompute, `size` does nothing: write `resources` there.

CPU is in cores: `250m` is a quarter of one. `Mi` and `Gi` are memory, or room on a disk.

## ChoDatabase

| Size | CPU | Memory | Disk |
|---|---|---|---|
| `small` | 1 | 2Gi | 10Gi |
| `medium` | 2 | 4Gi | 50Gi |
| `large` | 4 | 8Gi | 200Gi |

This is for PostgreSQL itself. A few small helpers run beside it, and may together use up to one core and 1Gi more. With `ha: true` there are two of all of it.

A disk can grow with a larger size, if its StorageClass allows that. It never gets smaller, so there is no way back from `medium` to `small`.

## ChoQueue

| Size | CPU, from | CPU, at most | Memory, from | Memory, at most |
|---|---|---|---|---|
| `small` | 100m | 250m | 128Mi | 256Mi |
| `medium` | 250m | 500m | 512Mi | 1Gi |
| `large` | 500m | 1 | 1Gi | 2Gi |

"From" is what is kept free for it on a machine (`requests`), and "at most" is where it ends (`limits`). If you write `resources`, that counts and not the size. The disk doesn't depend on the size: `storageSize`, or 1Gi without it.

## ChoCache

| Size | CPU, from | CPU, at most | Memory, from | Memory, at most |
|---|---|---|---|---|
| `small` | 100m | 250m | 128Mi | 256Mi |
| `medium` | 250m | 500m | 512Mi | 1Gi |
| `large` | 500m | 1 | 1Gi | 2Gi |

Here, too, `resources` counts and not the size. A disk is only there with `persistence`, and is as big as `persistence.size` says.

[All fields](fields.md) has the other settings of the three.
