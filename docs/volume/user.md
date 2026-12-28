# Volumes — User Guide

> **Status: PARTLY BUILT** · Scope: `pkg/storage/volume/` · Last verified: 2026-12-27
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [user.md](user.md).

---

## What works today

Storage classes are used in one place: the diskless-NBD export server of the
bootstrap container, which holds the root volume of each `diskless-nbd`
machine. You choose the class of those root volumes and, for the local
class, where they live:

| pxeboot flag | Container variable | Default |
|---|---|---|
| `--nbd-storage-class` | `BOOTSTRAP_NBD_STORAGE_CLASS` | `general` |
| `--nbd-volume-dir` | `BOOTSTRAP_NBD_VOLUME_DIR` | `<data-dir>/nbd` |

Both settings are read only when the boot manifest names a `diskless-nbd`
machine. Such a manifest also needs `--nbd-volume-size`
(`BOOTSTRAP_NBD_VOLUME_SIZE`), the size of a new root volume in bytes.

The built-in classes are `general` (local files on the boot node, the
default), `replicated` and `object`. Only `general` works:

- `general`: one sparse file per machine, `<hostname>.img`, under the NBD
  volume directory. It is made when the machine first attaches. A volume that
  exists keeps its size when you change `--nbd-volume-size`.
- `replicated`: start-up stops, because the platform has no replicated
  block provider yet.
- `object`: start-up stops, because object storage is not a block volume.
- a class that is not configured: start-up stops and names the class.

The settings, the errors and the rest of the NBD configuration are in
[bootstrap/engineering.md](../bootstrap/engineering.md#nbd-export-server-pkgbootstrapnbd).

## What is not built

- **Replicated or pool-backed volumes.** No block store provider exists; it
  waits for a volume API in the go-quicbaas SDK.
- **A `volume` section in the platformd configuration.** platformd has no
  storage classes.
- **An attestation check before a volume is mounted.**
- **Container and VM disks on platform volumes.** A container mount of type
  `volume` is a podman named volume on the host. VM disks are not taken
  from a storage class.
- **Live migration on volumes.** Live migration needs the shared-storage
  declaration described in [compute/user.md](../compute/user.md#migrating-a-vm).
- **A state volume for a diskless node.** A node with `boot_model: diskless`
  keeps nothing but its TPM's keys over a restart. There is no NFS root, and
  none is planned.

There is no `platformctl` verb for volumes. The plan for the rest is
[docs/plans/92.md](../plans/92.md).
