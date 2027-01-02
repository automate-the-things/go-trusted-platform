# Volumes — Architecture

> **Status: NORMATIVE, PARTLY BUILT** · Scope: `pkg/storage/volume/` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [user.md](user.md).

The row is `volume` in [docs/SPEC.md](../SPEC.md), issue
[#92](https://github.com/jeremyhahn/go-trusted-platform/issues/92). Its plan is
[docs/plans/92.md](../plans/92.md). This folder
has no `cli.md` or `api.md`: the platform has no volume verb and no volume
capability on any transport.

---

## 1. The problem

Workloads need disks that outlive them: a root volume for a diskless machine,
a data volume for a container, a VM disk that can follow its guest to another
host. The storage itself (block volumes, replication, go-qrdb's volume pools,
object storage) is built below the platform, in go-blockstore, go-qrdb and
go-objstore, and reached through the go-quicbaas SDK. The platform's part is
to say which kind of storage a workload asks for, and to map that request to
a provider, without building a storage system or a coordinator of its own.

## 2. The shape chosen

A **storage class** names what a workload asks for. Which provider serves a
class, and with which settings, is deployment configuration.

```
volume.Config ──▶ volume.New(cfg, factory) ──▶ *Resolver
                                                  │ Provider(class)
                                                  ▼
                                   Factory.NewProvider(provider, settings)
                                                  │
                                                  ▼
                                          volume.Provider
                                   Create(identity, size) / Attach(identity)
```

- `volume.Config` holds the classes and the default class. `volume.New`
  validates it and keeps a copy, so a later change to the caller's value
  does not reach the resolver.
- `Resolver.Provider` looks the class up (an empty name is the default
  class), refuses the object class, and asks the `Factory` for a provider by
  name with the class's construction settings (`StorageClass.ToSettings`).
- `volume.Factory` is the seam. The package constructs no provider and
  imports no storage backend. With no factory, every block class answers
  `ErrNoProviderFactory`.
- `volume.Provider` has the two operations of `nbd.VolumeProvider`:
  `Create` and `Attach`. `nbd.LocalVolumes` already fits it.

### The built-in classes

`volume.DefaultConfig()` returns three classes, with `general` the default:

| Class | Provider | Volume group | Volume defaults | What serves it today |
|---|---|---|---|---|
| `replicated` | `drbd` | `platform` | ext4, 2 replicas | nothing: no factory builds `drbd` yet |
| `general` | `local` | `platform` | ext4 | local files, only in the NBD bootstrap (see [user.md](user.md)) |
| `object` | `objstore` | — | — | not a block volume: object storage, `pkg/store/object` |

The `object` class is in the configuration so that a workload can name all
three kinds of storage in one place. It never resolves to a block provider:
`Resolver.Provider` answers `ErrObjectClassNotBlock`, and its validation
refuses the block-only fields (`volume-group`, `node-id`, `replicas`,
`fstype`).

### Who uses it

One caller today: the diskless-NBD export server of the bootstrap container,
`nbdVolumes` in `pkg/bootstrap/container/nbd.go` (built with the `nbd` tag).
It resolves its storage class through a `Resolver` whose factory,
`localVolumeFactory`, builds only the `local` provider (local files under the
NBD volume directory) and refuses every other provider with an error wrapping
`ErrNoProviderFactory`. platformd does not use the package.

## 3. The boundary: storage only through go-quicbaas

SPEC Boundaries forbid platform code from importing the storage libraries:
block volumes, object storage and volume pools are reached through the
go-quicbaas SDK, and a missing capability means the SDK is extended, not
bypassed.

`pkg/arch/volume_boundary_test.go` holds the rule. Its one list names
`github.com/jeremyhahn/go-blockstore`, `github.com/jeremyhahn/go-objstore` and
`github.com/jeremyhahn/go-qrdb`; an import breaks the rule when it is one of
those module paths or a package beneath one.

- `TestVolume_NoDirectStorageImports` sweeps every `.go` file of the module
  (production and test files, import-only parsing) and reports file, line
  and import for each violation.
- `TestVolume_DetectsSyntheticViolation` shows that each module and a
  subpackage of it are caught, and that `go-quicbaas` packages and a name
  that only shares the prefix (`go-blockstore-x`) are not. The test spells
  its cases out instead of reading the list, so removing a module from the
  list fails it.

The layer guard in `pkg/arch/layerguard_test.go` also refuses go-qrdb; the
volume rule adds go-blockstore and go-objstore.

## 4. What is not built

- **A block store provider.** No factory builds `drbd`, or any go-blockstore
  provider. It waits for go-quicbaas's volume service (go-quicbaas
  `volume-service`) in its SDK and the platform's adoption of the tag
  that carries it. The `replicated` class resolves to an error until then.
- **A `volume` section in the platformd configuration.** platformd has no
  storage classes and builds no `Resolver`.
- **The attestation gate on mount.** Nothing checks an attestation verdict
  before a volume is attached.
- **Container and VM disks on platform volumes.** A container mount of type
  `volume` (`MountTypeVolume` in `pkg/compute/container`) is a podman named
  volume on the host, not a platform volume. VM disks are not allocated
  from a storage class.
- **Live migration on volumes.** Live migration of a QEMU guest is gated on a
  shared-storage declaration ([compute/engineering.md](../compute/engineering.md#vm-migration)),
  which names no volume.
- **A state volume for a diskless node.** A `diskless` node runs from a verified
  image held in memory and keeps nothing over a restart. It is to take one
  platform volume for its state: from the volume service, behind the same gate
  and fence, encrypted by the node with the key sealed to its TPM, and mounted
  at the state directories only. The programs stay the signed image's.

There is no NFS root, and none is planned: a root served by NFS cannot be
verified block by block, and its server could change it while the node runs.

How each of these is to be built is in [docs/plans/92.md](../plans/92.md).

## 5. Options not taken

- **Import go-blockstore here and build its providers.** Refused by SPEC
  Boundaries; the import rule of §3 holds it.
- **An NFS root.** The root of a diskless node stays the verified image; only
  its state goes on a volume (§4).
- **A volume service of the platform's own**, with placement, leases or
  replica roles. The coordination is go-blockstore's and go-qrdb's; the
  platform adds none.
- **A second configuration model per consumer.** The NBD bootstrap and every
  later consumer resolve through the same `Config` and `Resolver`.
