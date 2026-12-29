# Volumes — Engineering Contract

> **Status: NORMATIVE, PARTLY BUILT** · Scope: `pkg/storage/volume/` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [user.md](user.md).

The design is in [architecture.md](architecture.md); the plan for the rest of
the row, with its open owner questions, is [docs/plans/92.md](../plans/92.md).

---

## 1. Package layout

| File | Holds |
|---|---|
| `pkg/storage/volume/doc.go` | the package comment |
| `pkg/storage/volume/config.go` | class and provider names, setting keys, defaults, `VolumeDefaults`, `StorageClass`, `Config`, `DefaultConfig` |
| `pkg/storage/volume/provider.go` | `Provider`, `Factory`, `Resolver`, `New` |
| `pkg/storage/volume/errors.go` | the sentinel errors |
| `pkg/arch/volume_boundary_test.go` | the import rule (architecture.md §3) |

The package imports only the standard library.

## 2. Exported surface

### Names

| Constant | Value |
|---|---|
| `ClassReplicated`, `ClassGeneral`, `ClassObject` | `replicated`, `general`, `object` |
| `ProviderLocal`, `ProviderDRBD`, `ProviderObjStore` | `local`, `drbd`, `objstore` |
| `SettingVolumeGroup`, `SettingNodeID` | `volume_group`, `node_id` |
| `DefaultVolumeGroup`, `DefaultFSType`, `DefaultReplicas` | `platform`, `ext4`, `2` |

### Configuration

- `StorageClass{Name, Provider, VolumeGroup, NodeID, Settings, Defaults}`.
  YAML keys: `name`, `provider`, `volume-group`, `node-id`, `settings`,
  `defaults`. `VolumeGroup` and `NodeID` are typed fields that own the
  setting keys `volume_group` and `node_id`; anything provider-specific goes
  in `Settings` under the provider's own keys.
- `VolumeDefaults{FSType, Replicas}` (`fstype`, `replicas`): per-volume
  defaults, not construction settings. `IsZero` reports none set.
- `Config{DefaultClass, Classes}` (`default-class`, `classes`).
- `DefaultConfig()`: the three built-in classes of architecture.md §2, with
  `general` the default.
- `StorageClass.IsObjectStore()`: the provider is `objstore`.
- `StorageClass.Clone()` and `Config.Clone()`: deep copies (`Clone` of a nil
  `*Config` is nil).
- `StorageClass.ToSettings()`: a new map of the construction settings:
  `Settings`, then each non-empty typed field under its key. `Defaults` are
  never emitted.
- `Config.Class(name)`: a copy of the named class; an empty name is
  `DefaultClass`.

### Validation

`StorageClass.Validate()` refuses, in this order:

| Condition | Error |
|---|---|
| empty `Name` | `ErrClassNameRequired` |
| empty `Provider` | `ErrProviderRequired` |
| a provider other than `local`, `drbd`, `objstore` | `ErrUnknownProvider` |
| negative `Defaults.Replicas` | `ErrInvalidReplicas` |
| `Settings` repeats a typed field's key with a different value | `ErrSettingConflict` |
| an `objstore` class sets `VolumeGroup`, `NodeID`, `Replicas` or `FSType` | `ErrBlockSettingOnObjectClass` |

Errors after the name check are wrapped with the class name.

`Config.Validate()` refuses a nil config (`ErrNilConfig`), no classes
(`ErrNoClasses`), any class that fails `StorageClass.Validate`, two classes
with one name (`ErrDuplicateClass`), and a set `DefaultClass` that names no
class (`ErrUnknownDefaultClass`). An empty `DefaultClass` is valid.

### Resolution

- `New(cfg, factory)` runs `cfg.Validate()` and returns a `*Resolver` over a
  clone of `cfg`. A nil factory is allowed.
- `Resolver.Provider(class)`:
  - an unknown class: `ErrUnknownClass`; an empty class with no
    `DefaultClass`: `ErrNoDefaultClass`;
  - the object class: `ErrObjectClassNotBlock`;
  - no factory: `ErrNoProviderFactory`;
  - otherwise `Factory.NewProvider(sc.Provider, sc.ToSettings())`; its error
    is wrapped with the class and provider names.
- `Resolver.Defaults(class)`: the class's `VolumeDefaults`, with the same
  lookup errors as `Provider`. It does not need a factory.

### Seams

- `Provider`: `Create(identity string, size int64) error` makes the volume
  if it does not exist; `Attach(identity string) (string, error)` returns
  the path of a regular file or block device the caller opens.
- `Factory`: `NewProvider(provider string, settings map[string]string)
  (Provider, error)`.

## 3. Adding a provider

A provider is built behind a `Factory`, never inside this package:

1. The provider is reached through the go-quicbaas SDK. The import rule
   (`TestVolume_NoDirectStorageImports`) refuses go-blockstore, go-objstore
   and go-qrdb anywhere in the module.
2. A new provider name is a constant in `config.go` and a case in
   `StorageClass.validate`, or `Validate` refuses it with
   `ErrUnknownProvider`.
3. A setting every block backend shares becomes a typed field: a constant,
   an entry in `typedKeys` and a case in `typedValue`. A provider-specific
   setting stays in `Settings`.
4. The factory returns an error wrapping `ErrUnknownProvider` or
   `ErrNoProviderFactory` for a name it cannot build, as
   `localVolumeFactory` in `pkg/bootstrap/container/nbd.go` does with
   `errNoVolumeProvider`.
5. Tests in `pkg/storage/volume` for the validation, and in the factory's
   package for the provider.

## 4. Not built

The package has no block store provider (it waits for a volume API in the
go-quicbaas SDK), platformd has no `volume` configuration section, nothing
gates a mount on attestation, container and VM disks are not platform
volumes (a container `volume` mount is a podman named volume), live
migration does not use volumes, and a `diskless` node has no state volume. See
architecture.md §4 and [docs/plans/92.md](../plans/92.md).

## 5. Tests

| File | Covers |
|---|---|
| `pkg/storage/volume/config_test.go` | `DefaultConfig`, `ToSettings`, `StorageClass.Validate` (each error), `Config.Validate`, `Config.Class`, `Clone` |
| `pkg/storage/volume/provider_test.go` | `New`, `Resolver.Provider` (per class, object class, no factory, factory error), the config snapshot, `Resolver.Defaults` |
| `pkg/storage/volume/provider_nbd_test.go` | `nbd.LocalVolumes` satisfies `Provider` (`nbd` tag) |
| `pkg/bootstrap/container/nbd_volume_class_test.go` | the NBD bootstrap's class selection: default and `general` are local files, `replicated` has no provider, `object` is not block, unknown class, configured classes |
| `pkg/arch/volume_boundary_test.go` | `TestVolume_NoDirectStorageImports`, `TestVolume_DetectsSyntheticViolation` |

Run them with `make test` (the repository's `BUILD_TAGS`, which carry `nbd`).
There is no volume integration suite: no CLI verb or transport reaches the
package.
