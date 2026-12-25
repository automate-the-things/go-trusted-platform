# Vendor Quirks Architecture

> **Status: REFERENCE** · Last verified: 2026-12-23
> The vendor-specific hardware behaviour the platform handles, and the `pkg/quirks` package; [../bmc/](../bmc/) is normative.

Server vendors differ in serial-console wiring, SMB support and Redfish
behaviour. `pkg/quirks` holds these differences as data.

## Vendor-specific behaviour

| Behaviour | Where | Applies to |
|---|---|---|
| Kernel console and `earlycon` parameters | `KernelCmdline` in `pkg/quirks/registry.go`; used by `buildUKI` in `pkg/installer/installer.go` and by `ConfigureBootloader` and `buildKernelCmdline` in `pkg/iso/customize.go` | Per registry entry |
| Aspeed virtual UART on `ttyS4` | `pkg/quirks/registry.go`. The dracut configuration in `InstallKernel` (`pkg/installer/alpine.go`) leaves out `8250_aspeed_vuart`, because the Alpine LTS kernel does not have the module | Aspeed |
| Virtual media needs SMB1 (`NT1`) without encryption | `build/docker/bootstrap/smb.conf` | Supermicro X10 and X11; the file is the same for every vendor |
| `reboot -f` can power the machine off instead of resetting it | `HardReset` in `pkg/installer/hardreset.go` uses SysRq first | Seen on Supermicro X10; the code runs on every vendor |
| The firmware keeps old partition tables | `CreatePartitionTable` in `pkg/installer/disk.go` clears the start of the disk first | Seen on Supermicro; the code runs on every vendor |

`smb.conf` is a static file. The `SambaMinProtocol`, `SambaEncryption` and
`KernelModules` fields of a registry entry record what the hardware needs; no
other code reads them.

## `pkg/quirks` Package

### Purpose

Vendor-specific values belong in `pkg/quirks/registry.go`. A new board that
needs only different values for the existing fields is a change to that file
alone.

### API

```go
// ResolveIdentity returns the best-matching Quirk for the hardware identity.
// Always returns a valid Quirk; falls back to Default() when no match.
func ResolveIdentity(id Identity) Quirk

// Resolve is ResolveIdentity with no part number.
func Resolve(manufacturer, model string) Quirk

// Default returns the generic cross-vendor Quirk.
func Default() Quirk

// MoreSpecific reports whether identity a resolves a strictly more specific
// registry entry than identity b. For callers choosing between two readings
// of the same hardware; ordering follows the lookup precedence below.
func MoreSpecific(a, b Identity) bool
```

### Quirk struct fields

| Field | Type | Meaning | Default |
|-------|------|---------|---------|
| `KernelModules` | `[]string` | Kernel modules the hardware needs | nil |
| `KernelCmdline` | `[]string` | Full ordered console/earlycon params | generic dual-UART |
| `SOLPort` | `string` | Primary SOL tty device name | `"ttyS0"` |
| `EarlyconSpec` | `string` | `earlycon=` value (without the prefix) | COM1 spec |
| `SambaMinProtocol` | `string` | Samba `server min protocol` value | `"SMB2"` |
| `SambaEncryption` | `string` | Samba `smb encrypt` value | `"required"` |
| `Key` | `string` | Informational name of the entry that won (`supermicro/x10sdv`, `default`, …), for logs | `"default"` |
| `SOLPayloadInstance` | `byte` | IPMI 2.0 SOL payload instance the BMC streams the console on | `0x01` |
| `BootMediaType` | `MediaType` | Vendor CD/DVD aliases for `BootSourceOverrideTarget` (`CDDVDAlias`, `UEFICDAlias`) | none (DMTF only) |
| `CertBackendFallback` | `[]string` | Ordered `CertBackend` names for `AutoCertManager` | nil |
| `VmediaRedfishOEMFallback` | `bool` | Treat a 404 on DMTF virtual-media actions as "use the OEM backend" | `false` |
| `BootOverrideContinuous` | `bool` | Always request `BootSourceOverrideEnabled=Continuous` | `false` |
| `BootOverrideStrategy` | `string` | Vendor boot-override backend to try before Redfish PATCH (`smc-oem-ipmi` is the only registered name; `""` means PATCH only; an unregistered name fails `SetBootDevice` with `ErrUnknownBootOverrideStrategy`) | `""` |

The BMC-facing fields are specified in [`docs/bmc/architecture.md`](../bmc/architecture.md) §7.

### Lookup precedence

1. Board-specific entry for the manufacturer: a model substring or a
   part-number prefix (`Identity.PartNumber`, for firmware whose `Model` is a
   placeholder). An exact model match wins over a substring or prefix match,
   then the longer key wins. Declaration order decides only between equal
   matches.
2. Manufacturer-wide default (no model or part-number key).
3. `Default()`.

All matching is case-insensitive. The normative description lives in
[`docs/bmc/architecture.md`](../bmc/architecture.md) §7.

### Registry entries

| Key | SOL port | `earlycon` IO port | Samba protocol | Notes |
|-----|----------|-------------|-------------|-------|
| `supermicro` | ttyS0 | 0x3f8 (COM1) | NT1 | X10 and X11 virtual media needs SMB1 |
| `supermicro/x10sdv` | ttyS0 | 0x3f8 (COM1) | NT1 | SOL payload instance 1. Matches a `Model` that contains `x10sdv` or a `PartNumber` that starts with `SYS-5018D-FN`. Other `SYS-5018D` boards are X10SLM-F and match `supermicro` |
| `velocloud networks, inc.` | ttyS0 | 0x3f8 (COM1) | NT1 | Edge appliance with the same values as a Supermicro X10 |
| `aspeed` | ttyS4 | 0x3f8 (COM1) | SMB2 | Virtual UART |
| `dell inc.` | ttyS0 | 0x3f8 (COM1) | SMB2 | iDRAC SOL on COM1 |
| `hpe` | ttyS0 | 0x3f8 (COM1) | SMB2 | iLO SOL on COM1 |
| `raspberry pi` | ttyAMA0 | none | SMB2 | |
| `raspberry pi/qemu virt` | ttyAMA0 | none | SMB2 | QEMU `virt` stand-in |
| `default` | ttyS0 | 0x3f8 (COM1) | SMB2 | Used when nothing matches |

## How the code uses quirks

### Installer

`buildUKI` in `pkg/installer/installer.go` calls
`quirks.ResolveIdentity(i.config.OS.hardwareIdentity())` and appends the
entry's `KernelCmdline` to the UKI command line. `newAlpineInstaller` in
`pkg/installer/alpine.go` resolves the same identity and uses its `SOLPort`
for the serial console.

The identity comes from three top-level keys of the installer configuration:
`hardware-manufacturer`, `hardware-model` and `hardware-part-number`. They are
the fields the BMC clients match on: `Manufacturer`, `Model` and `PartNumber`
of the Redfish system, or the board product and product part number of the
FRU over IPMI. The installed system and the BMC client therefore resolve the
same entry.

`app.App` declares the keys too. `loadUnifiedConfig` in
`pkg/cli/commands/install/system.go` reads the file into `App` and returns
`App.GetInstallerConfig()`, so a key that `App` does not declare is lost.

### Bootstrap orchestrator

During discovery the orchestrator calls `HardwareIdentity` on the `bmc.Client`
of each node that has a BMC. That is the identity the client uses to resolve
its own entry. `applyHardwareIdentity` in
`pkg/bootstrap/orchestrator_dryrun.go` writes it into the node's merged
configuration. The order is template, platform globals, discovered identity,
node overrides; the last one wins. An operator can therefore set the keys in
the node overrides when a BMC reports wrong values.

| BMC result | Keys written | Entry the installed system resolves | Log level |
|---|---|---|---|
| Named all three fields | all three | the same as the BMC client | INFO |
| Named some of the fields | the known ones, the others empty | the same as the BMC client | WARN, with the missing fields |
| Answered but named nothing | all three, empty | `Default()`, the same as the BMC client | WARN |
| Failed after it named something | the partial identity | the same as the BMC client | WARN, with the missing fields |
| Failed and named nothing | none | what the configuration already had | DEBUG |

An incomplete identity is used, not refused, because the BMC client resolves
its own entry from the same incomplete value. An identity without a model and
a part number can only reach a manufacturer-wide entry. The warning has a
field `board_entry_reachable`, which is true when the manufacturer and either
the model or the part number are known.

`readHardwareIdentityWithRetry` in `pkg/bootstrap/discovery.go` reads the
identity up to three times:

- A read that succeeds ends the loop, and its result is used even when an
  earlier failed read named more. It is the value the BMC client keeps.
- When every read fails, the best partial result is used. The result with the
  more specific registry entry is better (`quirks.MoreSpecific`); between
  equals, the one with fewer missing fields.

Over IPMI, a BMC without a readable FRU returns only the vendor and no error.
The orchestrator therefore checks the fields and not only the error.

### ISO builder

The boot menu of the ISO must work on every supported machine, so
`ConfigureBootloader` in `pkg/iso/customize.go` uses `quirks.Default()` and
adds `console=tty1`. `buildKernelCmdline` uses the entry for the configured
manufacturer and model, or the default entry when neither is set.

### BMC clients

`pkg/bmc/ipmi.go` and `pkg/bmc/redfish.go` resolve the entry for SOL, boot
override and virtual media. `pkg/bmc/auto_cert.go` uses it for the
certificate backend fallback.

## Adding a New Vendor

1. Open `pkg/quirks/registry.go`.
2. Add an entry to the slice in `buildRegistry()`.
3. Add a unit test in `pkg/quirks/quirks_test.go` covering the new entry.
4. Run `make test`.
