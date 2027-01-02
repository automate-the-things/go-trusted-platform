# Zero-Touch Provisioning — Engineering Contract

> **Status: NORMATIVE** · Scope: `pkg/provisioning/`, `pkg/compute/pxe/`, `pkg/ipxe/`, `pkg/installer/` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> Design and boundaries: [architecture.md](architecture.md). Transport matrix:
> [api.md](api.md).

---

## 1. What this document covers

This page covers `pkg/provisioning/`, how the daemon runs `pkg/compute/pxe/`,
and what the installer contributes to provisioning. The parts with a folder of
their own are described there:

| Part | Page |
|---|---|
| Network boot server (`pkg/ipxe/`) | [`docs/ipxe/engineering.md`](../ipxe/engineering.md) |
| Installer (`pkg/installer/`) and ISO builder (`pkg/iso/`) | [`docs/installer/engineering.md`](../installer/engineering.md) |
| Out-of-band server control (`pkg/bmc/`) | [`docs/bmc/engineering.md`](../bmc/engineering.md) |
| Node bootstrap (`pkg/bootstrap/`) | [`docs/bootstrap/engineering.md`](../bootstrap/engineering.md) |

The BMC operations are also listed in [api.md](api.md) §5, because they share
the provisioning transports.

## 2. Package layout

| Package | Holds |
|---|---|
| `pkg/provisioning/` | `client.go`, `boot.go`, `types.go`, `errors.go`: the provisioning client and its types |
| `pkg/provisioning/configdelivery/` | `service.go`, `handler.go`, `nonce.go`, `sign.go`, `settings.go`, `types.go`, `errors.go`: config delivery before enrollment |
| `pkg/provisioning/baremetal/` | `service.go`, `config.go`, `types.go`, `errors.go`, `doc.go`: the BMC-driven install workflow (§3.1) |
| `pkg/compute/pxe/` | `service.go`, `config.go`, `types.go`, `vlan.go`, `errors.go`, and the device state in `state*.go` and `device_store.go`: the PXE device lifecycle |
| `pkg/ipxe/` | `server.go`, `config.go`, `dhcp_server.go`, `tftp_server.go`, `http_server.go`, `script_generator.go`, `hook.go`, `ipam_allocator.go`, `iso.go`, `media_status.go`, `media_watch.go`, `clock.go`, `testenv.go`, `errors.go`, and the DHCP sockets `dhcp_rawconn_{linux,stub}.go`, `dhcp_udpconn_{linux,stub}.go` |
| `pkg/installer/` | The OS installer, see §4 |

`dhcp_rawconn_stub.go` and `dhcp_udpconn_stub.go` are the non-Linux stubs; the
DHCP sockets are implemented on Linux only.

## 3. Config delivery before enrollment

`pkg/provisioning/configdelivery/` gives a machine that has no platform
identity yet its configuration, on the strength of a credential that was issued
for it. The request and response fields, and each step a device takes, are in
[config-delivery.md](config-delivery.md).

`ConfigDeliveryService` (`pkg/api/grpc/proto/configdelivery.proto`) has seven
RPCs:

| RPC | Role |
|---|---|
| `GetNonce` | Issues a single-use nonce: 32 random bytes in hex, valid for 5 minutes |
| `FetchConfig` | Returns the device's configuration, or opens a pending session |
| `SignDigest` | Signs a Secure Boot digest with the profile's platform-held key |
| `PollSession` | The device polls a pending session |
| `FulfillSession` | An operator links a device profile to a pending session |
| `ListSessions` | Lists sessions |
| `GetSession` | One session |

`Service.ResolveConfig` (`service.go`) checks a `FetchConfig` request in this
order, and stops at the first failure:

1. The required fields are present.
2. The nonce is known and unexpired. It is consumed here.
3. The EAB key ID and HMAC are valid.
4. A device profile matches the request.
5. The EAB key belongs to that profile.
6. The EK matches the profile's EK, or is recorded on first use
   ([config-delivery.md](config-delivery.md)).

When all six pass, the config is returned **in the same response**. No operator
acts at that moment: the authority was exercised earlier, when an operator
created the profile and had an EAB credential issued for it.

When the credential is valid and no profile matches, the request is refused
with `ErrEABProfileMismatch`. A **pending session** opens only on a service
built without a profile service, or without an EAB service when no profile
matches. An operator with `provisioning:write` then fulfils the session with a
device profile, and the device's next poll returns the config. A session lives
in memory for 30 minutes (`defaultSessionTTL`) and is fulfilled once.

**`SignDigest`** (`sign.go`) makes the same nonce, credential, profile and EK
checks, then signs with the key the profile names. It serves only a profile
that has Secure Boot enabled, a DB key URI set and `resign-mode` remote or
empty; any other profile gets `ErrRemoteSignNotConfigured`. The installer's end
is `pkg/installer/remote_sign_client.go`.

**The boot-time config fetch is a different route.**
`GET /api/v1/platform/devices/config?mac=…|serial=…` (`pkg/webservice/v1/rest/device`)
returns the matching profile's config as YAML. Only a webservice with `surface: provisioning` mounts it, and
startup refuses that listener unless its `bind-host` is inside the provisioning
zone ([`docs/web/engineering.md`](../web/engineering.md),
[`docs/device/architecture.md`](../device/architecture.md) §4.2).

### 3.1 Bare-metal workflow

`baremetal.Service` drives a server through its BMC. `runProvision`
(`pkg/provisioning/baremetal/service.go`) runs these steps, and the status
moves with them:

| Status | Step |
|---|---|
| `pending` | The request was accepted |
| `connecting` | Read the power state; power off a server that is on |
| `setting_boot` | One-time boot from virtual media when an ISO URL was given, otherwise from PXE |
| `mounting_iso` | Mount the ISO as virtual media; skipped without an ISO URL |
| `powering_on` | Power the server on |
| `installing` | Wait until `CompleteInstall` reports the install, or the timeout expires |
| `finalizing` | Unmount the ISO, set disk as the persistent boot device, power-cycle |
| `complete` | Every step succeeded |
| `failed` | A step failed; the message names it |

`DefaultConfig` gives the whole workflow 30 minutes (`InstallTimeout`).
`PowerOnDelay` (5 s) is defined and not read. Neither is a key of the platform
configuration file.

**The daemon does not run this workflow.** It builds the BMC service with no
bare-metal orchestrator (`NewBMCGRPCService`, `pkg/api/daemon/daemon.go`), so
`Provision` and `ProvisionStatus` answer `Unavailable`, or `503` over REST. No
code outside the package's tests calls `CompleteInstall`.

### 3.2 Installer config on the ISO

The platform ISO's `autoinstall.sh` (generated by `pkg/iso/customize.go`) takes
its config from the first source that answers:

| Order | Source |
|---|---|
| 1 | The kernel parameter `platform_config=<base-url>`: for each local NIC, `<base>/<mac-with-dashes>/installer.yaml`, then `<base>?mac=<mac>` |
| 2 | The per-MAC config on the `platform_debug_sink` host, when that parameter is set |
| 3 | The config embedded in the ISO, `/media/cdrom/configs/installer.yaml` |
| 4 | Built-in installer defaults |

The script then picks the disk to install on. A `diskless-nbd` node installs onto
its network block device. Any other node uses the `disk.device` of its config,
which `platformctl install configured-disk` reads. The script searches for a
disk only when the config names none
([`docs/installer/autoinstall.md`](../installer/autoinstall.md) §1).

`autoinstall.sh` does not use the config delivery
API. An embedded config must contain `seal-pcrs:`. The kernel parameters are
listed in
[`docs/reference/kernel-cmdline.md`](../reference/kernel-cmdline.md); the build
commands are in [`docs/installer/iso-building.md`](../installer/iso-building.md).

### 3.3 Device templates

A device template is a named platform configuration (`app.App`,
`pkg/app/app.go`) that profiles are copied from. A template is never assigned
to a device; a profile can be bound to one by EK serial or MAC address. The
operations are in [`docs/device/api.md`](../device/api.md) and the steps in
[user.md](user.md).

The compute QEMU provider generates a vTPM for a profile's VM
(`GeneratorService.GenerateForProfile`, `pkg/vtpm/generator.go`), but does not
write the vTPM's EK serial or certificate to the profile: that needs a
`ProfileAssigner`, and nothing calls `SetProfileAssigner`. Set `ek_serial` on
the profile, or let config delivery match the device by MAC address.

### Planned

| Item | Status | Requirement |
|---|---|---|
| EK-bound challenge on `GET /api/v1/platform/devices/config` | PLANNED | The provisioning listener releases a profile's config only to the machine whose EK the profile names. The caller answers a challenge that only the TPM holding that EK can answer. |

## 4. The installer

`pkg/installer/` is a full OS installer, not a script wrapper:

| Concern | Files |
|---|---|
| Orchestration | `installer.go`, `os.go`, `postinstall.go`, `completion.go`, `hardreset.go`, `gatewayd.go`, `release.go` |
| Configuration | `config.go`, `config_generator.go`, `config_loader.go`, `types.go`, `arch.go`, `network_role.go` |
| Profiles | `profiles.go`, `profiles/` (`dev`, `fips`, `production`, `production-hs`) |
| Disk | `disk.go`, `luks_algorithms.go` |
| Diskless nodes and network block devices | `diskless.go`, `nbd_enrol.go`, `nbd_off.go`, `nbd_overlay.go`, `nbd_target.go` |
| Distribution support | `alpine.go`, `alpine_hostnet.go`, `alpine/` |
| First boot | `enroller.go`, `firstboot_network.go` |
| Kernel, initramfs, firmware | `dracut_builder.go`, `kernel_hook.go`, `mediakernel.go`, `boot_firmware.go` |
| Unified Kernel Image | `uki.go`, `uki_rebuild.go`, `uki_rebuild_errors.go` |
| FIDO2 disk unlock | `fido2_enroll.go`, `fido2_unlock.go` |
| Remote signing | `remote_sign_client.go` |
| Hardware offload | `hwoffload.go` |
| Support | `errors.go`, `logger_adapter.go` |

Three facts matter to provisioning:

1. **Rebuilding a Unified Kernel Image changes what the machine measures at
   boot**, which invalidates what is sealed to those PCRs.
2. **A FIDO2 key is enrolled during installation** when the config asks for it,
   or when the disk is LUKS-encrypted and the installer finds a key attached. A
   failed enrolment is logged and does not stop the installation
   (`installer.enrollFIDO2`).
3. **`resign-mode: remote` sends the Secure Boot digest to `SignDigest`.** In
   that mode the DB signing key stays on the platform. In the other modes the
   key is generated on the node (`NewInstaller`, `WithRemoteSignContext`).

## 5. Invariants

1. **Config goes only to a machine with a valid credential for a matching
   profile.** Where a pending session opens instead, the machine gets nothing
   until an operator fulfils it.
2. **A nonce is used once.** A request with no nonce, an expired one or one
   already used is refused.
3. **The EAB credential must belong to the matched profile**, and an EK recorded
   on that profile must match. EK serial and MAC select the profile; they do not
   prove identity. See [`docs/eab/`](../eab/).
4. **With `resign-mode: remote`, the Secure Boot DB key never leaves the
   platform.**
5. **A PXE device follows a fixed state table** (`ValidTransitions`,
   `pkg/compute/pxe/state.go`). Every state can move to `failed` or
   `quarantined`, except that `unknown` cannot move to `quarantined`, and
   `authorized` and `quarantined` cannot move to `failed`. Both put
   the port under quarantine flows. The way back to
   `discovered` is `Retry`, which counts against `max-retries`.
6. **`UpdateState` cannot set `authorized`, `enrolled` or `discovered`.** Those
   states belong to `Authorize`, `SetDeviceEnrolled` and `Retry`
   (`reservedStateOperations`, `pkg/compute/pxe/service.go`).
7. **`WebhookComplete` moves a device to `install-complete` or `failed`.** It
   reports that an install ended; it does not authorize the device.

## 6. Configuration

Config delivery reads one key, `provisioning.require-ek` (bool, default
`true`; `configdelivery/settings.go`). With `false`, a profile that has no
recorded EK resolves on MAC or serial. A profile that has an EK still refuses a
different one.

The PXE backend is built from the `pxe:` section (`DaemonConfig`,
`pkg/compute/pxe/config.go`):

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | bool | `false` | Build the PXE backend |
| `bridge-name` | string | none, required | OVS bridge; must be the SDN flow manager's bridge |
| `max-retries` | int | `3` | Retries allowed for one device; `0` allows none |
| `webhook-enabled` | bool | `false` | Serve the install-completion webhook |
| `webhook-secret` | string | none | HMAC key, at least 14 bytes when the webhook is enabled |
| `bind-host` | string | `pkg/ipxe` default | Boot server bind address |
| `http-port` | int | `8080` | Boot HTTP port, at most 65534; the next port serves the device scripts |
| `local-files-dir`, `installs-dir`, `firmware-dir` | string | `pkg/ipxe` defaults | Boot server directories |
| `firmware-offline` | bool | `false` | Serve firmware from `firmware-dir` without fetching it |
| `proxy-allowed-hosts` | list | empty | Extra hosts `/proxy/` may fetch from; empty allows only the boot-entry URLs |
| `boot-entries` | list | none, at least one required | Boot menu entries |
| `acme-servers` | list of IPs | the boot server addresses | ACME servers a booting device may reach on TCP 443 |
| `dns-servers` | list of IPs | empty | Resolvers a booting device may reach on port 53 |

An enabled backend also needs the SDN zone flow manager and the platform
datastore; without either the daemon does not start.

The boot server's own settings are in
[`docs/ipxe/engineering.md`](../ipxe/engineering.md), the installer's in
[`docs/installer/engineering.md`](../installer/engineering.md).

## 7. Test strategy

| Layer | Location | Covers |
|---|---|---|
| Unit | `pkg/provisioning/**/*_test.go`, `pkg/compute/pxe/*_test.go`, `pkg/installer/*_test.go` | Session state, nonce handling, the PXE state table, config generation, UKI rebuild |
| Integration | `test/integration/provision/`, `test/integration/pxe/`, `test/integration/ipxe/`, `test/integration/iso/` | Config delivery and PXE over the real transports, boot media |

**The PXE suite** runs against a `platformd` of its own, whose config carries
the enabled `pxe:` section in `test/integration/pxe/platformd-pxe.yaml`. It is
part of the default integration set and runs alone with
`make integration-test-pxe`.

- `TestPXEMultiProtocol` drives the device, state-transition, event and status
  operations through the CLI, gRPC, REST, QUIC, MCP and Unix adapters.
- `TestPXERESTGRPCParity` (`rest_adapter_test.go`) adds `StartService` and
  `StopService`, and compares filtered lists over REST and gRPC.
- The CLI adapter runs `platformctl pxe` (group registered in
  `pkg/cli/commands/root.go`, verbs in `pkg/cli/commands/pxe/pxe.go`) and
  decodes its JSON output. The `TestCLIAdapter_*` tests check that decoding with
  no daemon.

`PXEService` has 15 RPCs. The suite's transport adapters do not cover
`WebhookComplete`, and no `platformctl` verb calls it.

**Without the `pxe:` section** the daemon builds no backend and every PXE call
answers `SERVICE_NOT_CONFIGURED` (`PXEGRPCService.requireService`).

`TestAuthenticodeMultiProtocol` (`test/integration/authenticode/`) runs the CLI
adapter only; its other five adapters are commented out.

## 8. Observability

`GetEvents` / `pxe_get_device_events` gives a device's provisioning event
history — the first thing to read when a machine did not come up.
`GetStatus` / `pxe_service_status` reports whether the PXE service is running at
all.

**EAB HMACs are credentials.** `provision fetch-config --eab-hmac` takes one on
the command line; it must not be logged and will land in shell history.

## 9. Related

- [architecture.md](architecture.md) · [api.md](api.md) · [cli.md](cli.md) · [user.md](user.md)
- [`docs/device/`](../device/) — device records, profiles and IDevID
- [`docs/eab/`](../eab/) — the EAB credentials a device provisions with
- [`docs/sdn/`](../sdn/) — the provisioning-role network zone a booting device sits in
- [`docs/attestation/`](../attestation/) — what a provisioned node does next
- [`docs/bmc/`](../bmc/), [`docs/bootstrap/`](../bootstrap/),
  [`docs/installer/`](../installer/), [`docs/ipxe/`](../ipxe/)
