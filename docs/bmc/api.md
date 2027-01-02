# BMC — API

> **Status: NORMATIVE** · Scope: BMC routes on every transport · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).
>
> One row per capability across all six transports. A transport that does not
> carry a capability is written `MISSING`, never omitted.

---

## 1. The six transports, and where BMC lives on each

`sdk/go/protocol.go` declares six: `ProtocolEmbedded`, `ProtocolUnix`,
`ProtocolGRPC`, `ProtocolREST`, `ProtocolQUIC`, `ProtocolMCP`. The canonical
description of all six — the frame format, the status bytes, the QUIC category
opcode table, the platform authorization model — is
[`docs/daemon/api.md`](../daemon/api.md). It is not repeated here.

| Transport | BMC surface | Defined in |
|---|---|---|
| **gRPC** | `platform.v1.BMCService`, **27 RPCs**: 26 with one reply, and the `AttachConsole` stream (§2.1) | `pkg/api/grpc/proto/bmc.proto`; registered in `pkg/api/daemon/daemon.go` |
| **Unix** | **The same 27 RPCs.** Unix is gRPC over a UDS; `BMCService` is registered on both `grpcServer` and `grpcUDSServer` | same |
| **REST** | base path `/api/v1/bmc/{profileID}`, **23 routes over 16 paths** | `RegisterRoutes` in `pkg/webservice/v1/bmc/routes.go`; mounted by `RESTServer.SetBMCHandler` in `pkg/api/daemon/rest_service.go` |
| **QUIC** | `OpBMCCategory` = `0x9F`, **26 sub-opcodes** `0x01`–`0x1A`, one per gRPC RPC with one reply | `sdk/go/wire/quicwire/phase35_opcodes.go`; handler `pkg/api/daemon/quic_bmc.go` |
| **MCP** | **26 tools**, all named `platform_bmc_*`, one per gRPC RPC with one reply | `pkg/api/mcp/bmc_tools.go`; servicer wired in `pkg/api/daemon/daemon.go` |
| **Embedded** | **The same 27 RPCs**, through `ServiceRegistry.BMC` | `sdk/go/transport/embedded/dispatch.go`; registry built in `pkg/api/daemon/embedded_host.go` |

Each QUIC sub-opcode, each MCP tool and each embedded handler calls the same
`BMCService` servicer gRPC registers, so a call on any of them returns the
reply and the refusal its gRPC RPC gives.

An MCP tool's arguments are the RPC's request message and its result is the
RPC's response message, both in protobuf JSON under the proto field names:
enums by name (`BMC_BOOT_DEVICE_PXE`), 64-bit integers as strings, `bytes`
fields base64. An argument the request message does not declare is refused as
`InvalidArgument` before the servicer runs. A tool therefore succeeds and
refuses with the gRPC status its RPC gives the same caller.

A backend the node does not have — no BMC service, no enroller, no restorer,
no baremetal orchestrator — is *service not
configured*, answered as `Unavailable` everywhere: gRPC `Unavailable` with the
`SERVICE_NOT_CONFIGURED` reason (`bmcNotConfigured`,
`pkg/api/daemon/bmc_grpc_service.go`), REST `503`, QUIC `StatusUnavailable`,
and MCP `ErrBMCNotConfigured` or the servicer's `Unavailable`.

## 2. The embedded transport

`ServiceRegistry` (`sdk/go/transport/embedded/adapter.go`) is the complete
reach of the embedded transport, and its `BMC` field carries the
`BMCService` servicer. `Daemon.embeddedServices`
(`pkg/api/daemon/embedded_host.go`) sets it whenever the daemon wires a BMC
service, and `registerBMCHandlers` (`sdk/go/transport/embedded/dispatch.go`)
binds the 26 `platform.v1.BMCService` methods with one reply to it;
`sdk/go/transport/embedded/stream.go` binds `AttachConsole`. An SDK client on
`ProtocolEmbedded` therefore reaches every RPC gRPC carries.

A daemon with no BMC service leaves the field `nil`; every BMC method is then
unregistered and the embedded call is refused `Unimplemented`
(`embedded: method ... not registered`).

The embedded transport runs **no scope check**. Its caller is the daemon's
own process, so the §8 scopes do not apply to it.

### 2.1 The serial console

`AttachConsole` carries the serial console of one machine over IPMI Serial over
LAN. It is a bidirectional stream, so gRPC, the Unix socket and the embedded
client serve it. REST, QUIC and MCP have no route, sub-opcode or tool for it.

- **Caller.** On gRPC the caller holds a platform token with `bmc:console`. A
  listener with mutual TLS asks for the token as well as the client
  certificate, because a certificate carries no permission; with the
  certificate alone the call gives `PermissionDenied`. On the Unix socket and
  the embedded client the caller is root or the daemon's own account, and any
  other account gives `PermissionDenied`.
- **Input.** The first message names `profile_id`. Each later message carries
  `data` or `serial_break`. Any other order gives `InvalidArgument`. Input
  counts as delivered when the controller acknowledges it, and input that it
  does not acknowledge ends the session with an error.
- **Output.** The first message is empty and says that the console is open.
  Each later message carries what the machine wrote.
- **One session for each machine.** A second one gives `FailedPrecondition`
  and does not say who holds the console. The console that the boot transcript
  reads counts as the session. The session ends when the caller closes the
  stream, when the stream breaks, when the controller closes the console, or
  when the daemon stops. `Close` of the embedded client ends its consoles, and
  returns when the machines are free again.
- **One machine for each session.** The daemon reads the controller's account
  for the address in the open record. A profile that names another controller
  by then gives `Aborted`, and no account is read or changed.
- **Close.** When the controller does not confirm the end of the session, the
  call gives an error, because the controller can still hold the console.
- **Audit records.** The daemon writes `bmc_console_open` before it contacts
  the controller and `bmc_console_close` when the session ends, and a daemon
  that stops, or is forced to stop, writes it before its audit service stops. Both name the caller,
  the machine and the time. The caller is the subject of the token, or the
  account of the Unix socket or of the process (`uid:<number>`). The close record adds the reason, the
  number of bytes each way and the error of a close that failed. No record holds the text of the session. A console
  whose open record cannot be written, or a daemon with no audit service,
  gives `Unavailable`.
- **Redfish.** A profile whose controller is reached over Redfish has no
  console and gives `Unimplemented`.

The Go SDK call is `Client.AttachConsole` in `sdk/go/services/bmc`. It returns a
`Console` with `Read`, `Write`, `SendBreak` and `Close`.

Standalone mode (`--bmc-host`) is the only daemonless path, and it is a
different thing: direct hardware access with no audit log and no persistence.

The "Embedded Go call" column below is the `pkg/bmc` in-process API, distinct
from the "Embedded transport" column. A capability that is reachable in-process
and absent from every transport is implemented but not exported.

---

## 3. Power

| Capability | Embedded Go call | Embedded transport | Unix | REST | gRPC | QUIC | MCP |
|---|---|---|---|---|---|---|---|
| Power on | `Service.PowerOn(ctx, profileID)` | `PowerOn` | `PowerOn` | `POST /api/v1/bmc/{profileID}/power` `{"action":"on"}` | `PowerOn` | `0x9F` / `BMCSubPowerOn` `0x03` | `platform_bmc_power_on` |
| Power off | `Service.PowerOff` | `PowerOff` | `PowerOff` | `POST .../power` `{"action":"off"}` | `PowerOff` | `0x9F` / `BMCSubPowerOff` `0x04` | `platform_bmc_power_off` |
| Power reset | `Service.PowerReset` | `PowerReset` | `PowerReset` | `POST .../power` `{"action":"reset"}` | `PowerReset` | `0x9F` / `BMCSubPowerReset` `0x05` | `platform_bmc_power_reset` |
| Power cycle | `Service.PowerCycle` | `PowerCycle` | `PowerCycle` | `POST .../power` `{"action":"cycle"}` | `PowerCycle` | `0x9F` / `BMCSubPowerCycle` `0x06` | `platform_bmc_power_cycle` |
| Power status | `Service.PowerStatus` | `PowerStatus` | `PowerStatus` | `GET .../power` | `PowerStatus` | `0x9F` / `BMCSubPowerStatus` `0x07` | `platform_bmc_power_status` |

**All four power mutators share one REST path and method.** The action comes
from the body, and the route takes the required scope from it: `on` needs
`bmc:write`; `off`, `reset` and `cycle` need `bmc:power`, as on every other
transport (§8). A missing or unrecognized `action` is `400`
(`ErrMissingAction`, `ErrInvalidAction`). The body is one JSON object of at
most 64 KiB; a larger one is `413`, and more than one JSON value is `400`.

Request/response shapes: gRPC `BMCPowerRequest{profile_id}` →
`BMCPowerResponse` (the SDK's `PowerResponse` exposes `PreviousState` and
`CurrentState`); `BMCPowerStatusRequest` → `BMCPowerStatusResponse{state}`.
`PowerState` on the wire is `ON` / `OFF` / `UNKNOWN` / `UNSPECIFIED`; in
`pkg/bmc` it is `"on"` / `"off"` / `"unknown"`. MCP arguments: `profile_id`;
the MCP result is the gRPC response, e.g.
`{"previous_state":"BMC_POWER_STATE_OFF","current_state":"BMC_POWER_STATE_ON"}`.

---

## 4. Boot device and virtual media

| Capability | Embedded Go call | Embedded transport | Unix | REST | gRPC | QUIC | MCP |
|---|---|---|---|---|---|---|---|
| Set boot device | `Service.SetBootDevice(ctx, id, device, persistent)` | `SetBootDevice` | `SetBootDevice` | `POST /api/v1/bmc/{profileID}/boot-device` | `SetBootDevice` | `0x9F` / `BMCSubSetBootDevice` `0x08` | `platform_bmc_set_boot_device` |
| Get boot device | `Service.GetBootDevice` | `GetBootDevice` | `GetBootDevice` | `GET .../boot-device` | `GetBootDevice` | `0x9F` / `BMCSubGetBootDevice` `0x09` | `platform_bmc_get_boot_device` |
| Mount ISO | `Service.MountISO(ctx, id, isoURL)` | `MountISO` | `MountISO` | `POST .../virtual-media` | `MountISO` | `0x9F` / `BMCSubMountISO` `0x0A` | `platform_bmc_mount_iso` |
| Unmount ISO | `Service.UnmountISO` | `UnmountISO` | `UnmountISO` | `DELETE .../virtual-media` | `UnmountISO` | `0x9F` / `BMCSubUnmountISO` `0x0B` | `platform_bmc_unmount_iso` |
| Virtual media status | `Service.VirtualMediaStatus` | `VirtualMediaStatus` | `VirtualMediaStatus` | `GET .../virtual-media` | `VirtualMediaStatus` | `0x9F` / `BMCSubVirtualMediaStatus` `0x0C` | `platform_bmc_virtual_media_status` |
| **Mount arbitrary media (`MediaSpec`)** | `Client.MountVirtualMedia(ctx, *MediaSpec)` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` |
| **Unmount arbitrary media** | `Client.UnmountVirtualMedia(ctx)` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` |
| **Clear UEFI boot entries** | `Client.ClearUEFIBootEntries(ctx)` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` |

`BMCSetBootDeviceRequest{profile_id, device, persistent}`; REST body
`{"device": "...", "persistent": bool}`. Missing device is `400`
(`ErrMissingBootDevice`); unrecognized device is `400`
(`ErrInvalidBootDevice`).

`BootDevice` on the wire is `PXE` / `DISK` / `CDROM` / `VIRTUAL_MEDIA` / `NONE`
/ `UNSPECIFIED`; in `pkg/bmc` it is `pxe` / `disk` / `cdrom` / `virtual_media` /
`none`. **The CLI's daemon mode accepts a different set** — see [cli.md](cli.md) §4.

**Three `Client` methods have no transport at all.** `MountVirtualMedia`,
`UnmountVirtualMedia` and `ClearUEFIBootEntries` exist on the interface and are
implemented on both clients, and nothing outside the process can call them.
`ClearUEFIBootEntries` is the remedy when stale UEFI boot entries win over a
boot override, and it is in-process only.

Mount body `{"iso_url": "..."}`; a missing URL is `400`
(`ErrMissingISOURL`), and so is an unusable one (`ErrInvalidISOURL`).
Virtual media is Redfish-only; on an IPMI client the call is delegated to a
lazily-created Redfish sub-client on port 443.

---

## 5. Sensors, inventory, provisioning

| Capability | Embedded Go call | Embedded transport | Unix | REST | gRPC | QUIC | MCP |
|---|---|---|---|---|---|---|---|
| Get sensors | `Service.GetSensors` | `GetSensors` | `GetSensors` | `GET /api/v1/bmc/{profileID}/sensors` | `GetSensors` | `0x9F` / `BMCSubGetSensors` `0x0D` | `platform_bmc_get_sensors` |
| Get system info | `Service.GetSystemInfo` | `GetSystemInfo` | `GetSystemInfo` | `GET .../system-info` | `GetSystemInfo` | `0x9F` / `BMCSubGetSystemInfo` `0x0E` | `platform_bmc_get_system_info` |
| **Hardware identity (quirk-matching)** | `bmc.Client.HardwareIdentity` | in-process only | in-process only | in-process only | in-process only | in-process only | in-process only |
| **Firmware revisions** | `bmc.FirmwareReader.FirmwareInventory`, `devicefirmware.Collect` | in-process only | in-process only | in-process only | in-process only | in-process only | in-process only |
| Provision | — (`baremetal` service) | `Provision` | `Provision` | `POST .../provision` | `Provision` | `0x9F` / `BMCSubProvision` `0x0F` | `platform_bmc_provision` |
| Provision status | — (`baremetal` service) | `ProvisionStatus` | `ProvisionStatus` | `GET .../provision` | `ProvisionStatus` | `0x9F` / `BMCSubProvisionStatus` `0x10` | `platform_bmc_provision_status` |
| Discover host MACs | `Service.DiscoverMACs` | `DiscoverMACs` | `DiscoverMACs` | `GET .../macs` | `DiscoverMACs` | `0x9F` / `BMCSubDiscoverMACs` `0x1A` | `platform_bmc_discover_macs` |
| **Protocol detection** | `bmc.DetectProtocol` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` |
| **Vendor probe** | `VendorProbe.Detect` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` |

The answer of `GetSystemInfo` carries `health`, the health of the machine, on
every transport: `ok`, `warning`, `critical` or `unknown`. Over Redfish it is
`Status.Health` of the ComputerSystem; over IPMI it is the worst status among
the sensor readings. A controller that reports nothing, a value outside the
Redfish health values and a failed sensor read give `unknown`, never `ok`.

`HardwareIdentity` is deliberately in-process only rather than `MISSING`:
it exists so the bootstrap orchestrator can hand the installer the identity
the BMC client itself resolves quirks from, and that consumer runs in the
same process. It is not `SystemInfo` under another name — the two read
different fields, so an identity rebuilt from `SystemInfo` selects a
different registry entry (see
[`architecture.md`](architecture.md) and
[`../architecture/vendor-quirks.md`](../architecture/vendor-quirks.md)).

`FirmwareInventory` reads the firmware revision of the controller
(`Manager.FirmwareVersion`) and of everything the firmware inventory of its
`UpdateService` lists. It is Redfish only. Each revision stands under the device
that its entry names in `RelatedItem`, or under the entry itself when it names
none. `devicefirmware.Collect` makes one list of it, each device once with every
firmware it runs, and `Inventory.Changes` compares two lists:

- A revision that cannot be read stays in the list with a reason: `not-served`,
  `refused`, `no-revision` or `unreadable`. A controller that cannot be read, or
  is reached over IPMI, is listed in the same way.
- A controller without a firmware inventory is listed alone, and that is no
  error.
- A list is partial when a read failed that could have named more devices. A
  device or a firmware that is missing from a partial list does not count as
  removed.

Nothing in the daemon calls it yet, and the revisions are not in the manifest of
a node.

**Provision and ProvisionStatus are registered and non-functional on a stock
daemon.** `pkg/api/daemon/daemon.go` passes `nil` for the baremetal
orchestrator, so both RPCs answer `Unavailable` (service not configured) until
one is wired via `SetBaremetalService`. On REST the equivalent is `503`
(`ErrBaremetalServiceNotAvailable`). Provisioning error mapping when the
orchestrator *is* wired: `409` `ErrProvisionInProgress`, `400`
`ErrInvalidProvisionRequest` and `ErrProfileNoBMC`, `404`
`ErrProvisionNotFound`.

`DiscoverMACs` takes a profile and answers every host MAC address the
controller reports, the primary first; REST carries them as `{"macs": [...]}`.
Over Redfish it reads every page of the EthernetInterfaces collection, at most
64, and follows a page link only on the same controller. The answers are the
same on every transport:

- A controller with no way to report addresses, such as one without the
  collection, gives `Unimplemented` (REST `501`).
- A read that fails, of the controller, of a page or of one interface, gives
  `Unavailable` (REST `502`) with the cause. A part of the addresses is never
  answered as all of them.
- A controller that was read and reports no address gives `NotFound` (REST
  `404`).
- Profile `0` gives `InvalidArgument` (REST `400`), and a caller outside the
  system tenant gives `PermissionDenied` (REST `403`).

A discovery may take up to 15 minutes, because the controller is asked for each
interface in turn. The REST route and the MCP stdio server hold the reply open
that long, and the Go SDK waits that long for it over REST and MCP. A shorter
deadline of the caller ends the call.

`platformctl bmc mac` refuses a `--profile-id` that is not a whole number from
1 before it sends a request. It calls the verb through the daemon, or in
process with `--bmc-host`; `platformctl bootstrap discover` calls
`bmc.DiscoverMACs` in process.

---

## 6. Certificates, users, and the two ceremonies

| Capability | Embedded Go call | Embedded transport | Unix | REST | gRPC | QUIC | MCP |
|---|---|---|---|---|---|---|---|
| Get web certificate | `Service.GetWebCertificate` | `GetWebCertificate` | `GetWebCertificate` | `GET /api/v1/bmc/{profileID}/cert` | `GetWebCertificate` | `0x9F` / `BMCSubGetWebCertificate` `0x11` | `platform_bmc_get_web_certificate` |
| Replace web certificate | `Service.ReplaceWebCertificate` | `ReplaceWebCertificate` | `ReplaceWebCertificate` | `PUT .../cert` | `ReplaceWebCertificate` | `0x9F` / `BMCSubReplaceWebCertificate` `0x12` | `platform_bmc_replace_web_certificate` |
| List users | `Service.ListUsers` | `ListUsers` | `ListUsers` | `GET .../users` | `ListUsers` | `0x9F` / `BMCSubListUsers` `0x13` | `platform_bmc_list_users` |
| Create user | `Service.CreateUser` | `CreateUser` | `CreateUser` | `POST .../users` | `CreateUser` | `0x9F` / `BMCSubCreateUser` `0x14` | `platform_bmc_create_user` |
| Delete user | `Service.DeleteUser` | `DeleteUser` | `DeleteUser` | `DELETE .../users/{slot}` | `DeleteUser` | `0x9F` / `BMCSubDeleteUser` `0x15` | `platform_bmc_delete_user` |
| Set user password | `Service.SetUserPassword` | `SetUserPassword` | `SetUserPassword` | `PUT .../users/{slot}/password` | `SetUserPassword` | `0x9F` / `BMCSubSetUserPassword` `0x16` | `platform_bmc_set_user_password` |
| Set user privilege | `Service.SetUserPrivilege` | `SetUserPrivilege` | `SetUserPrivilege` | `PUT .../users/{slot}/privilege` | `SetUserPrivilege` | `0x9F` / `BMCSubSetUserPrivilege` `0x17` | `platform_bmc_set_user_privilege` |
| Enable user | `Service.SetUserEnabled(ctx, id, slot, true)` | `EnableUser` | `EnableUser` | `POST .../users/{slot}/enable` | `EnableUser` | `0x9F` / `BMCSubEnableUser` `0x18` | `platform_bmc_enable_user` |
| Disable user | `Service.SetUserEnabled(ctx, id, slot, false)` | `DisableUser` | `DisableUser` | `POST .../users/{slot}/disable` | `DisableUser` | `0x9F` / `BMCSubDisableUser` `0x19` | `platform_bmc_disable_user` |
| **Enrollment ceremony** | `App.EnrollBMC(ctx, deviceID, cfg, opts)` | `EnrollBMC` | `EnrollBMC` | `POST .../enroll` | `EnrollBMC` | `0x9F` / `BMCSubEnroll` `0x01` | `platform_bmc_enroll` |
| **Factory-cert restore** | `App.RestoreBMC(ctx, deviceID, cfg)` | `RestoreFactoryCert` | `RestoreFactoryCert` | `POST .../cert/restore` | `RestoreFactoryCert` | `0x9F` / `BMCSubRestore` `0x02` | `platform_bmc_cert_restore` |
| **Password rotation** | `RotationEngine.RotateOnce` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` |
| **Credential store CRUD** | `CredentialStore` (`Get`/`Put`/`Delete`/`List`/`History`) | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` |

`EnableUser` and `DisableUser` have no CLI verb: `platformctl bmc user` has
`list`, `create`, `delete`, `update-password` and `update-access` only.
Disabling the account the profile itself connects with is refused
(`ErrConnectionAccount`): `409` on REST, `FailedPrecondition` on gRPC.

MCP carries every certificate and user operation gRPC carries, under the same
`bmc:admin` scope (§8). Their arguments hold secrets exactly as the gRPC
requests do: `platform_bmc_replace_web_certificate` takes `cert_pem` and
`key_pem` (base64 of the PEM bytes), and `platform_bmc_create_user` and
`platform_bmc_set_user_password` take `password` in clear. `create_user` takes
`user` as a `BMCUser` object (`slot`, `username`, `enabled`, `privilege`,
`channel`); privileges are `BMC_USER_PRIVILEGE_*` names.

REST request/response detail:

- `PUT .../cert` body carries `cert_pem` and `key_pem`; missing either is `400`
  (`ErrMissingCertPEM`, `ErrMissingKeyPEM`).
- `POST .../users` requires `username`, `password` and `privilege`; each missing
  field is its own `400` (`ErrMissingUsername`, `ErrMissingPassword`,
  `ErrMissingPrivilege`).
  The answer is `201`. `privilege` here and on `PUT .../users/{slot}/privilege`
  is `no-access`, `callback`, `user`, `operator` or `administrator`; any other
  value is `400` (`ErrInvalidPrivilege`).
- `{slot}` is 1 to 255; `0` or a larger value is `400` (`ErrInvalidUserSlot`).
- `POST .../enroll` body is `EnrollRequest` — four **optional** booleans
  `replace_certificate`, `rotate_password`, `dns_register`, `dane_publish`, and
  an optional `device_id` (a decimal string). An absent boolean keeps the
  profile's stored default. An absent `device_id` means the device already
  enrolled at the profile's BMC host and port; with none enrolled, or one that
  cannot be told apart from another controller's, the call is `409`.
  `{}` is a valid body, an empty body is `400`. The
  response is `EnrollResponse`, whose `steps[]` is `{name, ok, detail}` per
  step. `503` `ErrBMCEnrollerNotAvailable` when the enroller is not wired;
  `400` `ErrInvalidRequestBody` on malformed JSON.
- `POST .../cert/restore` needs no body; `503` `ErrBMCRestorerNotAvailable`
  when the restorer is not wired.

QUIC payload shapes (`pkg/api/daemon/quic_bmc.go`): a request under
`OpBMCCategory` is the sub-opcode byte followed by the RPC's request message
(`BMCEnrollRequest`, `BMCPowerRequest`, ...), MessagePack-encoded; the response
payload is the RPC's response message, encoded the same way. The daemon looks
the sub-opcode up in `bmcQUICHandlers` and calls the gRPC servicer, so the
enrollment ceremony's optional booleans keep their gRPC meaning: an absent
field keeps the profile's stored default.

A servicer refusal comes back as the QUIC status its gRPC code maps to
(`grpcDelegateCodeToQUICStatus` in `pkg/api/daemon/quic_grpc_delegates.go`):
`InvalidArgument` is `StatusInvalidArgument`, `NotFound` is `StatusNotFound`,
`PermissionDenied` is `StatusPermissionDenied`, `Unauthenticated` is
`StatusUnauthorized`, `AlreadyExists` is `StatusAlreadyExists`,
`DeadlineExceeded` is `StatusTimeout`, `Unimplemented` is
`StatusNotImplemented`, `Unavailable` is `StatusUnavailable` and `Internal` is
`StatusInternalError`. `FailedPrecondition` is `StatusFailedPrecondition` and
`ResourceExhausted` is `StatusResourceExhausted`. The handler
refuses three cases itself: a daemon with no BMC service is
`StatusUnavailable` (`ErrQUICServiceUnavailable{Service: "bmc"}`), an empty
payload (no sub-opcode) is `StatusInvalidRequest`, and an unknown sub-opcode
is `StatusNotImplemented`.

**The `EnrollBMC` response carries the factory certificate PEM over the
wire,** on every transport. That is the ceremony's identity evidence, and it is
a certificate, not a key.

---

## 7. Status and error mapping

Status bytes and their REST equivalents are the platform-wide table in
[`docs/daemon/api.md`](../daemon/api.md) §4. BMC-specific causes:

| REST | gRPC | BMC cause |
|---|---|---|
| 200 | `OK` | success; `201` for `Provision` and `CreateUser` |
| 400 | `InvalidArgument` | `ErrMissingAction`, `ErrInvalidAction`, `ErrMissingBootDevice`, `ErrInvalidBootDevice`, `ErrMissingISOURL`, `ErrInvalidISOURL`, `ErrMissingCertPEM`, `ErrMissingKeyPEM`, `ErrMissingUsername`, `ErrMissingPassword`, `ErrMissingPrivilege`, `ErrInvalidPrivilege`, `ErrInvalidUserSlot`, `ErrInvalidRequestBody`, `bmc.ErrInvalidConfig`, `bmc.ErrInvalidCertificatePEM`, `baremetal.ErrInvalidProvisionRequest`; `baremetal.ErrProfileNoBMC` (`FailedPrecondition` on gRPC) |
| 403 | `PermissionDenied` | the caller lacks the scope or does not belong to the system tenant (§8) |
| 404 | `NotFound` | `bmc.ErrProfileNotFound` (profile absent, **or has no BMC block, or no `ProfileStore` is wired** — all three are indistinguishable), an unknown BMC device, `bmc.ErrMACNotFound`, `baremetal.ErrProvisionNotFound` |
| 409 | `AlreadyExists` | `baremetal.ErrProvisionInProgress`, `bmc.ErrSlotOccupied` |
| 409 | `FailedPrecondition` | `bmc.ErrConnectionAccount`, `ErrEnrollDeviceHostMismatch`, `ErrBMCEnrollNoDevice`, `ErrBMCRestoreNoEnrolledDevice`, `ErrCertTrustTransitionUnavailable`; `bmc.ErrConsoleInUse` (gRPC only) |
| 413 | — | a power body over 64 KiB |
| 500 | `Internal` | `ErrServiceError{Operation, Cause}` wrapping any other `pkg/bmc` failure — `ErrPowerOperation`, `ErrBootDevice`, `ErrVirtualMedia`, `ErrSensorRead`, `ErrInventory`, and `ErrConnectionFailed`, which gRPC answers `Unavailable` |
| 501 | `Unimplemented` | `bmc.ErrMACDiscoveryUnsupported`; `bmc.ErrNoConsole` (gRPC only) |
| 502 | `Unavailable` | `ErrCertTrustTransition`, `bmc.ErrMACRead` |
| 503 | `Unavailable` | service not configured: no BMC service, enroller, restorer or baremetal orchestrator (`ErrBMCEnrollerNotAvailable`, `ErrBMCRestorerNotAvailable`, `ErrBaremetalServiceNotAvailable` on REST) |
| 504 | `DeadlineExceeded` | `ErrRedfishPending` |

`bmc.ErrUnsupportedOperation` is `Unimplemented` on gRPC. QUIC answers the
status its gRPC code maps to (§6), and `StatusNotImplemented` for an unknown
sub-opcode under `0x9F`.

The BMC handler answers in the platform envelope:

```json
{"code": 400, "success": false, "error": "bmc: invalid action: destroy", "payload": null}
```

Two refusals come before the handler and have another body. On the daemon's REST
listener a `403` is JSON with `error`, `code` and `timestamp`. A power body that
is too large (`413`) or is not one JSON value (`400`) gets the plain-text status
name.

**A BMC that is powered off, unreachable, or refusing the credential is a REST
`500`** with the cause in the message string. REST clients cannot tell "the
platform broke" from "the BMC is not answering" by status code; read the
`error` string. `DiscoverMACs` is the exception: it answers `502`.

---

## 8. Authorization

The gRPC, MCP and QUIC catalogs are **default-deny** ([`docs/auth/architecture.md`](../auth/architecture.md)),
and every BMC entry point on them and on REST carries a required scope. One
vocabulary serves all four:

| Permission | Meaning | gRPC `BMCService` RPCs | MCP `platform_bmc_*` tools |
|---|---|---|---|
| `bmc:read` | observation | `PowerStatus`, `GetBootDevice`, `VirtualMediaStatus`, `GetSensors`, `GetSystemInfo`, `DiscoverMACs`, `ListUsers`, `GetWebCertificate`, `ProvisionStatus` | `power_status`, `get_boot_device`, `virtual_media_status`, `get_sensors`, `get_system_info`, `discover_macs`, `list_users`, `get_web_certificate`, `provision_status` |
| `bmc:write` | recoverable state change | `PowerOn`, `SetBootDevice` | `power_on`, `set_boot_device` |
| `bmc:power` | interrupts a running node | `PowerOff`, `PowerReset`, `PowerCycle` | `power_off`, `power_reset`, `power_cycle` |
| `bmc:media` | chooses what the machine boots | `MountISO`, `UnmountISO` | `mount_iso`, `unmount_iso` |
| `bmc:console` | reads and types on the machine's serial console | `AttachConsole` | none |
| `bmc:admin` | changes which credentials the BMC trusts | `EnrollBMC`, `RestoreFactoryCert`, `ReplaceWebCertificate`, `CreateUser`, `DeleteUser`, `SetUserPassword`, `SetUserPrivilege`, `EnableUser`, `DisableUser`, `Provision` | `enroll`, `cert_restore`, `replace_web_certificate`, `create_user`, `delete_user`, `set_user_password`, `set_user_privilege`, `enable_user`, `disable_user`, `provision` |

Each MCP tool's scope is held on its `bmcTools` entry in
`pkg/api/mcp/bmc_tools.go`, and a unit test holds it equal to its RPC's scope
in `pkg/api/grpc/method_permissions.go`.

Each QUIC sub-opcode under `OpBMCCategory` (`0x9F`) requires the scope of its
RPC, held in `pkg/api/quic/opcode_permissions.go`;
`pkg/api/daemon/bmc_quic_sdk_test.go` calls every sub-opcode holding only its
RPC's gRPC scope. A sub-opcode the table does not classify is refused. The
embedded transport checks no scope (§2).

`Provision` takes `bmc:admin` because it composes boot device, virtual media and
power in one call: neither `bmc:media` nor `bmc:power` alone may confer the
whole sequence. No other scope gives the console, and `bmc:console` gives
nothing else. A caller without the scope is refused with `PermissionDenied`
(gRPC) or `AuthErrorPermissionDenied` (MCP).

Each REST route requires the scope of its RPC, set where `RegisterRoutes`
declares the route; the power route reads it from the action in the body (§3).
The daemon's guard is `bmcRESTGuard` (`pkg/api/daemon/bmc_rest_guard.go`). A
caller with a bearer token must hold the scope and belong to the system
tenant. A caller with a verified client certificate must belong to the system
tenant when one is configured. A refusal is `403`. With no guard wired, every
route refuses.

[`docs/daemon/api.md`](../daemon/api.md) §5 records the platform-wide picture
and the catalog totals.

## 9. SDK mapping: every transport reaches the 26 methods with one reply

`AttachConsole` is not in this table's counts: gRPC, Unix and the embedded
client carry it, and REST, QUIC and MCP do not (§2.1).

The `sdk/go` BMC client (`services/bmc`) issues gRPC method strings; each
transport adapter maps them onto its own wire:

| Transport | SDK mapping | Methods mapped |
|---|---|---|
| gRPC, Unix | the generated `BMCServiceClient` | 26 of 26 |
| QUIC | `sdk/go/transport/quic/aab_bmc.go` (`bmcSubOpcodes`): method → `0x9F` sub-opcode | 26 of 26 |
| MCP | `sdk/go/transport/mcp/bmc.go`: method → `platform_bmc_*` tool | 26 of 26 |
| Embedded | `sdk/go/transport/embedded/dispatch.go` (`registerBMCHandlers`): method → `ServiceRegistry.BMC` | 26 of 26 |
| REST | `sdk/go/transport/rest/adapter.go`, `bmc_cert.go`, `bmc_users.go`: method → route template | 26 of 26 |

A client on any of them gets the reply and the refusal code its
gRPC call gives.

`sdk/go/transport/rest/adapter.go` templates gRPC method strings onto REST
routes. It defines **the 26 `platform.v1.BMCService` methods with one reply**: the five
power RPCs, both boot-device RPCs, three virtual-media RPCs, sensors, system
info, `DiscoverMACs`, both provisioning RPCs, `GetWebCertificate`, `DeleteUser`,
`SetUserPassword`, `EnableUser` and `DisableUser` (the last four carry
`profile_id` and `slot` in the path), `ReplaceWebCertificate`, the `EnrollBMC` and `RestoreFactoryCert`
ceremonies, and `ListUsers`, `CreateUser` and `SetUserPrivilege`.

The certificate RPCs and the ceremonies are templated in
`sdk/go/transport/rest/bmc_cert.go`, which also carries their wire shape: PEM
crosses as text both ways (the proto fields are `bytes`), and the ceremony
replies carry `device_id` as a decimal string and the certificate times as
RFC 3339. The user RPCs are templated in `sdk/go/transport/rest/bmc_users.go`:
the privilege goes out by the server's name, and the bare user array and the
created user come back as the proto replies.

The `platformctl bmc cert` / `enroll` / `user` verbs use the gRPC path; the
other daemon-mode verbs send plain HTTP requests.

## 10. One REST route table

`RegisterRoutes` in `pkg/webservice/v1/bmc/routes.go` is the only place BMC
routes are declared: 23 routes on 16 paths. The daemon's REST listener
(`RESTServer.SetBMCHandler`) and the web console's router
(`pkg/webservice/v1/router.go`) both mount it. The web console also requires
its administrator role on every BMC route. The bootstrap orchestrator
builds the enroll path itself (`bmcEnrollPath` in
`pkg/bootstrap/orchestrator.go`), so a change to that route must change both.

## 11. Versioning and deprecation

REST under `/api/v1`; gRPC package `platform.v1`; QUIC `ProtocolVersion`
`0x01`. Nothing in the BMC surface is deprecated.

`OpBMCCategory` is `0x9F`. Sub-opcodes `0x01`–`0x1A` are the whole namespace,
one per `BMCService` RPC with one reply. Adding one for a new RPC is a constant in
`sdk/go/wire/quicwire/phase35_opcodes.go`, an entry in `bmcQUICHandlers`
(`pkg/api/daemon/quic_bmc.go`), an entry in the SDK's `bmcSubOpcodes`
(`sdk/go/transport/quic/aab_bmc.go`), and its scope in
`pkg/api/quic/opcode_permissions.go`.
Remember that sub-opcode values are only unique **within** the `0x9F`
category — `0x01` at top level is `OpLiveness`. The rule and the full opcode
table are in [`docs/daemon/api.md`](../daemon/api.md) §4.

## 12. Capabilities with no transport

| Gap | Rows affected |
|---|---|
| `MountVirtualMedia`, `UnmountVirtualMedia`, `ClearUEFIBootEntries` have no transport | 3 |
| Protocol detection, vendor probe have no transport | 2 |
| Password rotation and credential-store CRUD have no transport | 2 |
