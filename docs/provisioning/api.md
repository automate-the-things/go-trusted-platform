# Zero-Touch Provisioning — API

> **Status: NORMATIVE** · Scope: provisioning, PXE and config-delivery routes on every transport · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> One row per capability across all six transports. A transport that does not
> carry a capability is written `MISSING`, never omitted.

---

## 1. The six transports

`sdk/go/protocol.go` declares six: `ProtocolEmbedded`, `ProtocolUnix`,
`ProtocolGRPC`, `ProtocolREST`, `ProtocolQUIC`, `ProtocolMCP`. **Unix is gRPC
over a Unix domain socket**, so gRPC and Unix share a column.
The embedded transport calls the daemon's own services in-process, through
`ServiceRegistry.PXE`, `ServiceRegistry.ConfigDelivery` and
`ServiceRegistry.BMC`.

| Transport | Default address |
|---|---|
| Unix | `/run/platformd.sock` |
| gRPC | port `10443` |
| REST | port `8443` |
| QUIC | port `9444` (UDP) |
| MCP | port `9445`, path `/mcp` |

Three gRPC service definitions are in scope, and `BMCService` in §5:

| Service | RPCs | File |
|---|---|---|
| `PXEService` | 15 | `pkg/api/grpc/proto/pxe.proto` |
| `ConfigDeliveryService` | 7 | `pkg/api/grpc/proto/configdelivery.proto` |
| `ProvisioningGateway` | 4, served over REST only (§4) | `pkg/api/grpc/proto/provisioning.proto` |

QUIC uses a **provisioning category opcode `0xCF`**
(`sdk/go/wire/quicwire/provisioning_opcodes.go`): the first byte of the request
payload selects the operation, and the encoded request follows it. There are also eight direct PXE opcodes, `0xEC`–`0xEF` and `0xFC`–`0xFF`
(`sdk/go/wire/quicwire/protocol.go`). The seven `PXEService`
methods without a direct opcode ride `0xCF` subs `0x30`–`0x36`
(`sdk/go/wire/quicwire/pxe_opcodes.go`).

---

## 2. PXE device lifecycle

REST base path `/api/v1/pxe` (`pkg/webservice/v1/rest/pxe/router.go`).

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded |
|---|---|---|---|---|---|
| Register device | `POST /api/v1/pxe/devices` | `RegisterDevice` | `0xEE` | `pxe_register_device` | ✅ |
| List devices | `GET /api/v1/pxe/devices` | `ListDevices` | `0xEC` | `pxe_list_devices` | ✅ |
| Get device | `GET /api/v1/pxe/devices/{id}` | `GetDevice` | `0xED` | `pxe_get_device` | ✅ |
| Get device by MAC | `GET /api/v1/pxe/devices/mac/{mac}` | `GetDeviceByMAC` | `0xCF` / `0x30` | `pxe_get_device_by_mac` | ✅ |
| Remove device | `DELETE /api/v1/pxe/devices/{id}` | `RemoveDevice` | `0xFF` | `pxe_remove_device` | ✅ |
| Update state | `PUT /api/v1/pxe/devices/{id}/state` | `UpdateState` | `0xEF` | `pxe_update_state` | ✅ |
| Set enrolled | `POST /api/v1/pxe/devices/{id}/enrolled` | `SetDeviceEnrolled` | `0xCF` / `0x31` | `pxe_set_device_enrolled` | ✅ |
| **Authorize** | `POST /api/v1/pxe/devices/{id}/authorize` | `Authorize` | `0xFC` | `pxe_authorize_device` | ✅ |
| **Quarantine** | `POST /api/v1/pxe/devices/{id}/quarantine` | `Quarantine` | `0xFD` | `pxe_quarantine_device` | ✅ |
| Retry | `POST /api/v1/pxe/devices/{id}/retry` | `Retry` | `0xFE` | `pxe_retry_device` | ✅ |
| Device events | `GET /api/v1/pxe/devices/{id}/events` | `GetEvents` | `0xCF` / `0x32` | `pxe_get_device_events` | ✅ |
| Service status | `GET /api/v1/pxe/status` | `GetStatus` | `0xCF` / `0x33` | `pxe_service_status` | ✅ |
| Start service | `POST /api/v1/pxe/start` | `StartService` | `0xCF` / `0x34` | `pxe_start_service` | ✅ |
| Stop service | `POST /api/v1/pxe/stop` | `StopService` | `0xCF` / `0x35` | `pxe_stop_service` | ✅ |
| Install-complete webhook | `POST /api/v1/pxe/webhook/complete` | `WebhookComplete` | `0xCF` / `0x36` | `pxe_webhook_complete` | ✅ |

The service answers when platformd runs with `pxe.enabled`
([engineering.md](engineering.md) §6). Without it every operation is refused as
unavailable.

**`ListDevices` filters on every transport.** The `PXEDeviceFilter` fields
`state`, `mac_address` and `vlan` narrow the list, and `limit` and `offset` page
it; a field left unset matches every device. On REST they are the query
parameters of `GET /api/v1/pxe/devices` (`pkg/webservice/v1/rest/pxe/filter.go`):

| Parameter | Value | Refused with `400` |
|---|---|---|
| `state` | a `ProvisioningState` name, with or without its `PROVISIONING_STATE_` prefix (`quarantined`, `PROVISIONING_STATE_QUARANTINED`) | an unknown name, or `unspecified` |
| `mac_address` | a colon-separated MAC address, or a prefix of one (`52:54:00`) | any character but hex digits and `:`, or longer than 17 |
| `vlan` | an 802.1Q VLAN ID | anything but an integer from 1 to 4094 |
| `limit`, `offset` | a count; `0` is no limit, no offset | a negative number, or anything but an integer that fits 32 bits |

An absent or empty parameter is no filter. A refused value never reaches the
service.

`Authorize` and `Quarantine` are separate operations, and the presence of
`Quarantine` is the design point: a device that fails a check goes to an
isolated state rather than being left in an ambiguous one. `Retry` is how it
comes back.

`UpdateState` refuses the states `authorized`, `enrolled` and `discovered`:
`Authorize`, `SetDeviceEnrolled` and `Retry` set them. `Authorize` takes a
device in the state `authorizing` and a target VLAN from 1 to 4094. `Retry` is
refused once the device has used its `pxe.max-retries`.

**`WebhookComplete` is the machine's report that installation finished.** The
state machine decides what that means. Its REST route is registered only when
`pxe.webhook-enabled` is true (default false). It then admits only a report
signed with `pxe.webhook-secret`, in the header `X-PXE-Webhook-Signature`, and
sent over a verified mTLS client certificate whose SHA-256 is the IDevID
fingerprint recorded for the reported MAC's device. See
[`docs/ipxe/api.md`](../ipxe/api.md) §4 for both checks and their refusals.

---

## 3. Config delivery — pre-enrollment

The operations a machine with no identity uses, and the operator's view of
them. All seven QUIC operations ride category opcode `0xCF`; the column gives
the sub-opcode (`ProvisioningSub*`).

| Capability | REST | gRPC / Unix | QUIC (under `0xCF`) | MCP | Embedded |
|---|---|---|---|---|---|
| Get nonce | `GET /api/v1/provisioning/config/nonce` | `GetNonce` | `0x01` | `provision_get_nonce` | ✅ |
| Fetch config | `POST /api/v1/provisioning/config` | `FetchConfig` | `0x02` | `provision_fetch_config` | ✅ |
| **Sign digest** (remote Secure Boot signing) | `POST /api/v1/provisioning/sign` | `SignDigest` | `0x03` | `provision_sign_digest` | ✅ |
| Poll session | `GET /api/v1/provisioning/sessions/{sessionID}/poll` | `PollSession` | `0x04` | `provision_poll_session` | ✅ |
| **Fulfil session** | `POST /api/v1/provisioning/sessions/{sessionID}/fulfill` | `FulfillSession` | `0x05` | `provision_fulfill_session` | ✅ |
| List sessions | `GET /api/v1/provisioning/sessions` | `ListSessions` | `0x06` | `provision_list_sessions` | ✅ |
| Get session | `GET /api/v1/provisioning/sessions/{sessionID}` | `GetSession` | `0x07` | `provision_get_session` | ✅ |

### 3.1 Who can reach it

Two REST routers register the seven routes:

| Router | Device routes (nonce, config, sign, poll) | Operator routes (list, get, fulfil) |
|---|---|---|
| Webservice (`pkg/webservice/v1/router/device.go`) | No role or scope: a machine at boot has no certificate or session | The scopes of §6 |
| Daemon REST, port `8443` (`pkg/api/daemon/rest_service.go`) | Behind the listener's mTLS when it is enabled, so a machine without a client certificate cannot reach them | The same |

The service itself authenticates the device, the same way on every transport:

1. **Nonce.** 32 random bytes in hex from `GetNonce`, valid for five minutes and
   spent on first use.
2. **EAB.** `FetchConfig` and `SignDigest` carry a key ID and its HMAC key.
3. **EAB binding.** A credential issued for another profile or tenant is refused.
4. **EK binding.** The presented EK certificate must match the one prestaged in
   the profile. With `provisioning.require-ek` (default true) a profile without
   a prestaged EK is refused, unless it has `ek_first_use` set: then the first
   EK certificate presented is recorded on the profile
   ([config-delivery.md](config-delivery.md#first-use-of-a-bootstrapped-nodes-ek)).

### 3.2 Outcome of a fetch

| Outcome | When | Answer |
|---|---|---|
| Delivered | The credential is valid, a device profile matches the EK serial or MAC address, and both bindings hold | The merged configuration and status `ok`, at once |
| Refused | The credential is valid and no profile matches it | `403` / `PermissionDenied` |
| Pending | The daemon has no EAB credential service and no profile matches, or it has no profile service | A provisioning session, which `FulfillSession` links to a profile |

| Transport | Delivered | Pending |
|---|---|---|
| REST, MCP | `{"config": {…}, "status": "ok"}` | `{"session_id", "provision_url", "poll_interval_seconds"}`: a result with no `config` key |
| gRPC, Unix | `oneof` member `delivered`: `config_json`, `status` | `oneof` member `pending` with the same three fields |
| QUIC | `Result` is `delivered`, with `ConfigJson` and `Status` | `Result` is `pending`, with `SessionId`, `ProvisionUrl` and `PollIntervalSeconds` |

`PollSession` answers the delivered form once the session is fulfilled and the
status `pending` before that. Its QUIC form is `Result`, with `PendingStatus`
while pending. The SDK's QUIC and MCP transports rebuild the protobuf `oneof`,
so an SDK caller sees the gRPC reply on every transport.

REST wraps each answer in the envelope `{"code", "error", "success",
"payload"}`; the bodies here are the `payload`. MCP returns
`provision_list_sessions` under a `sessions` key and `provision_get_session`
under `session`.

### 3.3 Bodies

The request bodies of *Fetch config* and *Sign digest*, with examples, are in
[config-delivery.md](config-delivery.md).

**Session** (`Session` in `pkg/provisioning/configdelivery/types.go`), returned
by *Get session* and, as an array, by *List sessions*: `{"id", "ek_serial",
"mac_address", "tenant_id", "profile_id", "profile", "fulfilled", "created_at",
"expires_at"}`. `profile_id` is **emitted as a JSON string**, so a JavaScript
client reads it exactly above 2^53. `profile` is the linked device profile once
the session is fulfilled. A session is held in memory and expires 30 minutes
after it was created.

**Fulfil body** (`FulfillRequest`, same file): `{"session_id": "…",
"profile_id": "…"}`, answered with `{"status": "fulfilled"}`. The path's session
ID wins over `session_id`. `profile_id` **decodes from a JSON string or a JSON
number**; anything else is `400` with `device: id must be a JSON string or number
holding an unsigned integer`. Send it as a string: IDs above 2^53 are rounded by
JavaScript clients. The MCP tool accepts both forms too.

A missing or zero `profile_id` names no profile. The service refuses it with
`ErrProfileIDRequired` (`configdelivery: profile_id is required and must be
non-zero`) before it looks the session up, so every transport answers it the same
way: REST `400`, gRPC and Unix `InvalidArgument`, QUIC `StatusInvalidArgument`,
MCP `InvalidParams`.

`SignDigest` signs a Secure Boot digest **on the platform**, so the signing key
never travels to the machine being provisioned. Only the `db` key signs
remotely.

### 3.4 From the Go SDK

The client in `sdk/go/services/provision` works over every SDK transport:

```go
client, err := platform.NewClient(ctx,
    platform.WithOnlyProtocol(platform.ProtocolGRPC),
    platform.WithGRPCAddr("localhost:10443"),
    platform.WithTLSConfig(tlsConfig))
if err != nil {
    return err
}
defer client.Close()

prov := provision.NewClientFromGRPC(client.ConfigDelivery())
sessions, err := prov.ListSessions(ctx)
```

---

## 4. Provisioning gateway

`ProvisioningGateway` (`pkg/api/grpc/proto/provisioning.proto`) is the
gateway-side view of the PXE service. Its messages are generated, but the daemon
registers no gRPC server for it: three of its four operations are served over
REST.

| Operation | REST | gRPC / Unix | QUIC | MCP | Embedded |
|---|---|---|---|---|---|
| `RegisterPXEDevice` — register a device seen by the gateway | `POST /api/v1/provisioning/devices/{mac}/register` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| `ReportDeviceState` — report a device's state | `POST /api/v1/provisioning/devices/{mac}/state` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| `NotifyInstallComplete` — report completion | `POST /api/v1/provisioning/devices/{mac}/install-complete` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| `GetBootConfig` — deliver a boot configuration | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |

`GetBootConfig` has no route because platformd holds no per-MAC boot
configuration to answer it from.

The device's MAC is the path segment and the rest of the request is the body.
The routes (`pkg/webservice/v1/rest/pxe/gateway.go`) need the admin role and
`provisioning:write`, and translate each report onto the `PXEService`:

| Operation | Served by |
|---|---|
| `RegisterPXEDevice` | `PXEService.RegisterDevice`; a known MAC answers `200` with its ID and `already_registered`, a new one `201` |
| `ReportDeviceState` | `PXEService.GetDeviceByMAC`, then `UpdateState`; `state` is a `ProvisioningState` name without its prefix (`booting`) |
| `NotifyInstallComplete` | `PXEService.WebhookComplete`; `status` is `success` or `failure` |

An unknown MAC answers `404`, a bad `state` or `status` `400`, a transition the
PXE service refuses (`FailedPrecondition`) `409`, and a token without
`provisioning:write` `403`. Under the legacy JWT handler the role gate
alone applies.

`NotifyInstallComplete` is the same operation as the booting node's
`POST /api/v1/pxe/webhook/complete` (§2). That webhook checks an HMAC and the
device's client certificate; the gateway route takes the admin role and the
scope.

**Note the near-duplicate naming.** `ProvisioningGateway.RegisterPXEDevice` and
`PXEService.RegisterDevice` are different RPCs on different services with
different request messages (`RegisterProvisioningDeviceRequest` versus
`RegisterPXEDeviceRequest`). They are not interchangeable.

---

## 5. BMC

`BMCService` (`pkg/api/grpc/proto/bmc.proto`) carries 26 RPCs, and each has one
QUIC sub-opcode under the BMC category opcode `0x9F` and one `platform_bmc_*`
MCP tool. The REST paths below start with `/api/v1/bmc/{profileID}`
(`RegisterRoutes` in `pkg/webservice/v1/bmc/routes.go`). The four power actions
share one route, with `action` in the body.

| Capability | REST | gRPC / Unix | QUIC (under `0x9F`) | MCP | Embedded |
|---|---|---|---|---|---|
| Enroll BMC | `POST …/enroll` | `EnrollBMC` | `0x01` | `platform_bmc_enroll` | ✅ |
| Restore factory certificate | `POST …/cert/restore` | `RestoreFactoryCert` | `0x02` | `platform_bmc_cert_restore` | ✅ |
| Power on | `POST …/power` | `PowerOn` | `0x03` | `platform_bmc_power_on` | ✅ |
| Power off | `POST …/power` | `PowerOff` | `0x04` | `platform_bmc_power_off` | ✅ |
| Power reset | `POST …/power` | `PowerReset` | `0x05` | `platform_bmc_power_reset` | ✅ |
| Power cycle | `POST …/power` | `PowerCycle` | `0x06` | `platform_bmc_power_cycle` | ✅ |
| Power status | `GET …/power` | `PowerStatus` | `0x07` | `platform_bmc_power_status` | ✅ |
| Set boot device | `POST …/boot-device` | `SetBootDevice` | `0x08` | `platform_bmc_set_boot_device` | ✅ |
| Get boot device | `GET …/boot-device` | `GetBootDevice` | `0x09` | `platform_bmc_get_boot_device` | ✅ |
| Mount ISO | `POST …/virtual-media` | `MountISO` | `0x0A` | `platform_bmc_mount_iso` | ✅ |
| Unmount ISO | `DELETE …/virtual-media` | `UnmountISO` | `0x0B` | `platform_bmc_unmount_iso` | ✅ |
| Virtual media status | `GET …/virtual-media` | `VirtualMediaStatus` | `0x0C` | `platform_bmc_virtual_media_status` | ✅ |
| Sensors | `GET …/sensors` | `GetSensors` | `0x0D` | `platform_bmc_get_sensors` | ✅ |
| System information | `GET …/system-info` | `GetSystemInfo` | `0x0E` | `platform_bmc_get_system_info` | ✅ |
| Provision | `POST …/provision` | `Provision` | `0x0F` | `platform_bmc_provision` | ✅ |
| Provision status | `GET …/provision` | `ProvisionStatus` | `0x10` | `platform_bmc_provision_status` | ✅ |
| Get web certificate | `GET …/cert` | `GetWebCertificate` | `0x11` | `platform_bmc_get_web_certificate` | ✅ |
| Replace web certificate | `PUT …/cert` | `ReplaceWebCertificate` | `0x12` | `platform_bmc_replace_web_certificate` | ✅ |
| List users | `GET …/users` | `ListUsers` | `0x13` | `platform_bmc_list_users` | ✅ |
| Create user | `POST …/users` | `CreateUser` | `0x14` | `platform_bmc_create_user` | ✅ |
| Delete user | `DELETE …/users/{slot}` | `DeleteUser` | `0x15` | `platform_bmc_delete_user` | ✅ |
| Set user password | `PUT …/users/{slot}/password` | `SetUserPassword` | `0x16` | `platform_bmc_set_user_password` | ✅ |
| Set user privilege | `PUT …/users/{slot}/privilege` | `SetUserPrivilege` | `0x17` | `platform_bmc_set_user_privilege` | ✅ |
| Enable user | `POST …/users/{slot}/enable` | `EnableUser` | `0x18` | `platform_bmc_enable_user` | ✅ |
| Disable user | `POST …/users/{slot}/disable` | `DisableUser` | `0x19` | `platform_bmc_disable_user` | ✅ |
| Discover host MACs | `GET …/macs` | `DiscoverMACs` | `0x1A` | `platform_bmc_discover_macs` | ✅ |

*Provision* and *Provision status* need a bare-metal orchestrator, which
platformd does not wire: they answer `Unavailable` (REST `503`). The other
operations are described in [`docs/bmc/api.md`](../bmc/api.md).

---

## 6. Authorization

Platform tokens carry an `scp` claim as `"<resource>:<action>"`.

Both catalogs are **default-deny**
([`docs/auth/architecture.md`](../auth/architecture.md)). Every RPC of the four
services is classified in the gRPC catalog (`pkg/api/grpc/method_permissions.go`):

| Service | Requirement |
|---|---|
| `PXEService` | `pxe:read` for the five reads; `pxe:write` for `Authorize`, `Quarantine` and the other mutators; `pxe:delete` for `RemoveDevice` ([`docs/ipxe/api.md`](../ipxe/api.md) §5) |
| `ConfigDeliveryService` | `ListSessions` and `GetSession` need `provisioning:read`; `FulfillSession` needs `provisioning:write`. `GetNonce`, `FetchConfig`, `SignDigest` and `PollSession` are **pre-auth**: the machine authenticates inside the request (single-use nonce, EAB HMAC, EK-certificate binding) before it holds any platform credential |
| `ProvisioningGateway` | `GetBootConfig` needs `provisioning:read`; `RegisterPXEDevice`, `ReportDeviceState` and `NotifyInstallComplete` need `provisioning:write` |
| `BMCService` | `bmc:read` / `bmc:write` / `bmc:power` / `bmc:media` / `bmc:admin` ([`docs/bmc/api.md`](../bmc/api.md) §8) |

**QUIC requires per-operation scopes**
(`pkg/api/quic/opcode_permissions.go`):

| Scope | QUIC operations |
|---|---|
| `pxe:read` | `OpPXEListDevices`, `OpPXEGetDevice`; `0xCF` subs `PXESubGetDeviceByMAC`, `PXESubGetEvents`, `PXESubGetStatus` |
| `pxe:write` | `OpPXERegisterDevice`, `OpPXEUpdateState`, `OpPXEAuthorize`, `OpPXEQuarantine`, `OpPXERetry`; `0xCF` subs `PXESubSetDeviceEnrolled`, `PXESubStartService`, `PXESubStopService`, `PXESubWebhookComplete` |
| `pxe:delete` | `OpPXERemoveDevice` |
| `provisioning:read` | `OpProvisioningCategory` (`0xCF`) subs `ListSessions`, `GetSession` |
| `provisioning:write` | sub `FulfillSession` |
| open (pre-auth) | subs `GetNonce`, `FetchConfig`, `SignDigest`, `PollSession`, as on gRPC; `DeviceSubBootCertificate`, `DeviceSubBootDelivery`, which check the diskless node's own proof |
| `device:read` | subs `DeviceSubTemplateGet`, `DeviceSubTemplateList`, `DeviceSubFindMatchingProfile`, `DeviceSubFindConfigForDevice` |
| `device:write` | subs `DeviceProfileSubAssign`, `DeviceProfileSubUnassign`, `DeviceSubRecordAttestCert`, `DeviceSubDisable`, `DeviceSubEnable`, `DeviceSubTemplateCreate`, `DeviceSubTemplateUpdate`, `DeviceSubProfileFromTemplate` |
| `device:delete` | sub `DeviceSubTemplateDelete` |

The EAB sub-opcodes of the same category carry the `eab` scopes
([`docs/eab/api.md`](../eab/api.md) §5); BMC enrollment carries `bmc:admin`
([`docs/bmc/api.md`](../bmc/api.md) §8).

**PXE operations are for the system tenant only.** The PXE device store is
shared by the whole platform, so the scope alone is not enough: a caller of any
other tenant gets `403` / `PermissionDenied` on every transport.

Two grants bring a new machine onto the platform. `provisioning:write` links a
pending session to a profile. `device:write` creates the profile that a machine
with a valid EAB credential matches without any session. Guard both.

**The webservice REST operator routes take the same scopes.** Behind the
platform-token middleware, `GET /api/v1/provisioning/sessions` and
`GET /api/v1/provisioning/sessions/{sessionID}` require `provisioning:read`
and `POST /api/v1/provisioning/sessions/{sessionID}/fulfill` requires
`provisioning:write`, on top of the admin role gate; a token without the scope
gets `403`. Under the legacy JWT handler the role gate alone applies. The
device-facing routes take no scope (§3). The gateway's device reports under
`/api/v1/provisioning/devices/{mac}` require `provisioning:write` the same way
(§4).

On MCP, each `pxe_*`, `provision_*` and `platform_bmc_*` tool takes the scope of
its gRPC twin (`pkg/api/mcp/authz.go`, `pkg/api/mcp/pxe_tools.go`;
[`docs/bmc/api.md`](../bmc/api.md) §8). `provision_get_nonce`,
`provision_fetch_config`, `provision_sign_digest` and `provision_poll_session`
are open, as the gRPC methods are pre-auth: fetch and sign check the nonce, the
EAB credential and the EK binding, and poll needs the random session ID.

On the webservice's `edge` and `provisioning` surfaces a per-source rate limit
bounds the device routes ([`docs/web/engineering.md`](../web/engineering.md)).

---

## 7. Status and error mapping

| QUIC byte | Name | REST | gRPC | Provisioning cause |
|---|---|---|---|---|
| `0x00` | `StatusOK` | 200 | `OK` | — |
| `0x01` | `StatusInvalidRequest` | 400 | — | A body that does not decode. For `SignDigest`, a profile not provisioned for remote signing, which is REST `409` and gRPC `FailedPrecondition` |
| `0x02` | `StatusNotFound` | 404 | `NotFound` | Unknown device, session or profile |
| `0x03` | `StatusUnauthorized` | 401 | `Unauthenticated` | EAB credential rejected by `FetchConfig` |
| `0x04` | `StatusInternalError` | 500 | `Internal` | A VLAN transition or flow installation that failed; a session fulfilled without a resolved profile |
| `0x06` | `StatusAlreadyExists` | 409 | `AlreadyExists` | MAC address or switch port already registered |
| `0x07` | `StatusPermissionDenied` | 403 | `PermissionDenied` | EAB credential rejected by `SignDigest`; EAB credential that matches no profile or is bound to another one; EK certificate required or mismatched |
| `0x08` | `StatusResourceExhausted` | 429 | `ResourceExhausted` | The device has used its PXE retries |
| `0x09` | `StatusInvalidArgument` | 400 | `InvalidArgument` | Malformed MAC, missing fields, a spent or expired nonce, an unparseable EK certificate, an expired or already-fulfilled session, a missing `profile_id` |
| `0x0A` | `StatusUnavailable` | 503 | `Unavailable` | PXE or config delivery not configured; no Secure Boot DB signer |
| `0x0C` | `StatusFailedPrecondition` | 409 | `FailedPrecondition` | A PXE state transition the device's state refuses; a transition that needs a VLAN move on a daemon that cannot enforce it; the PXE service already running, not running or not initialized |

`SignDigest` on a daemon without a profile service is the one failure REST and
gRPC class differently: REST `500`, gRPC `Unavailable`. An unknown sub-opcode
answers `StatusNotImplemented`.

MCP returns the service's error text with a JSON-RPC code that follows the gRPC
status: `InvalidParams`, `AuthenticationRequired`, `PermissionDenied`,
`NotFound` or `ServiceUnavailable`.

The webservice's rate limiter also answers `429`, before the request reaches the
service.

**A stopped PXE service is a state, not a fault.** `StartService` returns once
every iPXE listener has bound, and the server then runs until `StopService` or
platformd shuts down. It does not end with the request that started it. A
stopped service starts again.

---

## 8. Versioning

REST under `/api/v1`; gRPC package `platform.v1`. Nothing deprecated. The
`ProvisioningGateway` / `PXEService` naming overlap in §4 is a duplication
hazard rather than a deprecation.
