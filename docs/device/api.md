# Device Identity, Profiles and Inventory — API

> **Status: NORMATIVE** · Scope: device, device-profile and device-template routes on every transport · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).
>
> One row per capability across all six transports. A transport that does not
> carry a capability is written `MISSING — docs/13 G7`, never omitted.

---

## 1. The six transports

The transport model, the QUIC frame format and category-opcode table, the
status-byte vocabulary and the authorization catalogs are documented once
in [`docs/daemon/api.md`](../daemon/api.md). Only what is specific to devices
appears here.

- **Unix is gRPC over a Unix domain socket**, so gRPC and Unix share a column.
- **Embedded** is `ServiceRegistry.Device`
  (`sdk/go/transport/embedded/adapter.go`), dispatched by gRPC method string
  through `registerDeviceHandlers` (`sdk/go/transport/embedded/dispatch.go`).
- gRPC: `DeviceService`, **33 RPCs** (`pkg/api/grpc/proto/device.proto`).
- REST: `/api/v1/platform/devices/*`, `/api/v1/device/*`
  (`pkg/webservice/v1/router/device.go`, `pkg/webservice/v1/rest/device/router.go`),
  served by the webservice and by the daemon's REST listener (§2.2).
- QUIC: top-level opcodes **`0x30`–`0x3D`** (`0x3C` is unassigned), dispatched by
  `QUICServiceHandler` in `pkg/api/daemon/quic_service.go`, and the sub-opcodes
  `0x20`–`0x2E` under `OpProvisioningCategory` (`0xCF`) — see §3.7.
- MCP: 31 tools — see §6.
- Go SDK: `sdk/go/services/device` — `NewClient(transport.Adapter)` or
  `NewClientFromGRPC(platformv1.DeviceServiceClient)`. Over REST the SDK sends
  every RPC to the exact route in §2, verb and id constraint included.
  `ActivateDevice` targets the admin `/device/activate-json`, not the mTLS
  `/device/activate`. `TestDeviceServiceRoutes_MatchTheServerRouter`
  (`sdk/go/transport/rest`) and
  `TestSDKRouteClaims_DeviceServiceDispatchesToItsHandler`
  (`pkg/webservice/v1`) fail on any drift. The body it sends and the reply it
  decodes are the handlers' own shapes, not the gRPC messages — see §1b.

**Every DeviceService RPC has an embedded route**, except the two
channel-bound diskless boot RPCs (§4.6), which need a TLS connection the
embedded transport does not have. The embedded
transport hands the call to the same `DeviceServiceServer` gRPC and Unix
serve, so a server-side refusal (including its own `Unimplemented`) reaches
the caller unchanged. `TestDispatch_DeviceAttestationAndProfileAssignment`
(`sdk/go/transport/embedded`) drives the attestation, template and
profile-assignment RPCs through the generated client over the embedded conn.

---

## 1a. How `id` is encoded, on the way out and the way in

Every `id` on the device REST surface is a `device.ID`
(`pkg/webservice/v1/device/id.go`). One type, two asymmetric rules:

| direction | encoding |
|---|---|
| **responses** | always a JSON **string** — `{"id":"9007199254740993"}` |
| **requests** | a JSON **string or a JSON number** — both accepted |

**Why responses are strings.** The platform mints ids above 2^53. A JSON number
at that magnitude loses precision in any JavaScript client, which could then no
longer address the record it just listed.

**Why requests accept both.** A client that echoes the string it received and a
client that sends a numeric id both name the right record.

**Rejected inputs.** A value that is not an unsigned integer — text, a negative,
a float, an exponent — fails with `ErrInvalidID` and leaves the id at zero. It
does not round, and it does not land on a neighbouring record.

**Absent ids.** `null` and `""` both decode to zero, the same value an omitted
field leaves in place. On fields tagged `omitempty`, a zero id is still elided
from the output.

## 1b. REST wire shapes the SDK translates

The REST handlers do not speak the gRPC messages. They decode their own request
types (`pkg/webservice/v1/device/types.go`) and answer through the webservice
response writer, so every body arrives in the envelope
`{"code", "success", "payload"}` with the resource **bare** in `payload` and its
`id` a string (§1a). The Go SDK's REST transport translates in both directions
(`sdk/go/transport/rest/device.go`, mappings in
`sdk/go/wire/restwire/device_profile.go`). `TestDeviceSDKREST_*`
(`pkg/webservice/v1/router/device_sdk_rest_test.go`) drives the profile writes,
the template create and device register and read through the real router and
handlers.

| RPC | request body sent | reply decoded |
|---|---|---|
| `CreateProfile`, `UpdateProfile` | the profile **flat** — the `ProfileRequest` fields at the top level, never `{"profile": {...}}` | bare `ProfileFullResponse` → `reply.profile` |
| `CreateProfileFromTemplate` | `{"overrides": {...}}`, the overrides as a flat `ProfileRequest`; `{}` when there are none | bare `ProfileFullResponse` → `reply.profile` |
| `CreateDevice`, `GetDevice`, `UpdateDevice`, `FindDeviceBySerial` | unchanged | bare `DeviceResponse` → `reply.device` |
| the other single-profile RPCs (get, find, match, assign, unassign, config) | unchanged | bare `ProfileFullResponse` → `reply.profile` |
| `ListDevices`, `ListProfiles` | unchanged | `pagination.total` → `pagination.total_items` |
| `ActivateDevice` | unchanged | `status` → `activation_status` |

Field mapping on profiles, both directions:

- `role` and a network's `auth_method` are the handler's strings
  (`load-balancer`, `802.1x`), not the proto enum names;
- `config` is inline JSON, not base64 — a non-JSON `config` is refused before
  the request is sent (`ErrProfileConfigNotJSON`);
- the digests in a reply's `pcr_baseline.values` are hex, not base64
  (`ErrPCRDigestNotHex` on a bad one);
- a zero `assigned_at` in a reply (`0001-01-01T00:00:00Z`) is dropped rather
  than decoded as a timestamp.

A REST reply carries the profile's `tenant_id` (absent when the profile was
stored without one) and leaves `bmc` out. A REST write ignores both, so a body
cannot choose a tenant and the stored values stay as they are (§3.6). gRPC,
Unix, QUIC and embedded carry both. No transport accepts
`pcr_baseline` on a write (§3.6).

## 2. Devices

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded |
|---|---|---|---|---|---|
| Create device (the server assigns the id — see below) | `POST /api/v1/platform/devices` | `CreateDevice` | `OpDeviceRegister` (`0x30`) | `device_register` | ✅ |
| Get device | `GET /api/v1/platform/devices/{id}` | `GetDevice` | `OpDeviceGet` (`0x32`) | `device_get` | ✅ |
| Update device | `PUT /api/v1/platform/devices/{id}` | `UpdateDevice` | `OpDeviceUpdate` (`0x34`) | `device_update` | ✅ |
| Delete device | `DELETE /api/v1/platform/devices/{id}` | `DeleteDevice` | `OpDeviceUnregister` (`0x31`) | `device_delete` | ✅ |
| List devices | `GET /api/v1/platform/devices` | `ListDevices` | `OpDeviceList` (`0x33`) | `device_list` | ✅ |
| Count devices | `GET /api/v1/platform/devices/count` | `CountDevices` | `OpDeviceList` (`0x33`) — total in the list reply's pagination | `MISSING — docs/13 G7` | ✅ |
| Find device by serial | `GET /api/v1/platform/devices/serial/{serial}` | `FindDeviceBySerial` | `OpDeviceGet` (`0x32`) — union on `Serial` | `device_find_by_serial` | ✅ |
| Find device by hostname (IDevID CN) | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | in-process Go only: `(*device.Service).FindByHostname` — no adapter route |
| Activate device (mTLS, serial from client cert; machine-facing) | `POST /api/v1/device/activate` | machine-facing REST only | machine-facing REST only | machine-facing REST only | machine-facing REST only |
| Check that a device may be activated and read its admitted VLAN (see below) | `POST /api/v1/device/activate-json` | `ActivateDevice` | `OpDeviceActivate` (`0x3B`) | `MISSING — docs/13 G7` | ✅ |
| Record a device as `activated` (see below) | `POST /api/v1/platform/devices/{id}/activate` — daemon REST listener only | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| Device heartbeat (mTLS, identity from client cert) | `POST /api/v1/device/heartbeat` | machine-facing REST only — see note | machine-facing REST only | machine-facing REST only | in-process Go only: `(*device.Service).RecordHeartbeat` |
| Get device lifecycle state | `GET /api/v1/platform/devices/{id}/state` — daemon REST listener only; every device read also carries `state` | `MISSING — docs/13 G7` | `OpDeviceGetState` (`0x3D`) | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| Attest device (verify submitted quote evidence) | `POST /api/v1/platform/devices/{id}/attest` | `AttestDevice` | `OpDeviceAttest` (`0x3A`) | `device_attest` | ✅ |
| Issue attestation challenge (single use, for the next attest; the device is looked up first: unknown device `NOT_FOUND` / 404, malformed id `INVALID_ARGUMENT` / 400) | `POST /api/v1/platform/devices/{id}/attest/challenge` | `IssueAttestationChallenge` | `MISSING — docs/13 G7`; `0x3A` carries the `challenge_id` of a challenge issued elsewhere | `device_attest_challenge` | ✅ |
| Record attestation certificate without re-enrolling (§4.5) | `POST /api/v1/platform/devices/{id}/attest-cert/record` | `RecordAttestationCertificate` | `OpProvisioningCategory` (`0xCF`) sub `DeviceSubRecordAttestCert` (`0x22`) | `device_record_attest_cert` | ✅ |
| Diskless boot certificate (§4.6; machine-facing) | `POST /api/v1/device/boot/certificate` | `BootCertificate` | `OpProvisioningCategory` (`0xCF`) sub `DeviceSubBootCertificate` (`0x23`) | `device_boot_certificate` — always refused, no channel | refused by the SDK, no channel |
| Diskless boot delivery (§4.6; machine-facing) | `POST /api/v1/device/boot` | `BootDelivery` | `OpProvisioningCategory` (`0xCF`) sub `DeviceSubBootDelivery` (`0x24`) | `device_boot_delivery` — always refused, no channel | refused by the SDK, no channel |
| Disable device (block its port, record `suspended`) | `POST /api/v1/platform/devices/{id}/disable` | `DisableDevice` | `OpProvisioningCategory` (`0xCF`) sub `DeviceSubDisable` (`0x25`) | `device_disable` | ✅ |
| Enable device (re-admit to quarantine, request re-attestation) | `POST /api/v1/platform/devices/{id}/enable` | `EnableDevice` | `OpProvisioningCategory` (`0xCF`) sub `DeviceSubEnable` (`0x26`) | `device_enable` | ✅ |
| Check that a device can be provisioned (stores and applies nothing — §6) | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `device_provision` | `MISSING — docs/13 G7` |

**Create assigns the device id; a caller does not have to supply one.** Every
create verb in the table above reaches `DeviceService.Create`, which mints the
id through `device.NewID()` when the request carries none. A request that does
carry a non-zero id is honoured; create does not assert the id is unused.
Responses always carry the assigned id (encoded per §1a), and the device is
readable under it immediately.

**Create holds one device per serial.** `DeviceService.Create` refuses a serial
another device already carries with `ErrDeviceSerialExists`, which every
transport maps: `409 Conflict` on both REST listeners, `AlreadyExists` on gRPC /
Unix, `StatusAlreadyExists` on QUIC, and an error on MCP. Creates are serialised
in-process so two concurrent creates of one serial cannot both pass the check,
and an update that moves a device onto another device's serial is refused the
same way. A created device starts in `registered` with both timestamps set
unless the caller supplied them, whichever transport created it.

**Create refuses a device without a serial on every transport.** REST answers
`400` (§2.2), MCP `ErrDeviceSerialRequired`, and `DeviceGRPCService.CreateDevice`
— which gRPC, Unix and QUIC `0x30` share — `InvalidArgument` (`StatusInvalidArgument`
on QUIC) with the text `device serial is required`.

**`network_port_id` is recorded by activation, not by a caller.** It names the
fabric port the device was activated on, and quarantine, disable and enable act
on it. The device service holds the rule for every transport: a create that
names a port is refused, and an update that names a port other than the stored
one is refused and changes nothing. An update that omits the field, or names the
stored port, keeps the stored one, so a client may send back a device it read. The
refusal is `ErrNetworkPortNotAssignable`: `400` on both REST listeners,
`InvalidArgument` on gRPC and Unix, `StatusInvalidArgument` on QUIC, and an
error on the MCP tools `device_register` and `device_update`, which take
`network_port_id` under the same rule and refuse one that is not a string with
`InvalidArgument`.

**A device with a recorded port keeps its identity.** While the stored record
has a `network_port_id`, a create that names its ID and an update are refused
when they name another serial, `ek_cert`, `attest_cert`, `attest_pub`,
`signing_pub` or IDevID certificate than the stored one. The refusal wraps
`ErrNetworkPortNotAssignable` and is mapped as that error is; the stored record
stays unchanged. An omitted value keeps the stored one, but a create must repeat
the serial. Certificates are compared by their DER, so the same certificate with
other line endings is the same value; one that does not decode is compared as
text. A serial or an EK certificate the record does not have yet may be added.
The attestation values may not: only an enrollment for the same serial and the
attestation certificate recorder (§4.5) set or renew them. A stored device
without a port accepts another identity.

**A create onto the ID of a device with a recorded port changes only what the
request sets**: `model`, `hash_algo_id`, `event_log`, `switch_name` and
`switch_port`. Everything else, the lifecycle state, the tenant and the port
included, stays as stored, and the reply shows the stored record. A create onto
the ID of a device without a port replaces the record.

**The device carries two attestation-key fields, and only one is a trust
anchor.** `attest_pub` is the bare attestation public key from the TCG CSR.
`attest_cert` is the PEM IAK/AK certificate the platform CA issued for that key
at enrollment; it is what the quote verifier chains and checks for
`tcg-cap-verifiedTPMRestricted` (§4.4). Both travel on every transport that
carries a device — REST (flat and `{device: {...}}` envelope), gRPC / Unix /
QUIC (`Device.attest_cert = 14`), the MCP `device_register` schema and every
MCP device result, `platformctl device get`, and the JS SDK `Device`
type — and both are server-owned on update (§3.3). Neither is validated on the
way in: a caller may register a device with any string in `attest_cert`, and
the device is then denied at attest time when that string does not chain.
Nothing is trusted because it was stored.

**`ActivateDevice` is a check, not a transition.** gRPC, Unix, QUIC `0x3B`,
embedded and REST `activate-json` require the device serial, refuse a `revoked`
or `suspended` device (`FailedPrecondition`; `409` `ErrDeviceNotAdmissible` on
REST), find the matching profile by MAC address, serial and model, and answer
`activated` with the VLAN of the profile's post-enrollment network. The device
record does not change. `POST /api/v1/platform/devices/{id}/activate` on the daemon's
REST listener is the call that records the state `activated`; it answers `400`
(`ErrDeviceActivationFailed`) when the device's current state does not allow it.

**There is no device deactivate and no device metrics operation.** Taking a
device out of service is **Disable** (`suspended`, §4.7). The opcodes `0x3C` and
`0x3E` have no entry in the QUIC permission catalog, so the guard refuses them
(`StatusPermissionDenied`, `ErrOperationNotClassified`). `OpDeviceAttributes`
(`0x6D`) belongs to the IDevID feature ([`docs/tpm/api.md`](../tpm/api.md)).

**Two QUIC opcodes are multiplexed.** `OpDeviceGet` serves both `GetDevice`
(when `Id != 0`) and `FindDeviceBySerial` (otherwise): both replies carry the
device under the same `Device` field. `OpDeviceList` serves both `ListDevices`
and `CountDevices`: the list reply's pagination carries the total.

**REST device ids are numerically constrained.** On the webservice the route is
`/platform/devices/{id:[0-9]+}`, so a non-numeric id gets `404` before it reaches a
handler. On the daemon's REST listener the same request falls through to the
daemon's own `/platform/devices/{id}` route, which answers `400`. The attest and
attest-challenge routes take any `{id}` and answer `400` for a malformed one.
`/platform/devices/count` and `/platform/devices/serial/{serial}` are registered
before `/platform/devices/{id}` so they are
not swallowed.

### 2.1 One verifier behind every transport

Every attest route binds its transport and delegates to the in-process
`DeviceService` implementation, which owns the one `DeviceQuoteVerifier`
(§4.4). No transport package contains verification logic. Two consequences:

- **REST registers the attest route only when the verifier is wired**, and
  QUIC answers `StatusUnavailable` without one. An unverified attest route
  must not exist; an absent capability must not look like a broken one.
- **No transport changes the device state on the way through.** The verdict
  belongs to the verifier.

`pkg/api/daemon/device_attest_transport_parity_test.go` pins the property
the single verifier exists for: the same evidence answers identically on
gRPC, REST and QUIC, including a quote signed by a key the device never
enrolled.

### 2.2 `POST /api/v1/platform/devices` — one contract on both REST listeners

Two servers mount this method and path: the webservice and the daemon's REST
listener. When the daemon has the device, profile and template services, its
listener mounts the webservice's own device router
(`RESTServer.SetDeviceRouterHandlers`, `pkg/api/daemon/device_rest.go`), so both
listeners run the same handlers. It mounts the handlers of
`pkg/api/rest/device_handlers.go` after them; those serve the routes only the
daemon listener has (`POST /platform/devices/{id}/activate`, `GET /platform/devices/{id}/state`,
and the profile CRUD paths under `/platform/devices/profiles`) and answer the device
routes when the template service is absent.

Both handler sets decode the body with the one shared
`device.DecodeCreateRequest` (`pkg/device/request.go`), so the same body gets
the same status and persists the same device on either listener:

| Body | Status on both listeners |
|---|---|
| Flat fields: `{"serial":"SN-1","model":"R640"}` | `201`, device created |
| Proto / SDK envelope: `{"device":{"serial":"SN-1"}}` | `201`, the same device |
| Fields split between flat and envelope, or repeated with equal values | `201`, the same device |
| A field set flat and in the envelope to different values | `400` — `ErrDeviceRequestConflict` names the field |
| No serial: `{}`, `{"serial":""}`, `{"device":{}}`, a name-only body | `400` — `ErrDeviceSerialRequired` |
| Empty body, invalid JSON, a field of the wrong type, a negative id | `400` — `ErrDeviceRequestBody` |
| A serial another device already carries | `409` — `ErrDeviceSerialExists` |
| A `network_port_id` | `400` — `ErrNetworkPortNotAssignable` |
| The `id` of a device with a recorded network port, and another serial, certificate or attestation key than the stored one (§2) | `400` — wraps `ErrNetworkPortNotAssignable` |

**The serial is required.** It is the key enrollment and `RecordHeartbeat`
match a TPM against (`pkg/device/service.go`), so a device created without one
could never be claimed. The platform never invents a serial.

**A conflict is refused, not resolved.** The flat shape and the proto envelope
(`CreateDeviceRequest { Device device = 1; }`, mirrored by the JS SDK's
`{device: {...}}` and sent by the Go SDK REST transport) are both accepted. A
field present in both places with different values has no right answer, so the
request is a `400` instead of quietly taking one side.

**Keys the device has no column for are ignored.** `entities.Device` stores
only what `device.Request` declares, so both listeners drop any other key.
`manufacturer` is the one key with an effect: it becomes the `model` when no
`model` is supplied. `name` is never the serial
(`TestCreateDeviceDoesNotStoreTheNameAsTheSerial`,
`TestUpdateDeviceDoesNotOverwriteASerialWithAName`).

**A device has no name.** The proto `Device` and `entities.Device` have no name
field, so no transport persists one: a device is identified by its serial and
id. The TPM details a device carries (`ek_cert`, `attest_pub`, `attest_cert`)
come from enrollment.

**Authorization is the same on both listeners.** The route requires
`device:write`, as `CreateDevice` does on gRPC, QUIC and MCP, and a
`device:read` token is answered `403` before the body is read (§7).

`pkg/webservice/v1/router/device_listener_contract_test.go` pins the
contract: it posts the bodies above to both handler sets and asserts equal
statuses and equal persisted devices, and it walks both routers and fails when
any `POST`, `PUT` or `PATCH` route both register answers the same body with
different statuses.

---

## 3. Device profiles

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded |
|---|---|---|---|---|---|
| Create profile | `POST /api/v1/device/profiles` | `CreateProfile` | `OpDeviceCreateProfile` (`0x38`) | `profile_create` | ✅ |
| Get profile | `GET /api/v1/device/profiles/{id}` | `GetProfile` | `OpDeviceGetProfile` (`0x35`) | `profile_get_by_id` | ✅ |
| Update profile (full replace) | `PUT /api/v1/device/profiles/{id}` | `UpdateProfile` | `OpDeviceSetProfile` (`0x36`) | `profile_update_by_id` (partial merge) | ✅ |
| Delete profile | `DELETE /api/v1/device/profiles/{id}` | `DeleteProfile` | `OpDeviceDeleteProfile` (`0x39`) | `profile_delete_by_id` | ✅ |
| List profiles | `GET /api/v1/device/profiles` | `ListProfiles` | `OpDeviceListProfiles` (`0x37`) | `profile_list_all` | ✅ |
| Count profiles | `GET /api/v1/device/profiles/count` | `CountProfiles` | `OpDeviceListProfiles` (`0x37`) — total in the list reply | `MISSING — docs/13 G7` | ✅ |
| Find profile by MAC | `GET /api/v1/device/profiles/mac/{mac}` | `FindProfileByMACAddress` | `MISSING — docs/13 G7` | `profile_find_by_mac` — no match `NotFound` | ✅ |
| Find profile by serial | `GET /api/v1/device/profiles/serial/{serial}` | `FindProfileBySerial` | `MISSING — docs/13 G7` | `profile_find_by_serial` — no match `NotFound` | ✅ |
| Find matching profile | `POST /api/v1/device/profiles/match` | `FindMatchingProfile` — no match `NotFound` | `OpProvisioningCategory` (`0xCF`) sub-op `DeviceSubFindMatchingProfile` (`0x29`) — see §3.7 | `profile_find_matching` — no match `NotFound` | ✅ |
| Find config for a device (EK serial / MAC) | `GET /api/v1/device/profiles/find-config` | `FindConfigForDevice` — no identity `InvalidArgument`, unknown identity `NotFound` | `OpProvisioningCategory` (`0xCF`) sub-op `DeviceSubFindConfigForDevice` (`0x2E`) — same codes | `profile_find_config` — same codes | ✅ |
| Assign profile to a device identity (explicit `ek_serial`/`mac_address`, or `device_id` of a registered device — the server derives the EK serial from its stored EK certificate) | `POST /api/v1/device/profiles/{id}/assign` | `AssignProfileToDevice` | `OpProvisioningCategory` (`0xCF`) sub `DeviceProfileSubAssign` (`0x20`) — see §3.7 | `profile_assign_to_device` | ✅ |
| Unassign profile | `POST /api/v1/device/profiles/{id}/unassign` | `UnassignProfileFromDevice` | `OpProvisioningCategory` (`0xCF`) sub `DeviceProfileSubUnassign` (`0x21`) — see §3.7 | `profile_unassign_from_device` | ✅ |
| Get profile over mTLS (device self-service) | `GET /api/v1/device/profile` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |

### 3.1 One name per resource

Device **records** live under the plural `/api/v1/platform/devices`. Their **profiles
and templates** live under the singular `/api/v1/device`. On the webservice no
path is served under both, and a plural profile request gets `404`.
`TestDeviceRoutesHaveOneName` (`pkg/webservice/v1/device_route_names_test.go`)
walks the router platformd builds and fails if any path below one prefix is
also registered below the other. The bootstrap seeder's two plural routes on
that router are the only exemption: `POST /platform/devices/templates` and
`POST /platform/devices/templates/{id}/create-profile` (§4.1, §4.3). The exemption
is keyed by method and path, so a CRUD alias on one of those paths is still
caught. The seeder's third route, `GET /platform/devices/config`, is served only by the
provisioning listener (§5).

The daemon's REST listener serves the same singular routes, the seeder's two plural
`POST` routes and, in addition,
`POST`/`GET /api/v1/platform/devices/profiles` and `GET`/`PUT`/`DELETE
/api/v1/platform/devices/profiles/{id}` (`pkg/api/rest`). Use the singular paths: they
work on both listeners and they are the only ones with count, match, lookup,
assign and unassign.

The JS SDK's `DeviceService` calls device records under `/v1/platform/devices` and
profiles, templates and `activate-json` under `/v1/device`. The route
table in `sdk/javascript/src/services/__tests__/device-service.test.ts` pins the
verb and the path of every method.

### 3.2 `GET /api/v1/device/profile` is a different shape

The mTLS device-self-service route does **not** return a `DeviceProfile`. It
returns `ProfileResponse` (`pkg/webservice/v1/device/handler.go`):

```json
{
  "serialNumber": "SRV-2024-001",
  "admittedNetwork": { "vlan": 200, "useDHCP": false,
                      "staticIP": "203.0.113.50", "gateway": "203.0.113.1",
                      "dns": ["203.0.113.1"] },
  "acls":      [{ "name": "…", "priority": 100, "match": {}, "action": "allow" }],
  "rateLimit": { "ingressMbps": 100, "egressMbps": 100 }
}
```

The primary field is **`admittedNetwork`**, with an optional
**`provisioningNetwork`** sibling carrying the enrollment-phase network
(used server-side as the fail-closed revert target for the physical switch
move during activation). There is no snake_case `production_network`,
`provisioning_network` or `quarantine_network` in this response, and no such
fields exist on `entities.DeviceProfile` either.

The JavaScript SDK models this body as `DeviceSelfServiceProfile`
(`sdk/javascript/src/types/device-self-service.ts`, read via
`DeviceService.getDeviceProfile()`), a type deliberately separate from
`DeviceProfile`; `pkg/webservice/v1/device/self_service_wire_parity_test.go`
pins it to `ProfileResponse`'s tags field-for-field in both directions.

`POST /api/v1/device/activate` returns
`{"status":"activated","vlan":200,"transitionedAt":"…"}` (`ActivateResponse`).
Both routes take the device serial from the **verified mTLS client
certificate**, never from the request.

### Device heartbeat

`POST /api/v1/device/heartbeat` records the calling node's liveness. It
is a **machine-facing mTLS route** exactly like the gatewayd telemetry
ingest ([`docs/gateway/api.md`](../gateway/api.md)): the device identity comes exclusively
from the verified client certificate (CN first, DNS SAN, then subject
serialNumber — the mTLS middleware's extraction chain), never from the
body, and the body is ignored entirely. The identity is matched against
the device serial first and the enrollment hostname (IDevID CN) second.
The response is raw JSON (no operator envelope):
`{"device_id":…,"serial":"…","received_at":"…"}`. Only
`last_heartbeat_at`, `last_heartbeat_addr` and `updated_at` change — a
heartbeat never moves the lifecycle state machine.

Like the gateway control-plane routes, this deliberately has no
gRPC/QUIC/MCP variants: it is not an operator API; the reporting client
is platformd itself (`heartbeat:` config section, `pkg/app/heartbeat.go`)
using the node's TPM-backed IDevID identity — the same identity and
client (`pkg/provisioning`) that performs post-enrollment activation. Both
are built by `App.newIDevIDClient`: the IDevID certificate, its
`CertificateVerify` signed inside the TPM by the IDevID key over TLS 1.3
(RSA-PSS for an RSA IDevID; the platform `TPMSigner` passes the PSS
options through). The IDevID key is unrestricted, so the TPM signs the
handshake digest as given. These are the only activation and heartbeat an
installed image performs; no key file is involved.

The client fails at construction, never at the handshake, when it cannot
sign: no TPM, IDevID config or platform key store ⇒
`provisioning.ErrMissingCertificate`; no IDevID public key ⇒
`app.ErrIDevIDPublicKeyMissing`; key attributes carrying public-key bytes
that do not parse ⇒ `platform.ErrTPMSignerPublicKey`. (A signer with no
public key would make `crypto/tls` silently send no certificate, which the
server reports as 401 "client certificate required".)

The section optionally takes `cert-file` / `key-file` (and `ca-file`) to
select a file-based mTLS identity instead, as the gatewayd control-plane
reporter does: a dedicated client certificate (CN = the
device serial) from the control plane CA. It is an override; the IDevID
is the default. Server verification is anchored to
`ca-file` when set, else the platform CA store, else the OS trust store
(where the installer bakes the control-plane root); it is never skipped.

Device list and get responses carry `state`, `created_at`, `updated_at`,
`last_heartbeat_at` and the read-only **`last_heartbeat_addr`**: the transport
peer address (host:port) the most recent heartbeat arrived from, recorded from
the mTLS-verified connection and never from the body. The attestation
collector uses it as a dial candidate after the platform DNS record. Only an
IP literal is recorded; anything else leaves the previous value in place.

**`tls_server_name`.** A device **profile** may set `tls-server-name`
(`tls_server_name` in JSON and on the pb `DeviceProfile`): the certificate name
the collector verifies a node
of that profile against when it dials, for fleets whose node webservice
certificates carry a role name (the shipped templates issue
`compute.<domain>.internal` to every worker). Empty means the device's own
FQDN, and a device with no hostname on a profile with no name fails closed
(`device has no hostname and its profile sets no tls-server-name`). Every
transport that carries a profile carries the field, and so does the CLI:

```bash
platformctl device profile update <profile-id> --tls-server-name compute.example.internal
```

An update that omits the name keeps the stored one (§3.3), so an edit
cannot silently disarm the collector. Clearing it is a deliberate act,
spelled per transport:

| Transport | Clear | Keep |
|-----------|-------|------|
| REST `PUT /device/profiles/{id}`, MCP `profile_update_by_id` | `"tls_server_name": ""` | omit the field, or send `null` |
| pb `UpdateProfileRequest` (gRPC, Unix, QUIC) | `clear_tls_server_name: true` | leave the flag unset; an empty `profile.tls_server_name` keeps the name, because proto3 cannot tell unset from empty |
| CLI | `platformctl device profile update <id> --clear-tls-server-name` | omit both flags |

A pb request that sets `clear_tls_server_name` together with a non-empty
`profile.tls_server_name` is `InvalidArgument`
(`device.ErrTLSServerNameClearConflict`), and the CLI rejects
`--clear-tls-server-name` with `--tls-server-name`. The service learns about
the clear through the `device.ClearTLSServerName` option on
`ProfileService.Update`; the entity alone cannot say it.

### 3.3 Partial versus full update

**`PUT /api/v1/platform/devices/{id}` is a partial merge, and the merge happens in the
service, not the handler.** The handler builds its entity from the request
alone, so a field the caller omits arrives zero; `device.Service.Update` then
restores it from the stored record, on every transport.

Two consequences worth knowing before writing a client:

- **Omitting a field does not clear it.** Lifecycle state (`State` with its
  reason, `PriorState`, `PriorZone`), `Hostname`, the BMC enrollment, the
  switch port (`SwitchName`, `SwitchPort`, `NetworkPortID`) and the identity/enrollment set
  (`TenantID`, `EKCert`, `AttestPub`,
  `AttestCert`, `SigningPub`, `EventLog`, `HashAlgoId`, `Model`, `Serial`,
  `LastHeartbeatAddr`, `PriorPortClass`, `IDevIDCert`) are restored, so
  a partial `PUT` cannot erase a device's TPM identity.
- **`NetworkPortID` cannot be changed through this route.** A `PUT` that names a
  port other than the stored one is `400` (`ErrNetworkPortNotAssignable`) and
  changes nothing; only activation records a port.
- **The handler passes on only the ID and the request's fields.** The device
  service merges them into the record as it is at the time of the update, so a
  port or a lifecycle state recorded since the handler's read stays.
- **The identity of a device with a recorded port cannot be replaced**: another
  serial, certificate or attestation key is `400` (it wraps
  `ErrNetworkPortNotAssignable`) and changes nothing (§2).
- **`TenantID` cannot be set through this route at all.** `device.Request` has
  no tenant field, so a device's tenant binding is not editable over REST; it
  is established at enrollment.

`UpdateProfile` (gRPC, Unix, QUIC, REST `PUT /device/profiles/{id}`) is a
**full replace**, except for the fields
`ProfileService.Update` restores from the stored record when the incoming
entity carries none: the read-only `pcr_baseline` (§3.6), the assignment
state, `tls_server_name` ("Device heartbeat" above), `dice_device_id`,
`device_class`, `golden_fw_hash`, and the tenant, BMC and workload PCR, which
the REST request type does not carry. Only the explicit clear blanks
`tls_server_name`. Every other field is replaced.
`profile_update_by_id` (MCP), the daemon listener's plural
`PUT /platform/devices/profiles/{id}` and `platformctl device profile update` are
**partial merges**: they fetch the profile and apply only the supplied fields.
A client that switches transports and keeps the same payload gets different
semantics.

### 3.4 uint64 ids on the wire

MCP profile and template results emit `id` as a **decimal string**, not a JSON
number — `formatUint64ID` — because JSON numbers lose precision past 2^53. MCP
device results emit `id` as a JSON number. The CLI emits strings
in `--output json`. Numbers are decoded with `json.Number` on the way
back so nothing round-trips through `float64`.

### 3.5 Profile networks: one open-keyed map plus three selectors

`ProfileFullResponse` — every item of `GET /device/profiles`, the body of
`GET /device/profiles/{id}`, and the create/update replies — carries a
profile's networks as:

```json
{
  "networks": {
    "provisioning": { "vlan": 998, "dhcp": true },
    "admitted":     { "vlan": 406, "static_ip": "203.0.113.50" },
    "lab":          { "vlan": 409 }
  },
  "enrollment_network": "provisioning",
  "post_enrollment_network": "lab",
  "failure_network": "quarantine"
}
```

- **`networks` is open-keyed.** `provisioning`, `admitted` and `quarantine` are
  the keys the selectors fall back to when unset (`entities.Default*Network`),
  not an enumeration; `lab` above (an owner-defined zone) is as valid as any of
  them. One name is refused: `trusted`, as a key of `networks`, a selector, the
  profile's `zone` or a network's `zone`, fails with `ErrRetiredNetworkKey`. Use
  `admitted`.
- **The three selectors are strings naming a key**, and each is `omitempty`.
  Absent on the wire means the default applies — it never means "no network".
  Resolve before reading (the JavaScript SDK's `networkPhaseSelectors`).
- **No `provisioning_network` / `production_network` / `quarantine_network`
  field exists on this surface** in either case convention; a body that sends
  one has it ignored.
- **The template route honours the same override fields as the CRUD route.**
  `POST /device/templates/{id}/create-profile` takes `overrides` as a full
  `ProfileRequest` and maps it through the one mapper both routes share
  (`pkg/webservice/v1/device/profile_mapping.go`); its `201` — and the
  `find-config`, `assign` and `unassign` replies from the same handler — is the
  full shape above. Like the CRUD route, it mints the profile `id` server-side
  when `overrides` names none. The template merge (`pkg/device`
  `ToProfileWithConfigOverrides`) then applies `name`, `model`, `role`, `zone`,
  `networks` (a template carries none), the three selectors,
  `platformd_config`, `match_rules` (the whole rule set), `ek_serial`,
  `ek_cert`, `ek_first_use`, `mac_address`, `dice_device_id`, `device_class`,
  `golden_fw_hash` and `config`. A valid `ek_cert` prestages the device's EK
  certificate on the new profile; one that does not parse is a `400` and
  nothing is stored. An override `config` **replaces** the
  template's config whole. It does **not** apply `event_log`,
  `tls_server_name`, `assigned` or `assigned_at` from overrides; set the
  assignment with `POST /device/profiles/{id}/assign`.

---

### 3.6 The profile's PCR baseline is read-only

Every read of a profile returns `pcr_baseline` when one is recorded, and no
write accepts it. The baseline is written by the verifier on the first fully
verified quote or by a signed manifest, never by a caller:

- **REST** (`ProfileFullResponse`): `values` (hex digest per PCR, keyed by the
  register index as a string), `source` (`signed` | `tofu`), `recorded_at`, and
  `recorded_from_device_id` (a JSON string, §1a; present only for a TOFU
  baseline). The request type has no such field, so a body that names
  `pcr_baseline` has it ignored.
- **gRPC / Unix / QUIC** (`DeviceProfile.pcr_baseline`, message
  `PCRBaseline`: `map<uint32, bytes> values`, `source`,
  `google.protobuf.Timestamp recorded_at`, `uint64 recorded_from_device_id`):
  `GetProfile`/`ListProfiles` populate it; `CreateProfile`/`UpdateProfile`
  ignore it — the pb→entity conversions in `pkg/api/daemon` and
  `pkg/api/grpc` never map it, pinned by tests that fail if they do.
- **MCP**: the result of every `profile_*` tool is the domain JSON and so
  carries `pcr_baseline`; the `profile_create` / `profile_update_by_id`
  argument decode has no such field, so an argument naming it is dropped.
- **CLI**: `platformctl device profile create|update` print it (`PCR
  Baseline` in the table; a `pcr_baseline` object in `--output json`) and
  have no flag to set it.

An update replaces the stored profile, except for the fields that
`ProfileService.Update` restores from the stored record when the incoming entity
carries none: the PCR baseline, `assigned` / `assigned_at` (only unassign clears
them), `tls_server_name` (unless the update carries the explicit clear),
`dice_device_id`, `device_class`, `golden_fw_hash`, `tenant_id`, `bmc` and the
workload PCR. This is the same way
`device.Service.Update` restores a device's enrollment material (§3.3). A `PUT`
that edits a profile's name or networks cannot erase the baseline the verifier
captured, and a pb `UpdateProfile` that supplies a different baseline does not
replace the recorded one.

### 3.7 QUIC opcodes, sub-opcodes and messages

The listener is UDP `9444`, TLS 1.3, ALPN `platform-quic`. Request and response
payloads are the `platform.v1` messages named below in the build's payload codec
(MessagePack by default, keyed by the Go field names). The constants are in
`sdk/go/wire/quicwire`.

| Opcode | Constant | Request → response |
|---|---|---|
| `0x30` | `OpDeviceRegister` | `CreateDeviceRequest` → `CreateDeviceResponse` |
| `0x31` | `OpDeviceUnregister` | `DeleteDeviceRequest` → `DeleteDeviceResponse` |
| `0x32` | `OpDeviceGet` | `GetDeviceRequest` (`Id`) → `GetDeviceResponse`, or `FindDeviceBySerialRequest` (`Serial`) → `FindDeviceBySerialResponse` |
| `0x33` | `OpDeviceList` | `ListDevicesRequest` → `ListDevicesResponse`; the count is `pagination.total_items` |
| `0x34` | `OpDeviceUpdate` | `UpdateDeviceRequest` → `UpdateDeviceResponse` |
| `0x35` | `OpDeviceGetProfile` | `GetProfileRequest` → `GetProfileResponse` |
| `0x36` | `OpDeviceSetProfile` | `UpdateProfileRequest` → `UpdateProfileResponse` |
| `0x37` | `OpDeviceListProfiles` | `ListProfilesRequest` → `ListProfilesResponse`; the count is `pagination.total_items` |
| `0x38` | `OpDeviceCreateProfile` | `CreateProfileRequest` → `CreateProfileResponse` |
| `0x39` | `OpDeviceDeleteProfile` | `DeleteProfileRequest` → `DeleteProfileResponse` |
| `0x3A` | `OpDeviceAttest` | `AttestDeviceRequest` → `AttestDeviceResponse` |
| `0x3B` | `OpDeviceActivate` | `ActivateDeviceRequest` → `ActivateDeviceResponse` |
| `0x3D` | `OpDeviceGetState` | `{Id}` → `DeviceStateResponse` `{Id, Serial, Model, State}`, a daemon type with no proto message |

The remaining operations travel under `OpProvisioningCategory` (`0xCF`):
`payload[0]` is the sub-opcode and the rest is the request message.
`handleDeviceProfileCategorySub` (`pkg/api/daemon/quic_device_handlers.go`)
routes `0x20`–`0x2E`; the EAB, PXE and config-delivery sub-opcodes share the
category.

| Sub-opcode | Constant | Request → response |
|---|---|---|
| `0x20` | `DeviceProfileSubAssign` | `AssignProfileToDeviceRequest` → `AssignProfileToDeviceResponse` |
| `0x21` | `DeviceProfileSubUnassign` | `UnassignProfileFromDeviceRequest` → `UnassignProfileFromDeviceResponse` |
| `0x22` | `DeviceSubRecordAttestCert` | `RecordAttestationCertificateRequest` → `RecordAttestationCertificateResponse` (§4.5) |
| `0x23` | `DeviceSubBootCertificate` | `BootCertificateRequest` → `BootCertificateResponse` (§4.6) |
| `0x24` | `DeviceSubBootDelivery` | `BootDeliveryRequest` → `BootDeliveryResponse` (§4.6) |
| `0x25` | `DeviceSubDisable` | `DisableDeviceRequest` → `DeviceLifecycleResponse` (§4.7) |
| `0x26` | `DeviceSubEnable` | `EnableDeviceRequest` → `DeviceLifecycleResponse` (§4.7) |
| `0x27` | `DeviceSubTemplateCreate` | `DeviceTemplateCreateRequest` → `DeviceTemplateCreateResponse` (§4) |
| `0x28` | `DeviceSubProfileFromTemplate` | `CreateProfileFromTemplateRequest` → `CreateProfileResponse` (§4) |
| `0x29` | `DeviceSubFindMatchingProfile` | `FindMatchingProfileRequest` → `FindMatchingProfileResponse` |
| `0x2A` | `DeviceSubTemplateGet` | `DeviceTemplateGetRequest` → `DeviceTemplateGetResponse` |
| `0x2B` | `DeviceSubTemplateList` | `DeviceTemplateListRequest` → `DeviceTemplateListResponse` |
| `0x2C` | `DeviceSubTemplateUpdate` | `DeviceTemplateUpdateRequest` → `DeviceTemplateUpdateResponse` |
| `0x2D` | `DeviceSubTemplateDelete` | `DeviceTemplateDeleteRequest` → `DeviceTemplateDeleteResponse` |
| `0x2E` | `DeviceSubFindConfigForDevice` | `FindConfigForDeviceRequest` → `FindConfigForDeviceResponse` |

`AssignProfileToDeviceRequest` binds the profile to a device identity
(`device_id`, `ek_serial` or `mac_address`) and may prestage the device's
PEM-encoded EK certificate in `ek_cert`, from a hardware or a virtual TPM.
Unassign clears the EK serial, MAC address, prestaged EK certificate, DICE
device id and assignment state. The Go SDK's QUIC transport applies this framing itself.
`pkg/api/daemon/quic_device_wire_compat_test.go` pins the round trip of the
device messages between the SDK and the daemon.

## 4. Device templates

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded |
|---|---|---|---|---|---|
| Create template | `POST /api/v1/device/templates` (the plural `POST` is the seeder's, §4.1) → `201` envelope, `payload.id` string | `CreateTemplate` | `OpProvisioningCategory` (`0xCF`) sub-op `DeviceSubTemplateCreate` (`0x27`) | `device_template_create` | ✅ |
| Get template | `GET /api/v1/device/templates/{id}` | `GetTemplate` — unknown id `NotFound` | `OpProvisioningCategory` (`0xCF`) sub-op `DeviceSubTemplateGet` (`0x2A`) | `device_template_get` | ✅ |
| Update template | `PUT /api/v1/device/templates/{id}` | `UpdateTemplate` — replaces the stored template; a zero id `InvalidArgument`, unknown id `NotFound` | `OpProvisioningCategory` (`0xCF`) sub-op `DeviceSubTemplateUpdate` (`0x2C`) | `device_template_update` | ✅ |
| Delete template | `DELETE /api/v1/device/templates/{id}` → `204` | `DeleteTemplate` — unknown id `NotFound` | `OpProvisioningCategory` (`0xCF`) sub-op `DeviceSubTemplateDelete` (`0x2D`) | `device_template_delete` | ✅ |
| List templates | `GET /api/v1/device/templates?page=&page_size=` | `ListTemplates` — paged by `pagination` | `OpProvisioningCategory` (`0xCF`) sub-op `DeviceSubTemplateList` (`0x2B`) | `device_template_list` | ✅ |
| Find template by name | `GET /api/v1/device/templates/name/{name}` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| Create profile from template | `POST /api/v1/device/templates/{id}/create-profile`; the seeder's own `POST /api/v1/platform/devices/templates/{id}/create-profile` → `201` envelope, `payload.id` string (§4.3) | `CreateProfileFromTemplate` — unset override fields (an unspecified role included) keep the template's value; unknown template `NotFound`, a daemon without a template or profile service `Unavailable` | `OpProvisioningCategory` (`0xCF`) sub-op `DeviceSubProfileFromTemplate` (`0x28`) | `profile_create_from_template` | ✅ |

**Every transport reaches the same code.** The gRPC and Unix template methods
(`pkg/api/daemon/device_grpc_template.go`) store through the template service
the REST handlers use, and QUIC, MCP and embedded call those methods rather than
a copy of them. REST and gRPC build a profile through the one
`device.CreateProfileFromTemplate` (`pkg/device/template_service.go`). A zero
template id on create is assigned by the server. Update replaces the stored
template, so a field left unset is cleared. Finding a template by name is
REST-only.

**A template belongs to one tenant.** The template RPCs, sub-opcodes, tools and
`/api/v1/device/templates` routes are held to the tenant of the caller:

- Create records the caller's tenant on the template. A create or an update
  whose `tenant_id` names another tenant is refused with `PermissionDenied`
  (REST `403`); an empty `tenant_id` means the caller's own.
- Get, update, delete, find by name and create-profile answer another tenant's
  template as an unknown id: `NotFound`, with the same text.
- List returns the caller's templates only, and its total counts only those. A
  record of another tenant that does not decode does not fail it.
- A template id is the tenant's own: two tenants can each have a template with
  the same id, and each sees its own.
- A store that does not answer is `Internal` (REST `500`), never an unknown id.
- The administrator of the system tenant is a caller like any other: it has no
  right in another tenant's templates.
- The local operator (the Unix socket's caller, as root or as the daemon's own
  user) acts in the system tenant. Where no system tenant is configured the
  operator is refused with `PermissionDenied`.
- A template stored without a tenant belongs to the system tenant. Where none
  is configured it belongs to nobody and is answered as an unknown id.

A profile built from a template is stored in the caller's tenant. An
`overrides.id` that another tenant's profile has is refused with
`AlreadyExists` (REST `409`, `ErrProfileIDTaken`) and that profile stays as it
is; the id of one of the caller's own profiles replaces that profile.
`tenantTemplateService` (`pkg/webservice/v1/device/template_handlers.go`) holds
this rule for all of them, and for the seeder's two plural routes (§4.1).

**The singular profile routes are held to the same tenant.** On
`/api/v1/device/profiles` of the webservice and of the daemon's REST listener,
get, update, delete, assign and unassign answer another tenant's profile as an
unknown id (`404`). List, count and the find and match routes read the caller's
profiles only.

**A template reply holds no BMC password.** gRPC, Unix, QUIC and MCP leave
`password` out of the template's `bmc`, and a REST reply has no `bmc` at all. An
update with a `bmc` that names the stored `address` and `username` and no
password keeps the stored password; with another address or username the
template has the password the update gives, or none. A REST `PUT` and
`device_template_update` have no `bmc` field, and because an update replaces the
template they clear its stored BMC settings.

`TestDeviceTemplates_EveryVerbIsHeldToTheTenant`
(`pkg/api/daemon/device_template_tenant_test.go`) drives each verb on gRPC,
Unix, QUIC, MCP and REST.

The Go SDK methods are `device.Client.CreateTemplate`, `GetTemplate`,
`ListTemplates`, `UpdateTemplate`, `DeleteTemplate` and
`CreateProfileFromTemplate`. The messages carry the `DeviceTemplate…` prefix
(`DeviceTemplate`, `DeviceTemplateCreateRequest`,
`DeviceTemplateCreateResponse`), so they cannot collide with `vtpm.proto`'s
`CreateTemplateRequest`. A vTPM template (`VTPMService.CreateTemplate`, the
`vtpm_*` tools) is a different object.

**Wire shapes.**

- **QUIC**: `payload[0]` is the sub-opcode; the rest is the operation's
  `DeviceTemplate…Request` or `CreateProfileFromTemplateRequest` in the
  build's payload codec (`quicwire.EncodePayload`); the reply is the matching
  response message. The sub-opcodes `0x27`, `0x28` and
  `0x2A`–`0x2D` share the §3.7 sub-range and dispatcher.
- **MCP**: `device_template_create` takes `tenant_id`, `name` (required),
  `description`, `role` (the §4.2 string), `config` (YAML **text**) and
  `match_rules`; `profile_create_from_template` takes `template_id` (required)
  and `overrides`, using the `profile_create` argument names. Both return the
  domain JSON with `id` as a string; a template's `config` comes back as text.
  `device_template_get` and `device_template_delete` take `id` (a string or a
  number); `device_template_update` takes `id` plus the create arguments, with
  `name` required; `device_template_list` takes `page` and `page_size`
  (defaults 1 and 50) and returns `{templates, total, page, page_size}`.
- **REST**: `config` is bytes, so it is **base64** in both directions. The
  `create-profile` body is `{"overrides": ProfileRequest}` with the template id
  in the path only. A body that does not decode is a **`400`**
  (`ErrInvalidRequestBody`) and nothing is stored; an empty body means "no
  overrides". `GET /device/templates` pages by the `page` and `page_size`
  query parameters and returns `{"templates": [...], "pagination": {page,
  page_size, total, total_pages, has_more}}`; the SDK sends a zero page or size
  as absent so the server's defaults apply.

**Fields the REST and MCP SDK paths refuse.** The Go SDK translates the pb
messages into the domain JSON those two transports take. Three pb fields have
no place in that shape, and the SDK refuses them before anything is sent
(`provision.ErrFieldNotSupported`; MCP reports it as
`mcp.ErrFieldNotSupported`, REST as `InvalidArgument`) rather than dropping
them with a `2xx`:

| Field | Why |
|---|---|
| template `bmc` | the REST and MCP template shapes carry no BMC block |
| `overrides.tenant_id` | the profile takes the template's tenant |
| `overrides.networks`, `overrides.platformd_config` | not part of the MCP override arguments; refused on both paths so they agree |

gRPC, Unix, QUIC and embedded carry the pb message directly and are not
limited this way.

**The template routes always have a handler.** `router.NewDeviceRouter`
(`pkg/webservice/v1/router/device.go`) requires the device CRUD handler and the
template handler, and returns `ErrDeviceHandlerRequired{Handler}` when either is
nil, because `RegisterRoutes` mounts the device, profile and template
routes, and `find-config` / `assign` / `unassign`, with no nil check. The
remaining handlers are optional, and each one gates a whole capability: the mTLS
device handler, config delivery, and the attestation verifier. If `deviceRoutes`
(`pkg/webservice/v1/router.go`) gets the constructor error, it logs at Error
and registers no device routes at all. It does not serve a broken half.
`TestNewDeviceRouter_RequiresTheHandlersRegisterRoutesDereferences` and
`TestRegisterRoutes_MountsTheTemplateRoutes` pin both halves of this.

### 4.1 `POST /api/v1/platform/devices/templates` belongs to the bootstrap seeder

Two routers register device-template routes on the same `mux.Router`:
`registerProfileCRUD` (`pkg/webservice/v1/router/device.go`) and the
bootstrap-seeder router (`pkg/webservice/v1/rest/device/router.go`). The two
create bodies differ: the seeder sends `{"role", "template"}`.

**Ownership is by route, not by inspecting the body.** The plural
`POST` is registered only by the seeder router →
`DeviceTemplateHandlers.HandleUploadTemplate`, whose contract is
[`docs/bootstrap/api.md`](../bootstrap/api.md) §6. The CRUD create
(`TemplateCRUDHandler.CreateTemplate`, flat or `{template: {...}}` envelope)
is singular `POST /api/v1/device/templates` only; the JS SDK's
`createTemplate` posts there. Every other template operation is singular
only (§3.1). One handler per route — a request is never
interpreted by guessing its shape; `pkg/webservice/v1/router/device_templates_test.go`
pins which handler answers the plural `POST`.

**An administrator calls it.** The webservice serves the seeder's two plural
`POST` routes behind the same administrator gate as the singular ones: without a
credential the answer is `401`, without the administrator role `403`. The
daemon's REST listener serves the same two routes and asks for scope
`device:write`, as it does on the singular ones. On both listeners they act in
the caller's tenant only (§4): an upload stores or replaces the caller's own
template of that role, and create-profile answers another tenant's template with
`404` and a hostname whose profile id another tenant's profile has with `409`.

The seeder's other two routes do not collide either. `GET /api/v1/platform/devices/config`
is unique to it and is not on this router at all: only the provisioning
listener mounts it (§5). Its
`POST /api/v1/platform/devices/templates/{id}/create-profile` sits beside the singular
CRUD `create-profile` under the other prefix, with a different body (§4.3).

### 4.2 Role vocabulary

`role` on templates and profiles is `entities.DeviceRole`. The canonical values
are `control-plane`, `gateway`, `worker`, `server`, `client`, `workstation`,
`edge`, `iot`, `load-balancer` and `unknown`; `loadbalancer` is accepted as an
alias of `load-balancer`, and matching is case-insensitive. The first three are
the bootstrap configuration's node roles
([`docs/bootstrap/engineering.md`](../bootstrap/engineering.md)) and
round-trip verbatim. Every REST create/update path resolves the string through
`entities.ParseDeviceRole`: an omitted `role` is `unknown`; any other string
outside the vocabulary is a **`400`** carrying `device: unknown role "<value>"`
(`entities.ErrUnknownDeviceRole`) and nothing is stored. The platform.v1
`DeviceRole` enum carries every canonical value, and
`pkg/api/grpc.EntityRoleToProto` / `ProtoRoleToEntity` is the one mapping the
gRPC and Unix services use, so a role written over REST reads back identically
over every transport. `platformctl device profile create --role` and
`platformctl device profile update --role` accept the same list.

The JavaScript SDK's `DeviceRole` (`sdk/javascript/src/types/device.ts`) is
exactly these ten REST strings, with no index signature.

### 4.3 `create-profile` request and response (seeder shape)

`POST /api/v1/platform/devices/templates/{id}/create-profile` takes
`{"mac", "hostname", "role", "config", "ek_cert", "overrides"}`. `overrides`
is deep-merged onto the template config; `config`, when present, is the
caller's fully merged configuration and is stored on the profile verbatim,
winning over the template-derived config (a non-object, including `null`, is
a `400`); `ek_cert` is **refused** with `400`, because a repeated seeding
writes the profile again and would replace the EK an administrator assigned: EK
binding belongs to `POST /api/v1/device/profiles/{id}/assign`. The route takes
an administrator and stays in the caller's tenant (§4.1). It answers `201` with the
created profile in the standard `{code, success, payload}` envelope. The
payload is the subset of the `GET /api/v1/device/profiles` item shape the
seeder consumes — `id` (**JSON string**, deterministic from the hostname),
`name`, `role`, `mac_address`, `match_rules` and `assigned` — with identical
field names and encoding, so a client that lists profiles parses this payload
unchanged. An empty body is a contract violation: the bootstrap seeder reads
`payload.id` (`pkg/bootstrap`, `parseProfileIDFromResponse`), and
`TestSeederContract_*` pins the real handler to the real client. Request and
example response: [`docs/bootstrap/api.md`](../bootstrap/api.md) §6.

---

### 4.4 Device attestation is the VERIFIER half only

`POST /api/v1/platform/devices/{id}/attest` verifies TPM quote evidence **the caller
supplies**. It does not ask a device for a fresh quote; that is the attestation
collector's work (`pkg/attestation/reporting/collector.go`,
[attestation/user.md](../attestation/user.md)). Do not read this
route as "attest this device now" — it answers "does this evidence attest
this device".

**One verifier behind all transports.** REST, gRPC, Unix, QUIC and MCP
all reach `DeviceQuoteVerifier` in `pkg/api/daemon`. REST delegates to the
in-process `DeviceService` gRPC implementation through the handler registry;
QUIC's `OpDeviceAttest` dispatches to the same `DeviceGRPCService`; MCP's
`device_attest` tool uses the verifier over the same services. No transport
accepts identity material in an attest request (§2.1).

**A failed verification is a `200` with a negative verdict, not an error.**
The caller asked whether the device attests; "no" is a successful answer.
Error statuses are reserved for requests that could not be evaluated at all —
unusable evidence, an unknown device, a missing dependency, a profile store
that could not answer (`ErrDeviceProfileLookupFailed`; distinct from no
profile, which is an absence verdict), or a verification abandoned by a
cancelled or expired request (`ErrAttestationFailed`, which wraps the context
error so `errors.Is(err, context.Canceled)` still matches).

Request body — `evidence` is the JSON-encoded `DeviceQuoteEvidence`
(base64 in JSON), identical on every transport so the wire contract does not
fork. `pcrs` are the values the device **read** for the quoted selection; the
verifier proves they hash to the digest the TPM signed and only then treats
them as evidence. The attester never supplies the expected state:

```json
{"evidence": "<base64 of {\"quote\":…,\"signature\":…,\"nonce\":…,\"pcrs\":{\"0\":…,\"7\":…}}>", "challenge_id": "<challenge_id of the issued challenge>"}
```

The required `challenge_id` names a challenge the server issued for this device
(`POST /api/v1/platform/devices/{id}/attest/challenge`, `IssueAttestationChallenge`,
`device_attest_challenge`). The nonce is 32 bytes and expires after five
minutes. A request without `challenge_id` is refused with `InvalidArgument`
(400) on every transport, before its evidence is evaluated, and changes
nothing. A challenge is consumed on the first attempt, whether or not the
quote verifies:

| Cause | gRPC code | REST |
|---|---|---|
| No `challenge_id` in the request | `InvalidArgument` | 400 |
| Unknown, used or expired challenge, a challenge issued for another device, or a nonce that is not the challenge's | `FailedPrecondition` | 409 |
| A challenge issued for another tenant | `PermissionDenied` | 403 |

The Go SDK always needs a challenge. `AttestDeviceWithChallenge` with an empty
challenge id returns `ErrAttestChallengeIDRequired` and sends nothing.
`AttestDevice` takes no challenge id, so it always returns that error.

The checks, in order, and what each one means:

| check | passes when | fails as |
|---|---|---|
| `ak_certificate_verified` | the device's **enrolled `attest_cert`** chains to the platform CA and carries `tcg-cap-verifiedTPMRestricted` (2.23.133.11.1.3), the MUST of TPM 2.0 Keys for Device Identity and Attestation 1.1 §8.2 | no certificate / no CA → *absence*; wrong CA or attribute missing → *cryptographic* |
| `signature_valid` | the certified key signed the quote | cryptographic |
| `nonce_valid` | the quote's `extraData` is the caller's nonce; on the attestation reporting path, where the collector binds the quote to its TLS connection, it is `QualifyingData(nonce, binding)` instead ([attestation engineering §3, invariant 10](../attestation/engineering.md#3-invariants)) | cryptographic |
| `pcrs_valid` | the reported values hash to the signed digest **and** equal the PCR baseline on the device's profile | digest mismatch or baseline mismatch → cryptographic; no matching profile → absence |

A bare `attest_pub` is **not** a trust anchor: without the certificate the
Restricted attribute cannot be checked, so a device enrolled before
certificates were recorded is denied service (`verified:false`,
`ak_certificate_verified:false`) — never quarantined.

**Where `attest_cert` comes from.** The go-xkms ACME finalize for a
TCG-CSR-IDEVID order issues the IAK certificate in the same call that issues
the IDevID (`SignTCGCSRIDevID`, profile `tcg-iak`) and hands it to every
order-finalize hook as `TCGData.IAKCertificateDER`. The platform's device
registration hook (`pkg/webservice/v1/registry.go`,
`NewDeviceRegistrationHook`) PEM-encodes that DER into `Device.AttestCert`
beside the hex `AttestPub`, on first enrollment and on re-enrollment; a
finalize that carries no IAK certificate leaves a previously recorded one in
place and never fabricates one. The `tcg-iak` profile of the go-xkms release
that `go.mod` pins stamps `tcg-cap-verifiedTPMRestricted`. Recording and
verifying are separate facts: a recorded certificate without the attribute is
denied (cryptographic class, attribute missing).

**PCR baseline.** The expected state lives on the `DeviceProfile`
(`pcr_baseline`: `values`, `source`, `recorded_at`, `recorded_from_device_id`),
never in the request. A profile with no baseline captures one from the
**first fully verified quote** — trust on first use, `source: "tofu"`, logged as
a `pcr_baseline_captured` attestation event because every later device on that
profile is measured against it. A forged, replayed or digest-inconsistent quote
never seeds a baseline. A `signed` baseline (from a signed manifest) is compared
the same way; `pcr_baseline_source` and `pcr_baseline_recorded_at` in the
response tell the operator which kind and how old.

**Verdict classes.** Every result is handed to the attestation service as a
`verdict.DeviceVerdict` and logged (`device_quote_verified` /
`device_quote_rejected`). A **cryptographic** failure — bad signature, wrong
nonce, PCR mismatch, untrusted or unrestricted certificate — is evidence of a
compromised or impersonated device: it is denied service **and** reported to
the quarantine observers (SDN quarantine zone). An **absence of
evidence** — no certificate, no CA, no profile — is denied service but never
quarantined: absence of evidence is not evidence of compromise.

The response reports each check separately, so a client can say **which** check
failed rather than only that one did:

```json
{"device_id": "42", "serial": "SN-42", "verified": false,
 "ak_certificate_verified": true,
 "signature_valid": false, "nonce_valid": true, "pcrs_valid": false,
 "pcr_baseline_captured": false,
 "attestation_status": "failed", "message": "…", "attested_at": "…"}
```

Empty fields such as `serial`, `message` and `pcr_baseline_source` are left out
of the REST body. `pcr_baseline_recorded_at` is there when a baseline was
compared. The MCP tool returns the verifier's own result: it names the verdict
`status` instead of `attestation_status` and adds `cryptographic_failure`.

**Gating.** The REST route is on the admin gate — it reads a device's
enrolled key and reports a security verdict about that machine, so it is
operator work, not machine-facing. It registers only when a
`DeviceServiceServer` is wired; when it is absent the route does not exist at
all rather than answering 503.

---

<a id="45-recording-the-attestation-certificate-without-re-enrolling-473"></a>
### 4.5 Recording the attestation certificate without re-enrolling

`POST /api/v1/platform/devices/{id}/attest-cert/record` (admin gate) records — or
re-records — the device's attestation (IAK/AK) certificate on its platform
record. It exists for a device whose record has no certificate: such a device has
`attest_cert == ""`, and §4.4's verifier denies its quotes in the *absence*
class until a certificate is recorded.

**The verb fails closed, and there is no override.** The recorded certificate
is the trust anchor every later quote is verified against, so a candidate is
written only if it (a) parses, (b) chains to the platform CA, (c) carries
`tcg-cap-verifiedTPMRestricted` (2.23.133.11.1.3) and (d) certifies the
device's **enrolled attestation public key** (`att_pub`, the TPMT_PUBLIC
recorded at enrollment). (a)–(c) are the checks the quote verifier's
attested-peer primitive applies to the same certificate; the verb runs them
through `pkg/attestation/vm.VerifyAKCertificate`. (d)
exists because a certificate over any other key would fail every quote
signature and quarantine the device. A certificate that chains but lacks the
attribute is refused, because recording it would move the device from
*absence* (denied) to *cryptographic failure* (quarantined) on its next
quote. Nothing is written on refusal unless the caller asks for the clear
below.

Candidates, in order; the first to pass is recorded:

1. the certificate already on the record (re-verified; `changed: false`);
2. the platform CA's certificate store: first the IAK certificate the CA holds
   for the device's model and serial (`device.IAKCertificateReader`, when the CA
   handle offers it), then the certificates under the device's identity names —
   the IDevID CN (`hostname`), the TCG subject `<model>-<serial>`, and
   `iak-<model>-<serial>`;
3. **only with `{"reissue": true}`** — a certificate the CA issues over the
   enrolled attestation public key. This does not involve the device: the
   enrollment already proved the key TPM-resident, and the control plane
   re-checks the recorded public area (restricted, fixedTPM, fixedParent,
   sensitiveDataOrigin, sign, not decrypt) before asking the CA. Whether the
   CA stamps `.3` is the CA's profile; a re-issued certificate without it is
   refused like any other. The CA has still issued and stored it, so the
   recorder **revokes** the refused certificate by serial (RFC 5280 reason
   `superseded`) in the same call; a revocation failure is its own typed
   error (`ErrAttestCertReissuedRevokeFailed`, `INTERNAL`) that names the
   serial and subject to revoke by hand.
   The post-issue check is the gate, which is why re-issuance is opt-in.

The CA stores the IAK certificate it issues at enrollment under
`iak-<model>-<serial>`, apart from the IDevID certificate. A device enrolled
before the CA kept the two apart has no separate IAK record: a lookup by its CN
finds the IDevID, which (d) refuses, so re-enrollment or `reissue` is the path.

**Clearing a refused certificate.** A device that already holds a
non-compliant certificate is
quarantined by every quote, and no candidate can replace it while the CA
cannot issue a compliant one. `{"clear_on_refusal": true}` is the way out:
when every candidate is refused, the recorder clears the certificate on the
record, so the next quote is an *absence* (denied, not quarantined) until a
compliant certificate is recorded. The flag is never on by default, and it
clears only on that outcome: a compliant certificate is recorded as usual, and
a device with no stored certificate, no enrolled attestation key, an
unreachable CA or a failed revocation of a re-issued certificate keeps the
error unchanged. The clear is a compare-and-clear: if the record changed while
the call ran, nothing is written and the call fails with `ABORTED` (REST
`409`, QUIC status `0x06`). The clear itself is audited as its own event,
`device_attest_cert_cleared`, carrying the refusal that caused it, after the
`device_attest_cert_refused` event for the attempt.

Request body is optional: `{"reissue": <bool>, "clear_on_refusal": <bool>}`.
The response mirrors
`RecordAttestationCertificateResponse` with proto field names:

```json
{"device_id":"42","serial":"SN0042","model":"SuperMicro X10","changed":true,
 "source":"reissued","source_detail":"iak-SuperMicro X10-SN0042","reissued":true,
 "subject":"CN=iak-SuperMicro X10-SN0042,O=…","certificate_serial":"…",
 "not_after":"9999-12-31T23:59:59Z","attest_cert":"-----BEGIN CERTIFICATE-----…"}
```

After a clear the response has `"cleared": true`, `"refusal"` names every
refused candidate, `source` and `attest_cert` are empty, and `subject`,
`certificate_serial` and `not_after` describe the certificate that was
removed.

`source` is `device`, `ca` or `reissued`. A refusal is `FAILED_PRECONDITION`
on gRPC/Unix/MCP, QUIC status `0x01`, and `409` on REST, with a message that
names **every** candidate and why it was refused (`ca[node-03]: … does not
carry tcg-cap-verifiedTPMRestricted`). `UNAVAILABLE` means no CA is
configured. Every attempt is audited as an attestation store event —
`device_attest_cert_recorded`, `device_attest_cert_refused` or
`device_attest_cert_cleared` — and never
reaches the quarantine observers: recording is not a verdict; the collector's
next sweep (§4.4, [attestation/user.md](../attestation/user.md)) produces
that.

**One recorder behind all transports**, like the verifier: gRPC and Unix
serve `DeviceService.RecordAttestationCertificate`; QUIC multiplexes it as
sub-opcode `0x22` under `OpProvisioningCategory` (0xCF), the device
sub-range the profile-assignment verbs use; MCP's `device_record_attest_cert`
(`device:write`), REST and the embedded transport delegate to the same
in-process gRPC service; the
Go SDK exposes `device.Client.RecordAttestationCertificate`; the CLI is
`platformctl device attest-cert record <id> [--reissue] [--clear-on-refusal]`.
The JavaScript SDK exposes `DeviceService.recordAttestCert(id, {reissue})` over
the REST route; it does not carry `clear_on_refusal`. No surface has an
override, because none exists here.

<a id="46-diskless-boot-delivery-690"></a>
### 4.6 Diskless boot delivery

A provisioned diskless node keeps its keys in the TPM and nothing else across
a reboot. Each boot, platformd fetches its identity certificates back
(`pkg/app/tpm_diskless_boot.go`; the node side is
[docs/tpm/architecture.md](../tpm/architecture.md) §4d). Two machine-facing
REST routes serve it, through one service (`BootService`,
`pkg/webservice/v1/device/boot_service.go`). The webservice mounts them; the
daemon's REST listener does not:

| Method | Path | Auth | Returns |
|---|---|---|---|
| POST | `/api/v1/device/boot/certificate` | proof of the IDevID key (no client certificate) | `{"identity":"…","idevidChain":"<PEM>"}` — the IDevID chain recorded at enrollment |
| POST | `/api/v1/device/boot` | mTLS (the node's IDevID) | `BootDeliveryResponse`, below |

The certificate route takes no client certificate because the node needs the
chain before it can present it. It authenticates in the body instead,
`{"identity":"<name>","signature":"<base64>"}`: the signature is made with the
TPM-resident IDevID key over SHA-256 of
`go-trusted-platform diskless boot certificate v1 ‖ 0x00 ‖ identity ‖ 0x00 ‖ nonce`,
where the nonce is the same connection channel value the delivery quotes over
(below). It is RSASSA-PSS with a salt as long as the hash, or ASN.1 ECDSA
(`provisioning.SignBootCertificateProof`). The control plane looks the identity
up by serial, then by enrollment hostname, and verifies the signature against
the recorded IDevID leaf. It returns the chain only to the node that holds that
key, on the connection the proof was made for.

The recorded chain is the IDevID leaf first, then the CA certificates of its
issuing chain; the IAK certificate is not in it (it is recorded on its own, as
the attestation certificate). The enrollment hook builds it that way rather than
storing the finalize PEM as delivered: an enroll-01 finalize delivers the IAK,
then the IDevID, then the issuing chain, and a chain led by the IAK would make
every proof above fail against the IAK's key. A finalize chain that does not
parse fails the enrollment instead of being recorded.

An unknown name, a device enrolled before its chain was recorded, and a proof
that does not verify all get the same `403` body,
`device: boot certificate refused`. The route therefore cannot be used to learn
which names are enrolled.

A diskless node's identity is its EK-derived name, `ek-<32 hex>`
([docs/tpm/architecture.md](../tpm/architecture.md) §4d step 5). It enrolls
under that serial and Common Name, and registration refuses either unless it is
the identity of the enrollment's proven EK certificate. The delivery route takes the identity from the
verified client certificate, like the heartbeat, and its body is
`{"evidence":"<base64 vm.QuoteEvidence JSON>"}` — the evidence shape
`POST /api/v1/platform/devices/{id}/attest` takes (§4.4). The control plane serves it
only when all of these hold:

1. the presented leaf is byte-for-byte the recorded IDevID, and it chains to
   the platform CA bundle with the client-auth usage;
2. the quote's nonce is the connection's channel value — the TLS 1.3 exporter
   with label `EXPORTER-go-trusted-platform-diskless-boot`, 32 bytes
   (`provisioning.BootChannelNonce`). There is no nonce endpoint: a quote is
   valid only on the connection that produced it, and a TLS 1.2 connection
   cannot be bound and is refused;
3. the device quote verifier (§4.4) returns a verified verdict for that
   device;
4. the device is not `revoked` or `suspended`. A `quarantined` device may
   boot, because quarantine is enforced on its port and remediation needs it
   up;
5. it is the first delivery on this connection. A second one is refused,
   whatever the first one's outcome, so a retry needs a new connection; and
6. the quote is verified within the delivery window, counted from the TLS
   handshake. The window is `boot-deliver-window` of the webservice
   configuration, 60 seconds by default.

```json
{"serial":"SN0042","idevidChain":"-----BEGIN CERTIFICATE-----…",
 "attestCert":"-----BEGIN CERTIFICATE-----…","caBundle":"-----BEGIN CERTIFICATE-----…",
 "profile":{"serialNumber":"SN0042","admittedNetwork":{"vlan":200,…}},
 "pcrBaselineSource":"tofu","pcrBaselineCaptured":true}
```

`profile` is the §3.2 `ProfileResponse`. `pcrBaselineSource` is `signed` or
`tofu` — what the quote was compared against — and the node logs it: a `tofu`
boot proved freshness and IAK possession, not the expected boot state.

| Status | Cause |
|---|---|
| 400 | no identity, or a body that is not the JSON above |
| 403 | certificate: any request that does not prove the recorded IDevID key, one body for all of them. Delivery: wrong or unchained certificate, a quote nonce that is not this connection's, failed or unevaluable attestation, revoked or suspended device, a second delivery on one connection, or a delivery past its window |
| 404 | delivery: identity unknown, or no profile bound to the device |
| 409 | a connection with no TLS 1.3 exporter to bind to (`ErrBootChannelRequired`, `FailedPrecondition`) |
| 500 | recorded chain unparseable, CA bundle, storage or verifier fault |

#### Transports

Both operations are `DeviceService.BootCertificate` and
`DeviceService.BootDelivery` on every transport. They are not an operator API:
the client is a diskless node's platformd before it has started. Every
transport reaches the same `BootService`, which holds all enforcement — the
proof of possession, the leaf-to-CA and recorded-IDevID check, the channel
binding and the attestation verdict — so a transport only peels off its framing
and maps the typed outcome. No transport can serve a node the others refuse.

| Transport | BootCertificate | BootDelivery |
|---|---|---|
| REST | `POST /api/v1/device/boot/certificate` | `POST /api/v1/device/boot` (mTLS) |
| gRPC | `platform.v1.DeviceService/BootCertificate` | `platform.v1.DeviceService/BootDelivery` |
| QUIC | `OpProvisioningCategory` (0xCF), sub-opcode `0x23` | `OpProvisioningCategory` (0xCF), sub-opcode `0x24` |
| MCP | tool `device_boot_certificate` | tool `device_boot_delivery` |
| Unix socket | gRPC over the socket | gRPC over the socket |

The gRPC messages mirror the REST bodies (`BootCertificateRequest{identity,
signature}`, `BootDeliveryRequest{evidence}`, and the `BootDeliveryResponse`
with its `BootProfile`). gRPC statuses map the REST statuses: `InvalidArgument`
(400), `PermissionDenied` (403), `NotFound` (404), `Unavailable` and `Internal`
(500). QUIC carries the same messages in the codec payload after the sub-opcode
byte, with the matching QUIC status.

**Authentication.** A diskless node holds no token, so these methods are exempt
from the transport's token check: the gRPC interceptor skip list, the QUIC
`AuthMiddleware` sub-opcode skip, and an explicitly open (`""`) MCP tool
permission. The exemption is safe only because the boot service authenticates
every request itself. On gRPC and QUIC the connection's TLS state reaches the
service — the gRPC peer's `TLSInfo`, the QUIC connection state carried in the
request context — and the delivery identity is the verified client
certificate, never a request field.

**Where a transport cannot serve a node.** The channel nonce is a TLS 1.3
exporter, so a transport with no TLS connection has none. The transport
refuses the request itself, with the typed `ErrBootChannelRequired` naming
it, before the boot service runs — an empty nonce never reaches it:

| Transport | Refusal for a connection with no channel |
|---|---|
| REST | `409`, the platform's status for `FailedPrecondition` |
| gRPC, Unix socket | `FailedPrecondition` |
| QUIC | `StatusInvalidRequest` |
| MCP | `-32007` (`FailedPrecondition`): tool error `ErrBootChannelRequired` (Transport `MCP`), from both MCP service providers |

- The Unix socket has no TLS, and an MCP tool call (HTTPS or stdio) passes no
  TLS channel to the boot service; both operations are refused there, by the SDK before anything is sent (below)
  and by the daemon for any other client. A proof made for another
  connection is refused on REST, gRPC and QUIC with `403` /
  `PermissionDenied`, the same as any proof that does not verify.
- The gRPC TCP and QUIC listeners with mutual TLS enabled (`EnableMTLS`)
  verify a client certificate **if one is given** (`tls.VerifyClientCertIfGiven`,
  set by `grpcTCPServerTLS` and `quicServerMTLS` in
  `pkg/api/daemon/client_cert_gate.go`) and require one per request: `BootCertificate` may arrive without one (the
  node has none yet); `BootDelivery` and every other RPC or QUIC opcode are
  refused (`Unauthenticated` / `StatusUnauthorized`) without a verified
  certificate. A certificate that does not chain to the client CA fails the
  handshake. No listener with mutual TLS resumes a session: every connection
  makes a full handshake. On QUIC the handshake and the request authenticator verify
  against one client CA pool, read once when the daemon is constructed.
  Both boot calls therefore share one listener.
- A TLS-terminating proxy or load balancer in front of the control plane breaks
  diskless boot: the channel nonce and the client certificate belong to the
  proxy's connection, not the node's, so the proof fails closed. Pass TLS
  through (layer 4) to the control plane.
- A gRPC or QUIC listener that never requests a client certificate cannot serve
  `BootDelivery`: there is no leaf to verify, so it fails closed.

**Client.** The proof and the evidence are bound to the connection that
carries them, and that connection's exporter exists only once it is open, so
the Go SDK takes a callback rather than proof bytes:

```go
type BootProofFunc func(ctx context.Context, binding []byte) ([]byte, error)

resp, err := client.BootCertificate(ctx, identity, sign)  // sign returns the IDevID proof over binding
resp, err := client.BootDelivery(ctx, quote)              // quote returns vm.QuoteEvidence JSON whose nonce is binding
```

The transport calls the function after it has connected, with that
connection's `provisioning.BootChannelNonce`, and sends the request on the
same connection ([architecture.md §4.5](architecture.md#45-diskless-boot-a-proof-is-made-on-the-connection-that-carries-it)).
Every failure is the typed `ErrBootCertificateFailed` /
`ErrBootDeliveryFailed` wrapping its cause: the control plane's status, the
callback's own error, `ErrBootProofMissing` for a nil callback, or — on a
transport with no TLS connection (Unix, MCP, embedded) —
`*transport.ErrChannelBindingUnavailable{Transport, Reason}`, returned
without calling the function or sending anything. The CLI is
`platformctl device boot certificate --identity <name> --key <PEM>` and
`platformctl device boot delivery --quote-command <program>`
([cli.md §2.8](cli.md#28-device-boot-certificate-and-device-boot-delivery)).

<a id="47-operator-disable-and-enable-250"></a>
### 4.7 Operator Disable and Enable

`POST /api/v1/platform/devices/{id}/disable` and `POST /api/v1/platform/devices/{id}/enable`
(admin gate) are the operator's lifecycle transitions. They are dedicated
verbs, not a `PUT` of the `state` field: each programs the device's switch port
through the SDN policy engine **before** it records the state, so a recorded
state is always an enforced one
([architecture.md §4.6](architecture.md#46-operator-disable-and-enable)).

- **Disable** blocks the port and records `suspended` with
  `state_reason` `operator: <reason>` (`operator: disabled` without one).
  Request body is optional: `{"reason": "<text>"}`, at most 256 bytes.
- **Enable** takes no body. It moves a `suspended` device to `quarantined`,
  re-admits its port to the zone carrying lifecycle role `quarantine` and asks
  the attestation collector to quote the device now. Only a passing verdict
  restores the state and placement it had before the disable.

Both answer in the standard envelope with the `DeviceLifecycleResponse`
fields under proto names:

```json
{"device_id":"42","state":"quarantined","previous_state":"suspended",
 "state_reason":"operator: re-enabled; awaiting re-attestation",
 "reattestation_requested":true}
```

`reattestation_requested` is `false` on Disable, and on Enable when no
collector took the request; the device then waits for the next scheduled
attestation cycle.

**The transitions fail closed.** Every refusal leaves the record and the port
as they were:

| Cause | Error | gRPC / Unix / MCP | QUIC | REST |
|---|---|---|---|---|
| The daemon has no SDN policy engine (not SDN-OVS, or no attestation quarantine observer) | `ErrLifecycleUnenforced` | `FAILED_PRECONDITION` | `0x01` | 409 |
| The device has no `network_port_id` | `ErrDeviceNotOnFabric` | `FAILED_PRECONDITION` | `0x01` | 409 |
| Disable from `suspended` or `revoked` | `entities.ErrInvalidTransition` | `FAILED_PRECONDITION` | `0x01` | 409 |
| Enable from anything but `suspended`; no zone with lifecycle role `quarantine`; the engine knows no port for the device | `policy.ErrDeviceNotSuspended`, `ErrNoQuarantineZone`, `ErrUnknownDevicePort` | `FAILED_PRECONDITION` | `0x01` | 409 |
| `reason` longer than 256 bytes; id missing or `0` | `ErrLifecycleReasonTooLong`; `ErrInvalidDeviceID` | `INVALID_ARGUMENT` | `0x09` | 400 |
| Unknown device | — | `NOT_FOUND` | `0x02` | 404 |

**One service behind all transports.** gRPC and Unix serve
`DeviceService.DisableDevice` / `EnableDevice`; QUIC multiplexes them as
sub-opcodes `0x25` / `0x26` under `OpProvisioningCategory` (§3.7); MCP's
`device_disable` / `device_enable` (`device:write`) and REST delegate to the
same in-process gRPC service; the Go SDK exposes `device.Client.Disable` /
`Enable`, the JS SDK `DeviceService.disableDevice` / `enableDevice`,
and the CLI `platformctl device disable <id> [--reason]` /
`device enable <id>` ([cli.md §2.9](cli.md)).

## 5. Adjacent routes on the same router

`pkg/webservice/v1/router/device.go` also registers the config-delivery
provisioning surface. **These belong to a different feature** and are listed
only so an operator reading firewall or proxy rules recognises them:

| Method | Path |
|---|---|
| POST | `/api/v1/provisioning/config` |
| GET | `/api/v1/provisioning/config/nonce` |
| POST | `/api/v1/provisioning/sign` |
| GET | `/api/v1/provisioning/sessions` |
| GET | `/api/v1/provisioning/sessions/{sessionID}` |
| GET | `/api/v1/provisioning/sessions/{sessionID}/poll` |
| POST | `/api/v1/provisioning/sessions/{sessionID}/fulfill` |

A configuration with a `diskless_nbd` object is delivered only to the node's
recorded IDevID over mutual TLS: any other caller of
`/api/v1/provisioning/config` gets 403 (`PermissionDenied` on gRPC). It is never
delivered through a provisioning session.

They are registered **without mTLS**, with the source comment *"These routes
are UNPROTECTED (no mTLS) since devices at boot have no client cert"* — they
authenticate at the application layer via EAB and EK binding instead.

**`GET /api/v1/platform/devices/config` is on no general listener.** The
boot-time config fetch is unauthenticated by design: a candidate asks with
`?mac=` or `?serial=` and gets its profile's config back as YAML. It is mounted
only on a webservice whose `surface` is `provisioning`, and that listener serves
nothing else. Startup refuses that listener unless its `bind-host` is an
address inside the provisioning zone. A full or edge listener answers the same
request with the 404 it gives an unknown route. Only REST carries the route.
`DeviceService.FindConfigForDevice` on gRPC, QUIC, MCP, Unix and embedded is
the `device:read` operator query (REST: `GET /api/v1/device/profiles/find-config`),
not the boot fetch. The trust boundary is in
[architecture.md §4.2](architecture.md); the listener configuration is in
[`docs/web/`](../web/).

---

## 6. The MCP surface

`tools/list` advertises 31 device-related tools, and every one is dispatched and
scope-checked. The endpoint is `https://localhost:9445/mcp`; platformd serves
MCP over HTTPS only.

| Family | Registered by (`pkg/api/mcp`) | Dispatched by |
|---|---|---|
| 14 device tools | `registerDeviceTools` (`tools.go`) | `ToolRegistry.ExecuteTool` |
| 11 profile tools | `registerDeviceToolsV2` (`device_tools.go`) | `deviceProfileToolDispatch` (`device_profile_tools.go`) |
| 6 template tools (§4) | `registerDeviceTemplateTools` (`device_template_tools.go`) | `deviceProfileToolDispatch` |

The template tools are not the `vtpm_*_template_*` tools, which create
vTPM templates. A template tool called on a daemon without the template or
profile service answers a typed JSON-RPC error, as every MCP device tool does.

`AuthorizeTool` denies any tool with no entry in the permission map, and
`TestExecuteTool_EveryAdvertisedToolDispatches` fails when a tool is advertised
without an executor.

**Device tools.** `device_id` is a decimal **string**. A device result is the
stored entity as JSON (`id`, `serial`, `model`, `ek_cert`, `att_pub`,
`attest_cert`, `signing_pub`, `hash_algo`, `state`, …).

| Tool | Arguments (**bold** = required) | Scope |
|---|---|---|
| `device_register` | **`serial`**, `model`, `ek_cert`, `attest_pub`, `attest_cert`, `signing_pub`, `hash_algo_id` (integer; a fraction, text or a number outside uint32 is refused), `network_port_id` (refused when set, §2) | `device:write` |
| `device_get` | **`device_id`** | `device:read` |
| `device_find_by_serial` | **`serial`** | `device:read` |
| `device_list` | `device_type`, `status` (filters) | `device:read` |
| `device_update` | **`device_id`**, `model`, `serial`, `network_port_id` (only the stored one, §3.3); the attestation fields are server-owned (§3.3) and ignored | `device:write` |
| `device_delete` | **`device_id`** | `device:delete` |
| `device_attest` | **`device_id`**, **`evidence`** (base64), **`challenge_id`** (§4.4; optional in the tool schema, the server refuses its absence) | `device:write` |
| `device_attest_challenge` | **`device_id`** → `challenge_id`, `nonce`, `expires_at`, `status` | `device:write` |
| `device_record_attest_cert` | **`device_id`**, `reissue` (default `false`), `clear_on_refusal` (default `false`) (§4.5) | `device:write` |
| `device_provision` | **`device_id`**, **`profile`** (below) | `device:write` |
| `device_disable` | **`device_id`**, `reason` (at most 256 bytes) (§4.7) | `device:write` |
| `device_enable` | **`device_id`** (§4.7) | `device:write` |
| `device_boot_certificate` | **`identity`**, **`signature`** (base64); always refused, no TLS channel (§4.6) | none |
| `device_boot_delivery` | **`evidence`** (base64); always refused, no TLS channel (§4.6) | none |

**`device_provision` is a check.** It confirms that the device exists, that a
profile resolves (a numeric `profile` is a profile id; any other value matches a
profile by the device's own serial and model) and that the profile names an
enrollment or post-enrollment network. It stores nothing and programs no switch
port; use `profile_assign_to_device` to bind a profile.

**Profile tools.** Profile ids come back as decimal strings (§3.4).

| Tool | Arguments (**bold** = required) | Scope |
|---|---|---|
| `profile_create` | **`name`** and the profile fields below | `device:write` |
| `profile_get_by_id` | **`id`** (integer) | `device:read` |
| `profile_list_all` | `page` (default 1), `page_size` (default 50) | `device:read` |
| `profile_update_by_id` | **`id`** (integer) and the profile fields below; an omitted or empty field keeps its stored value | `device:write` |
| `profile_delete_by_id` | **`id`** (integer) | `device:delete` |
| `profile_find_matching` | `mac_address`, `serial`, `model` | `device:read` |
| `profile_find_by_mac` | **`mac_address`** | `device:read` |
| `profile_find_by_serial` | **`serial`** | `device:read` |
| `profile_find_config` | `ek_serial`, `mac_address`; the EK serial is tried first | `device:read` |
| `profile_assign_to_device` | **`profile_id`** (integer), and at least one of `device_id` (integer), `ek_serial`, `mac_address`; `ek_cert` (PEM) optional. An explicit value wins over one derived from the device | `device:write` |
| `profile_unassign_from_device` | **`profile_id`** (integer) | `device:write` |

| Profile field | Value |
|---|---|
| `name`, `model`, `role`, `zone` | strings; `role` is the §4.2 vocabulary |
| `networks` | object keyed by network name (§3.5); each value takes `vlan`, `static_ip`, `gateway`, `dns` (array), `auth_method`, `zone` |
| `enrollment_network`, `post_enrollment_network`, `failure_network` | keys of `networks` (§3.5) |
| `match_rules` | `mac_prefix`, `serial_prefix`, `model` |
| `ek_serial`, `ek_cert`, `mac_address` | device binding; `ek_cert` is PEM |
| `event_log` | base64 |
| `dice_device_id` | hex, 1–64 bytes |
| `device_class` | `avr`, `rp2350`, `esp32-c6`, `nrf54l15` or `stm32h5` |
| `golden_fw_hash` | hex, 32 bytes |
| `config` | object |
| `assigned`, `assigned_at` | boolean, RFC 3339 time |
| `tls_server_name` | string; `""` on update clears it |

**Template tools.** Create, update and `profile_create_from_template` take
`device:write`, get and list `device:read`, delete `device:delete`. The
arguments are in §4, "Wire shapes".

**Resources.** Two read-only resources are registered
(`pkg/api/mcp/resources.go`): `platform://device/list` (every registered device)
and `platform://device/{id}` (one device). There is no profiles resource.

**A tool call.** The result is an MCP `CallToolResult`; the tool's JSON output
is the text of its one `text` block:

```bash
curl --tlsv1.3 --cacert platform-ca.pem -X POST https://localhost:9445/mcp \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call",
       "params":{"name":"device_get","arguments":{"device_id":"1234567890"}}}'
```

A failed call answers the JSON-RPC code for its error class; `message` is the
error text and `data` names the tool:

```json
{"jsonrpc":"2.0","id":1,
 "error":{"code":-32005,"message":"DEVICE_NOT_FOUND: device not found","data":"device_get"}}
```

| Code | Meaning |
|---|---|
| `-32700` | Parse error |
| `-32600` | Invalid request |
| `-32601` | Method not found, or an unknown tool (`unknown tool: <name>`, answered before authorization) |
| `-32602` | Invalid argument |
| `-32001` / `-32002` / `-32003` | Authentication required / invalid token / permission denied |
| `-32004` | Service unavailable |
| `-32005` | Not found |
| `-32006` | Already exists |
| `-32007` | Failed precondition |
| `-32603` | Unclassified failure |

The classification rules are in [`docs/daemon/api.md`](../daemon/api.md) §1.

---

## 7. Authorization

Platform tokens carry an `scp` claim in the `"<resource>:<action>"` form.
Enforcement is per operation: gRPC `RequireScope`, QUIC `AuthorizeRequest`, MCP
`AuthorizeTool`, webservice REST `RequireScope` on every operator route, and the
daemon REST listener's `ScopeGuard`. The gRPC, QUIC and MCP catalogs and their
default-deny behaviour are described in
[`docs/daemon/api.md`](../daemon/api.md) §5.

**`DeviceService` is fully covered by the gRPC scope catalog.** Of its 33 RPCs,
31 are mapped in `pkg/api/grpc/method_permissions.go`, resource `device`; the
two boot RPCs are token-exempt (§4.6):

| Action | RPCs |
|---|---|
| `device:read` | `GetDevice`, `ListDevices`, `CountDevices`, `FindDeviceBySerial`, `GetProfile`, `ListProfiles`, `CountProfiles`, `FindMatchingProfile`, `FindProfileByMACAddress`, `FindProfileBySerial`, `FindConfigForDevice`, `GetTemplate`, `ListTemplates` |
| `device:write` | `CreateDevice`, `UpdateDevice`, `ActivateDevice`, `AssignProfileToDevice`, `UnassignProfileFromDevice`, `CreateProfile`, `CreateProfileFromTemplate`, `CreateTemplate`, `UpdateTemplate`, `UpdateProfile`, `AttestDevice`, `IssueAttestationChallenge`, `RecordAttestationCertificate`, `DisableDevice`, `EnableDevice` |
| `device:delete` | `DeleteDevice`, `DeleteProfile`, `DeleteTemplate` |

The catalog is default-deny, so every `DeviceService` RPC is in it:
`TestGRPCMethodCatalog_CoversEveryRegisteredMethod` fails on any registered RPC
with neither a scope nor a pre-auth entry, and
`TestScopeForMethod_EveryDeviceServiceMethodIsScoped` walks
`DeviceService_ServiceDesc` and keeps `BootCertificate` and `BootDelivery`
unscoped.

**QUIC enforces two catalogs**, both in `pkg/api/quic/opcode_permissions.go`:
`opcodePermissions` for top-level opcodes and `categoryPermissions` for the
sub-opcodes under `OpProvisioningCategory` (`0xCF`, keyed by `payload[0]`).

| Action | Opcodes | `0xCF` sub-opcodes |
|---|---|---|
| `device:read` | `0x32`, `0x33`, `0x35`, `0x37`, `0x3D` | `0x29`, `0x2A`, `0x2B`, `0x2E` |
| `device:write` | `0x30`, `0x34`, `0x36`, `0x38`, `0x3A`, `0x3B` | `0x20`–`0x22`, `0x25`–`0x28`, `0x2C` |
| `device:delete` | `0x31`, `0x39` | `0x2D` |
| none (§4.6) | — | `0x23`, `0x24` |

An operation absent from the catalogs is refused, so a new sub-opcode without an
entry fails closed. `pkg/api/daemon/quic_device_authz_test.go` sends device
writes through the daemon's QUIC handler with a read-only, a write and a missing
token. The other `0xCF` sub-ranges belong to other features: the EAB
sub-opcodes (`0x10`–`0x1A`) take `eab:*` scopes
([`docs/eab/api.md`](../eab/api.md) §5), and config delivery (`0x01`–`0x07`) is
machine bootstrap without a platform token; it authenticates the request itself.

**Attestation is a write.** `AttestDevice` persists: the first fully verified
quote seeds the profile's PCR baseline (§4.4), and a cryptographic failure
quarantines the device. `RecordAttestationCertificate` stores a certificate on
the device. Both require `device:write` on every scoped transport, so a
`device:read` token can look at devices but cannot change their trust state. The
lifecycle operations require `device:write` the same way.

**Every REST operator route takes its gRPC twin's scope, on both listeners.** On
the webservice, `pkg/webservice/v1/router/device.go` wraps each device, profile,
template and provisioning-session route in `RequireScope` on top of the admin
role gate; a token without the scope gets `403` before the handler runs. Under
the legacy JWT handler, which carries no scopes, the role gate alone applies. On
the daemon's REST listener `ScopeGuard` applies the scope of each device route:
`401` without a credential, `403` without the scope.

| Scope | Routes (under `/api/v1`) | gRPC twin |
|---|---|---|
| `device:read` | `GET /platform/devices`, `GET /platform/devices/count`, `GET /platform/devices/serial/{serial}`, `GET /platform/devices/{id}` | `ListDevices`, `CountDevices`, `FindDeviceBySerial`, `GetDevice` |
| `device:read` | `GET /device/profiles`, `GET /device/profiles/count`, `POST /device/profiles/match`, `GET /device/profiles/serial/{serial}`, `GET /device/profiles/mac/{mac}`, `GET /device/profiles/{id}`, `GET /device/profiles/find-config` | `ListProfiles`, `CountProfiles`, `FindMatchingProfile`, `FindProfileBySerial`, `FindProfileByMACAddress`, `GetProfile`, `FindConfigForDevice` |
| `device:read` | `GET /device/templates`, `GET /device/templates/{id}`, `GET /device/templates/name/{name}` | `ListTemplates`, `GetTemplate`; the lookup by name is REST-only |
| `device:write` | `POST /platform/devices`, `PUT /platform/devices/{id}`, `POST /device/activate-json` | `CreateDevice`, `UpdateDevice`, `ActivateDevice` |
| `device:write` | `POST /device/profiles`, `PUT /device/profiles/{id}`, `POST /device/profiles/{id}/assign`, `POST /device/profiles/{id}/unassign` | `CreateProfile`, `UpdateProfile`, `AssignProfileToDevice`, `UnassignProfileFromDevice` |
| `device:write` | `POST /device/templates`, `PUT /device/templates/{id}`, `POST /device/templates/{id}/create-profile` | `CreateTemplate`, `UpdateTemplate`, `CreateProfileFromTemplate` |
| `device:write` | `POST /platform/devices/{id}/attest`, `POST /platform/devices/{id}/attest/challenge`, `POST /platform/devices/{id}/attest-cert/record`, `POST /platform/devices/{id}/disable`, `POST /platform/devices/{id}/enable` | `AttestDevice`, `IssueAttestationChallenge`, `RecordAttestationCertificate`, `DisableDevice`, `EnableDevice` |
| `device:delete` | `DELETE /platform/devices/{id}`, `DELETE /device/profiles/{id}`, `DELETE /device/templates/{id}` | `DeleteDevice`, `DeleteProfile`, `DeleteTemplate` |
| `provisioning:read` | `GET /provisioning/sessions`, `GET /provisioning/sessions/{sessionID}` (webservice only) | `ConfigDeliveryService/ListSessions`, `GetSession` |
| `provisioning:write` | `POST /provisioning/sessions/{sessionID}/fulfill` (webservice only) | `ConfigDeliveryService/FulfillSession` |

The machine-facing routes (`/device/{profile,activate,heartbeat}`,
`/device/boot*`, the EAB provisioning routes and the session poll) are on the
webservice's ungated router and take no scope (§4.6, §5).
`TestDeviceRouter_OperatorRoutes_*` in
`pkg/webservice/v1/router/device_attest_scope_test.go` sends each operator route
its scope, every other device and provisioning scope, and no scope
authorizer at all.

On MCP, all 31 device-related tool names have a permission entry; the two boot
tools are explicitly open (§6).

---

## 8. Status and error mapping

The daemon maps domain errors to gRPC codes in `deviceStatusError`
(`pkg/api/daemon/device_grpc_service.go`); gRPC, Unix and embedded return those
codes, QUIC translates them, and MCP translates them to the JSON-RPC codes of
§6.

| gRPC code | QUIC | REST | Device cause |
|---|---|---|---|
| `InvalidArgument` | `0x09` `StatusInvalidArgument` | 400 | An invalid device, profile or template id; `ErrDeviceIdentityRequired`; `ErrTemplateNameRequired`; `ErrNilTemplate`; `ErrProfileVLANsNotDistinct`; `ErrRetiredNetworkKey` (§3.5); `ErrTLSServerNameClearConflict`; `ErrInvalidAttestationEvidence`; an attest request without `challenge_id` (§4.4); `entities.ErrInvalidDICEDeviceID`, `ErrInvalidGoldenFWHash`, `ErrInvalidDeviceClass`; a create without a serial; `ErrNetworkPortNotAssignable` (a create that names a network port, an update that names one other than the stored, or a create or an update that names another identity for a device with a recorded network port, §2); an EK certificate that does not parse on assign |
| `NotFound` | `0x02` `StatusNotFound` | 404 | Unknown device, profile or template; `ErrNoMatchingConfig` |
| `AlreadyExists` | `0x06` `StatusAlreadyExists` | 409 | `ErrDeviceSerialExists` — creating or renaming a device to a serial another device carries (§2); `ErrProfileIDTaken` — building a profile from a template under an id another tenant's profile has (§4); `ErrTemplateIDTaken` — no free storage key was found for a new template |
| `Aborted` | `0x06` `StatusAlreadyExists` | 409 | The record changed while a certificate was being cleared (§4.5) |
| `FailedPrecondition` | `0x01` `StatusInvalidRequest` | 409 | A refused Disable or Enable (§4.7); no certificate candidate passed (§4.5); a refused attestation challenge (§4.4); no channel to bind a boot proof to (§4.6); `ActivateDevice` for a `revoked` or `suspended` device; assigning a profile to a device whose stored EK certificate gives no binding |
| `Unauthenticated` | `0x03` `StatusUnauthorized` | 401 | Token missing or invalid; missing or unverified mTLS client certificate |
| `PermissionDenied` | `0x07` `StatusPermissionDenied` | 403 | Missing `device:*` scope; a challenge issued to another tenant; a refused boot proof; `ErrTemplateTenantForbidden`, `ErrTemplateCallerRefused` — a template request that names another tenant, or whose caller acts in no tenant (§4) |
| `Unavailable` | `0x0A` `StatusUnavailable` | 503 | A service the operation needs is not wired into the daemon; `ErrTemplateProfileDependency` |
| `Internal` | `0x04` `StatusInternalError` | 500 | Storage failure and anything unclassified |

QUIC answers two statuses before a device operation runs: `0x01`
`StatusInvalidRequest` with `ErrQUICDecodingFailed` when the payload does not
decode, and `0x0B` `StatusNotImplemented` with `ErrQUICUnknownOpcode` for an
unassigned opcode in the device range. An operation with no scope entry is
`0x07` with `ErrOperationNotClassified`.

**REST handlers map errors themselves** where they call the services directly:

| Handler set | Function | Differences from the table |
|---|---|---|
| Webservice device and profile routes (`pkg/webservice/v1/device/rest_handlers.go`) | `handleServiceError` | the device classification below; a nil service is `500`, not `503` |
| Webservice template, find-config, assign and unassign routes (`pkg/webservice/v1/device/helpers.go`) | `handleServiceErr` | `ErrTemplateNameRequired`, `ErrProfileVLANsNotDistinct` and the three `entities` errors → 400, `ErrNoMatchingConfig` → 404; on the template routes `ErrTemplateTenantForbidden` and `ErrTemplateCallerRefused` → 403, `ErrTemplateIDTaken` and `ErrProfileIDTaken` → 409, `ErrTenantRecordRead` → 500; the rest by message text: an invalid device, profile or template id → 400, `not found` or `failed to get` → 404, anything else → 500 (`ErrRetiredNetworkKey` included) |
| Webservice attest, challenge, attest-cert, disable and enable routes (`pkg/webservice/v1/device/attestcert_handler.go`) | `writeGRPCStatusError` | the gRPC code of the operation decides, as in the table, but `Unavailable` is `500`, not `503` |
| Daemon-only device routes (`pkg/api/rest/device_handlers.go`) | `writeDeviceError` | the device classification below; a missing service is `503` |
| Daemon-only profile routes (`pkg/api/rest/device_handlers.go`) | `writeProfileError` | the device classification below; a missing service is `503` |

`handleServiceError`, `writeDeviceError` and `writeProfileError` share one
classification, `deviceclass.Code` (`pkg/api/errclass/deviceclass`). It decides
**by type**, so a wrapped error maps as the bare one does, and never by text: an
invalid id or a refused profile is 400, a typed miss 404, a taken serial or a
typed store conflict 409, and everything else 500. A storage fault whose message
says "not found" is 500. The daemon mounts the webservice routes first, so
`handleServiceError` also answers `/api/v1/platform/devices` there. A new typed error must
be added to `deviceStatusError`, `deviceclass.Code` and, when a route of
`handleServiceErr` returns it, that function.
`ErrDuplicateTemplateName` is declared in `pkg/device/errors.go` and never
returned: creating a second template with an existing name succeeds.

QUIC payloads are capped at `MaxPayloadSize` (16 MiB). A device profile carries
a full platform config; a very large config reaches that ceiling.

---

## 9. Pagination

`ListDevices`, `ListProfiles` and `ListTemplates` page their results; the total
in the reply is also how `CountDevices`/`CountProfiles` are satisfied over QUIC.
Over REST the query parameters are `page` (default 1), `page_size` (default 25,
at most 100 on the webservice routes) and `sort_order` (`desc` for descending
key order, else ascending). The reply carries `pagination` with `page`, `page_size`, `total`, `total_pages` and
`has_more`; the SDK renames `total` to `total_items` (§1b). The CLI defaults are
`--page 1 --page-size 20`; the MCP `profile_list_all` default is `page 1,
page_size 50`. Always paginate.

---

## 10. Versioning

REST under `/api/v1`; gRPC package `platform.v1`; QUIC `ProtocolVersion`
`0x01`. Nothing in the device surface is marked deprecated.

---

## 11. Related

- [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [user.md](user.md)
- [`docs/daemon/api.md`](../daemon/api.md) — transports, opcodes, authorization
- [`docs/sdn/api.md`](../sdn/api.md) · [`docs/switch/api.md`](../switch/api.md)
