# LUKS Key-Slot Management — API

> **Status: NORMATIVE** · Scope: LUKS routes on every transport · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> One row per capability across all six transports. A transport that does not
> carry a capability is written `MISSING`, never omitted.

The six transports, the QUIC category-opcode scheme and the platform-wide
authorization model are defined once in [`docs/daemon/api.md`](../daemon/api.md);
this page lists only what is specific to LUKS. **Unix is gRPC over a Unix
domain socket**, so gRPC and Unix share a column.

Every server transport is registered on one service, and platformd's startup
injects the go-luks2 backend and the root checker into it
([engineering.md](engineering.md) §6). A mutating capability answers *root
required* when platformd does not run as root; *backend not configured* is
left for a host that skips that wiring.

---

## 1. Surfaces

- **gRPC:** `platform.v1.LUKSService`, 10 RPCs (`pkg/api/grpc/proto/luks.proto`),
  registered on the TCP and Unix gRPC servers.
- **REST:** base path `/api/v1/luks` (`pkg/api/daemon/luks_rest.go`).
- **QUIC:** category opcode `0x9C` (`OpLUKSCategory`), sub-opcodes `0x01`–`0x0A`
  (`sdk/go/wire/quicwire/phase35_opcodes.go`), dispatched by `pkg/api/daemon/phase35_quic.go`.
- **MCP:** 10 `platform_luks_*` tools (`pkg/api/mcp/phase35_tools.go`).
- **Embedded:** `ServiceRegistry.LUKS` (`sdk/go/transport/embedded/adapter.go`),
  dispatched by `registerLUKSHandlers` (`sdk/go/transport/embedded/dispatch.go`)
  under the gRPC method names; the daemon's embedded host fills it with the
  servicer gRPC registers (`pkg/api/daemon/embedded_host.go`).

---

## 2. Capabilities

| Capability | REST | gRPC / Unix | QUIC `0x9C` | MCP | Embedded |
|---|---|---|---|---|---|
| Volume status | `GET /api/v1/luks/status?device=` | `Status` | `0x01` | `platform_luks_status` | `Status` |
| List keyslots | `GET /api/v1/luks/slots?device=` | `ListSlots` | `0x02` | `platform_luks_list_slots` | `ListSlots` |
| Header info | `GET /api/v1/luks/info?device=` | `Info` | `0x03` | `platform_luks_info` | `Info` |
| Enroll passphrase | `POST /api/v1/luks/enroll/passphrase` | `EnrollPassphrase` | `0x04` | `platform_luks_enroll_passphrase` | `EnrollPassphrase` |
| Enroll FIDO2 | `POST /api/v1/luks/enroll/fido2` | `EnrollFIDO2` | `0x05` | `platform_luks_enroll_fido2` | `EnrollFIDO2` |
| Enroll TPM | `POST /api/v1/luks/enroll/tpm` | `EnrollTPM` | `0x06` | `platform_luks_enroll_tpm` | `EnrollTPM` |
| Enroll recovery key | `POST /api/v1/luks/enroll/recovery` | `EnrollRecovery` | `0x07` | `platform_luks_enroll_recovery` | `EnrollRecovery` |
| Remove keyslot | `POST /api/v1/luks/keys/remove` | `RemoveKey` | `0x08` | `platform_luks_remove_key` | `RemoveKey` |
| Test keyslot | `POST /api/v1/luks/keys/test-unlock` | `TestUnlock` | `0x09` | `platform_luks_test_unlock` | `TestUnlock` |
| Change passphrase | `POST /api/v1/luks/passphrase/change` | `ChangePassphrase` | `0x0A` | `platform_luks_change_passphrase` | `ChangePassphrase` |

### SDK client paths

- `sdk/go/services/luks.GRPCClient` is the SDK LUKS client on every transport:
  it wraps the active transport's `LUKSServiceClient`. `platformctl luks`
  builds it from `platform.Client.LUKS()` (`pkg/cli/commands/luks/luks.go`).
- The SDK REST transport maps all ten operations to the REST routes above.
  Status, ListSlots and Info are the GETs with `?device=`
  (`sdk/go/transport/rest/luks.go`); the seven POSTs are in
  `sdk/go/transport/rest/adapter.go`. The server registrations
  (`pkg/api/daemon/luks_rest.go`) are authoritative.
- The embedded transport dispatches all ten by their gRPC method name, so
  `platformctl --transport embedded luks …` reaches the same servicer in
  process.

---

## 3. Schema

Field names per transport:

- **gRPC:** `LUKS<Op>Request` / `LUKS<Op>Response` messages in `luks.proto`.
- **QUIC:** `quicwire.LUKS<Op>Req` / `LUKS<Op>Resp`
  (`sdk/go/wire/quicwire/phase35_types.go`), snake_case codec keys.
- **MCP:** snake_case arguments.
- **REST:** request bodies use the same snake_case keys as QUIC and MCP (the
  JSON tags on the daemon request structs). The status, list, info and enroll
  responses are the daemon result structs, which carry no JSON tags, so their
  keys are the **Go field names** (`IsLUKS`, `ActiveSlots`, `TokenID`,
  `RecoveryKey`, …); the SDK decodes them with the `sdk/go/services/luks` wire
  decoders it shares with MCP. The three REST responses that are not structs
  are `{"removed":true}`, `{"unlocked":<bool>}` and `{"changed":true}`.

| Operation | Request (QUIC / MCP name) | Required | Response |
|---|---|---|---|
| Status | `device` | `device` | `device`, `is_luks`, `version`, `uuid`, `label`, `cipher`, `active_slots` |
| ListSlots | `device` | `device` | `device`, `slots[]` (`slot`, `type`, `key_size`, `priority`) |
| Info | `device` | `device` | `device`, `uuid`, `label`, `version`, `cipher`, `key_size`, `sector_size`, `slots[]`, `metadata_json` |
| EnrollPassphrase | `device`, `existing_passphrase`, `new_passphrase` | all | `slot` |
| EnrollFIDO2 | `device`, `existing_passphrase`, `credential_id`, `require_pin`, `require_uv` | first three | `slot`, `token_id` |
| EnrollTPM | `device`, `existing_passphrase`, `pcrs` (int list), `handle` | first two | `slot`, `token_id` |
| EnrollRecovery | `device`, `existing_passphrase` | both | `slot`, `recovery_key` |
| RemoveKey | `device`, `slot`, `confirm` (bool, must be `true`) | all | `removed` |
| TestUnlock | `device`, `slot` | both | `unlocked` |
| ChangePassphrase | `device`, `slot`, `old_passphrase`, `new_passphrase` | all | `changed` |

The service does not range-check `slot`. For RemoveKey and ChangePassphrase
go-luks2 refuses a slot that is out of range or does not exist, which answers
as *any other error* (§4). On REST and QUIC an omitted `slot` decodes as `0`.
The MCP tools refuse a `slot` that is missing, not a whole number, negative or
larger than an int32 with `ErrLUKSSlotRequired` (`InvalidArgument`): the MCP
server hands them the number as the caller wrote it, so a fraction is never
rounded to a keyslot, and a number written with an exponent is refused. The SDK
always sends `slot`, keyslot `0` included.

`key_size` is the volume key size in bits in the Info response and the keyslot
key size in bytes in `slots[]`. `metadata_json` is the parsed header metadata
as JSON. `type` is `passphrase`, `fido2`, `tpm` or `recovery`; a slot added by
EnrollRecovery is reported as `passphrase`, because that operation writes no
token ([engineering.md](engineering.md) §2.6).

`handle` is the persistent handle of the TPM key to seal under (default
`0x81000001`). An empty `pcrs` binds the keyslot to no PCR.
Each index is 0 to 23 and is given once. EnrollTPM refuses any other list with
`ErrLUKSPCRInvalid`, which names the index, before anything is sealed or
written. The MCP tool also answers `ErrLUKSPCRInvalid` for a `pcrs` that is not
a list of whole numbers, so no entry is dropped or rounded.

EnrollFIDO2 with `require_pin: true` is refused with
`ErrLUKSFIDO2PINUnsupported` before any keyslot or token is written: the SDK
fido2 handler has no PIN support, so the slot would be guarded by user presence
alone. `require_uv` is honoured, and the token's `fido2-up-required` records it.

---

## 4. Error mapping

| Service error | REST | gRPC | QUIC |
|---|---|---|---|
| `ErrLUKSNotConfigured` | 503 | `Unavailable` | `StatusUnavailable` |
| `ErrLUKSFIDO2NotWired` (EnrollFIDO2, no FIDO2 handler) | 503 | `Unavailable` | `StatusUnavailable`, message as payload |
| `ErrLUKSTPMNotWired` (EnrollTPM, no TPM handler) | 503 | `Unavailable` | `StatusUnavailable`, message as payload |
| `ErrLUKSHardwareUnavailable` (handler present, hardware not reached) | 503 | `Unavailable` | `StatusUnavailable`, message as payload |
| `ErrLUKSRootRequired` | 403 | `PermissionDenied` | `StatusPermissionDenied` |
| `ErrLUKS{Device,Passphrase,NewPassphrase,CredentialID,Slot}Required` | 400 | `InvalidArgument` | `StatusInvalidArgument` |
| `ErrLUKSConfirmRequired` (RemoveKey without `confirm`) | 400 | `InvalidArgument` | `StatusInvalidArgument` |
| `ErrLUKSPCRInvalid` (EnrollTPM, a PCR outside 0 to 23 or given twice) | 400 | `InvalidArgument` | `StatusInvalidArgument`, message as payload |
| `ErrLUKSFIDO2PINUnsupported` (EnrollFIDO2 with `require_pin`) | 400 | `InvalidArgument` | `StatusInvalidArgument`, message as payload |
| any other error | 500 | `Internal` | `StatusInternalError` |
| `ErrLUKSMalformedBody` (REST body that is not valid JSON) | 400 | — | — |

REST errors are `{"error":"<message>"}`. A malformed REST body answers the fixed
message `luks: malformed request body`, never the JSON decoder's error, which
can quote a passphrase.

MCP returns the service error message with the gRPC code of the same error, so
an MCP caller reads the class a gRPC caller reads. The provider wraps every
service error in `ErrLUKSOperation` (`pkg/api/daemon/luks_grpc_service.go`),
which `errors.Is` still unwraps to the sentinel; the MCP server maps the code
to its wire class.

On every SDK transport a refusal reaches the caller as the operation's typed
error (`sdk/go/services/luks/errors.go`, for example `*ErrStatusFailed`) whose
cause is a gRPC status carrying the code in the table and the bare service
message. The SDK REST transport takes that message from the `error` key.

---

## 5. Authorization

| Transport | Requirement |
|---|---|
| REST | the REST scope guard: a `Bearer` platform token, else the verified mTLS client certificate (the `*:*` operator), holding the scope the gRPC catalog gives the route's method (`catalogRouteRPCs`, `pkg/api/daemon/rest_scope.go`). No credential answers 401, a missing scope 403. |
| gRPC TCP | a platform token carrying the method's `luks:*` scope (`pkg/api/grpc/method_permissions.go`). |
| QUIC | a platform token carrying the sub-opcode's `luks:*` scope (`pkg/api/quic/opcode_permissions.go`). |
| MCP | a platform token carrying the tool's `luks:*` scope (`PlatformTools.MCPToolPermissions`, `pkg/api/mcp/tool_permissions.go`). |
| Unix | gRPC over the local socket; see [`docs/daemon/api.md`](../daemon/api.md). |

| Operation | REST, gRPC, QUIC and MCP scope |
|---|---|
| Status, ListSlots, Info, TestUnlock | `luks:read` |
| EnrollPassphrase, EnrollFIDO2, EnrollTPM, EnrollRecovery, ChangePassphrase | `luks:write` |
| RemoveKey | `luks:delete` |

Test-unlock proves less than its name says, on every transport: the request
carries no key, and the backend only checks that the keyslot exists
(`pkg/app/backends/luks.go`), so `unlocked: true` means the slot is there, not
that a key opens it.

LUKS has no tenancy. A request names only a device path, and neither
`LUKSService` nor its transports read a tenant.

Beyond transport authorization, mutating operations require platformd to run as
root ([architecture.md](architecture.md) §4).
