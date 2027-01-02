# ACME External Account Binding — API

> **Status: NORMATIVE** · Scope: `pkg/eab/` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).
>
> One row per capability across all six transports. A transport that does not
> carry a capability is written `MISSING`, never omitted.

---

## 1. The six transports

The platform's transport model, the QUIC frame format and the platform-wide
authorization picture are defined once in
[`docs/daemon/api.md`](../daemon/api.md). This file does not repeat them.

For EAB specifically:

| Transport | Entry point |
|---|---|
| Embedded | `ServiceRegistry.EAB` (`sdk/go/transport/embedded/adapter.go`), dispatched by gRPC full-method string |
| Unix | `platform.v1.EABService` over `/run/platformd.sock` — the same gRPC service, no TLS, caller identified by kernel peer credentials |
| gRPC | `platform.v1.EABService`, 11 RPCs (`pkg/api/grpc/proto/eab.proto`), TCP port 10443 by default |
| REST | `/api/v1/eab/credentials` (`pkg/webservice/v1/rest/eab/router.go`), port 8443 by default |
| QUIC | `OpProvisioningCategory` (`0xCF`), sub-opcodes `0x10`–`0x1A` (`sdk/go/wire/quicwire/eab_opcodes.go`), UDP port 9444 by default |
| MCP | `platform_eab_*`, 11 tools (`pkg/api/mcp/eab_tools.go`) |

**One implementation backs all six.** `EABGRPCService`
(`pkg/api/daemon/eab_grpc_service.go`) wraps the canonical `eab.Service`; the
REST router and the QUIC dispatcher delegate to it, so semantics and error
mapping are identical everywhere. The MCP provider (`pkg/api/daemon/mcp_eab.go`)
does not call `EABGRPCService`: it calls the same `eab.Service` and the same
tenant decision, `scopeEABTenant` (`pkg/api/daemon/eab_tenant_authz.go`), and
answers with the same gRPC class (§4).

On QUIC, `payload[0]` is the sub-opcode and the rest is the encoded
`platform.v1` request message; the answer payload is the encoded response
message. `handleEABCategorySub` (`pkg/api/daemon/quic_eab.go`) serves the EAB
range. Sub-opcode allocation under `0xCF`:

```
0x01-0x07  config delivery (provisioning_opcodes.go)
0x08-0x0F  reserved for config delivery growth
0x10-0x1A  EAB credential management (eab_opcodes.go)
```

---

## 2. Capabilities

Eleven capabilities, each on all six transports. The CLI is described in
[cli.md](cli.md); there is no `platformctl eab` group.

| Capability | Embedded (Go) | Unix | gRPC | REST | QUIC | MCP |
|---|---|---|---|---|---|---|
| Create credential | `EABService_CreateCredential_FullMethodName` → `svc.CreateCredential` | `CreateCredential` | `CreateCredential` | `POST /api/v1/eab/credentials` | `EABSubCreateCredential` (`0x10`) | `platform_eab_create_credential` |
| Get credential by ID | `EABService_GetCredential_FullMethodName` | `GetCredential` | `GetCredential` | `GET /api/v1/eab/credentials/{id:[0-9]+}` | `EABSubGetCredential` (`0x11`) | `platform_eab_get_credential` |
| Get credential by KeyID | `EABService_GetCredentialByKeyID_FullMethodName` | `GetCredentialByKeyID` | `GetCredentialByKeyID` | `GET /api/v1/eab/credentials/key/{key}` | `EABSubGetCredentialByKeyID` (`0x12`) | `platform_eab_get_credential_by_key_id` |
| List credentials | `EABService_ListCredentials_FullMethodName` | `ListCredentials` | `ListCredentials` | `GET /api/v1/eab/credentials` | `EABSubListCredentials` (`0x13`) | `platform_eab_list_credentials` |
| Revoke credential | `EABService_RevokeCredential_FullMethodName` | `RevokeCredential` | `RevokeCredential` | `POST /api/v1/eab/credentials/{id:[0-9]+}/revoke` | `EABSubRevokeCredential` (`0x14`) | `platform_eab_revoke_credential` |
| Validate credential | `EABService_ValidateCredential_FullMethodName` | `ValidateCredential` | `ValidateCredential` | `POST /api/v1/eab/credentials/validate` | `EABSubValidateCredential` (`0x15`) | `platform_eab_validate_credential` |
| Delete credential | `EABService_DeleteCredential_FullMethodName` | `DeleteCredential` | `DeleteCredential` | `DELETE /api/v1/eab/credentials/{id:[0-9]+}` | `EABSubDeleteCredential` (`0x16`) | `platform_eab_delete_credential` |
| Render QR code | `EABService_GetCredentialQRCode_FullMethodName` | `GetCredentialQRCode` | `GetCredentialQRCode` | `GET /api/v1/eab/credentials/{id:[0-9]+}/qrcode` | `EABSubGetCredentialQRCode` (`0x17`) | `platform_eab_get_credential_qr_code` |
| Render enrollment URL | `EABService_GetEnrollmentURL_FullMethodName` | `GetEnrollmentURL` | `GetEnrollmentURL` | `GET /api/v1/eab/credentials/{id:[0-9]+}/url` | `EABSubGetEnrollmentURL` (`0x18`) | `platform_eab_get_enrollment_url` |
| Mark credential used | `EABService_MarkCredentialUsed_FullMethodName` | `MarkCredentialUsed` | `MarkCredentialUsed` | `POST /api/v1/eab/credentials/{id:[0-9]+}/used` | `EABSubMarkCredentialUsed` (`0x19`) | `platform_eab_mark_credential_used` |
| Cleanup expired | `EABService_CleanupExpiredCredentials_FullMethodName` | `CleanupExpiredCredentials` | `CleanupExpiredCredentials` | `POST /api/v1/eab/credentials/cleanup` | `EABSubCleanupExpiredCredentials` (`0x1A`) | `platform_eab_cleanup_expired_credentials` |

REST route ordering matters and is handled: `/credentials/cleanup`,
`/credentials/validate` and `/credentials/key/{key}` are registered **before**
`/credentials/{id:[0-9]+}`, and the `{id}` pattern is digits-only, so no literal
path segment is swallowed as an id. A non-numeric id matches no route and is
answered 404 before any handler runs. An id beyond `uint64` is 400.

The Go SDK's REST transport carries `credential_id` in the path, never the body
(`eabCredentialRoute`, `sdk/go/transport/rest/adapter.go`). On revoke the
handler takes the id from the path and the rest of the request, `revoker_id`,
from the body.

An ergonomic Go wrapper over the same eleven is
`sdk/go/services/eab.Client` — note two names differ from the RPC:
`GetQRCode` (not `GetCredentialQRCode`) and `GetEnrollmentURL` returns a bare
`string`. Build it on any SDK transport connection:

```go
opts := platform.NewOptions(platform.WithUnixSocket("/run/platformd.sock"))
conn, err := unix.Connect(ctx, opts) // sdk/go/transport/unix
client, err := eab.NewClient(conn)
cred, err := client.CreateCredential(ctx, &platformv1.CreateEABCredentialRequest{
    ProfileId: 7, TenantId: "tenant-1", ExpiresInSeconds: 86400,
})
```

---

## 3. Request and response schemas

Messages are defined in `pkg/api/grpc/proto/eab.proto`. The REST bodies are the
protobuf JSON projections of the same messages.

**REST.** A request body accepts both `key_id` and `keyId` spellings. An answer
uses the `keyId` spelling, writes empty fields too, and is wrapped in the standard
envelope (`WebServiceResponse`, `sdk/go/wire/restwire/envelope.go`): `code`,
`success`, `error` and the message under `payload`.

**MCP.** A tool's result is one `text` block that holds a JSON object
([`docs/daemon/api.md`](../daemon/api.md) §1). Field names use the `key_id`
spelling, ids are decimal strings, statuses are `active`, `revoked`, `expired`
or `used`, and times are RFC 3339. An id argument may be a JSON number or a
decimal string; use a string beyond 2^53. A number argument that is
negative, has a fraction, is too large for its field or is not a number is refused
with `InvalidArgument`, and the message names the argument.

### MCP tool arguments

| Tool | Arguments |
|---|---|
| `platform_eab_create_credential` | `profile_id` (required), `tenant_id` (required), `expires_in_seconds`, `hmac_key_length` |
| `platform_eab_get_credential` | `credential_id` (required) |
| `platform_eab_get_credential_by_key_id` | `key_id` (required) |
| `platform_eab_list_credentials` | `tenant_id`, `profile_id`, `active_only`, `status`, `page`, `page_size`; all optional |
| `platform_eab_revoke_credential` | `credential_id` (required), `revoker_id` |
| `platform_eab_validate_credential` | `key_id` (required), `hmac_key` (required) |
| `platform_eab_delete_credential` | `credential_id` (required) |
| `platform_eab_mark_credential_used` | `credential_id` (required) |
| `platform_eab_cleanup_expired_credentials` | `tenant_id` |
| `platform_eab_get_credential_qr_code` | `credential_id` (required), `size` |
| `platform_eab_get_enrollment_url` | `credential_id` (required), `path` |

### `EABCredential`

| Field | Type | Notes |
|---|---|---|
| `id` | `uint64` | Decimal string in JSON surfaces, as every `uint64` |
| `key_id` | `string` | `base64url`, no padding |
| `hmac_key` | `string` | `base64url`, no padding — **populated only in the create response** |
| `profile_id` | `uint64` | Device profile |
| `tenant_id` | `string` | |
| `status` | `EABCredentialStatus` | `UNSPECIFIED`/`ACTIVE`/`REVOKED`/`EXPIRED`/`USED` |
| `expires_at` | `Timestamp` | Absent when the credential does not expire |
| `created_at` | `Timestamp` | |
| `used_at` | `Timestamp` | Present once marked used |

### Create

`CreateEABCredentialRequest`: `profile_id` (required, non-zero), `tenant_id`,
`expires_in_seconds` (`int64`, 0 = no expiry, negative = `InvalidArgument`),
`hmac_key_length` (`int32`, 0 = 32, 1–31 = `InvalidArgument`).

An omitted `tenant_id` becomes the caller's own tenant, or the system tenant for a
local socket operator (§5). The MCP tool requires `tenant_id` and refuses a call
without it (`ErrEABTenantIDRequired`).

`CreateEABCredentialResponse`: `credential` (with `hmac_key`), `timestamp`.
REST returns **201 Created**.

### List

`ListEABCredentialsRequest`: `tenant_id` and `profile_id` (filters, both may be
set), `pagination` (`PaginationRequest`), `status_filter`
(`EABCredentialStatus`), `active_only` (`bool`: active and not expired).
`ListEABCredentialsResponse`: `credentials` (no `hmac_key`), `pagination`,
`total` (of the filtered set), `timestamp`.

`pagination.sort_by` accepts `id` (the default) and `created_at`, in the
direction of `ascending`; another field is `InvalidArgument`.

REST takes the filters as query parameters: `tenant_id`, `profile_id`,
`active_only`, `status` (`active`, `revoked`, `expired`, `used`, or the full
enum name), `page` and `page_size`. REST and MCP have no sort parameter. An
unknown `status` is refused on both (400, `InvalidArgument`).

`page` starts at 1. On MCP, `page` and `page_size` of `0` mean the full set, in
ascending `id` order.

### Validate

`ValidateEABCredentialRequest`: `key_id`, `hmac_key` (both required).
`hmac_key` is base64, URL-safe or standard, with or without padding
(`decodeEABHMACKey`); anything else is `InvalidArgument`.
`ValidateEABCredentialResponse`: `valid` (`bool`), `credential` (only when
valid, no `hmac_key`), `error_message`, `timestamp`.

**A failed validation is a successful call.** `valid=false` with an
`error_message` comes back as `StatusOK`/200, not as a transport error. Clients
must check `valid`, not just the status. A valid credential of another tenant is
`PermissionDenied` (§5).

### Revoke

`RevokeEABCredentialRequest`: `credential_id`, `revoker_id` (`uint64`, "ID of
the user performing the revocation"). `revoker_id` is only written to the
daemon log line `eab credential revoked` (`EABGRPCService.RevokeCredential`);
the credential store does not record who revoked it. The MCP tool returns
`revoker_id` in its result and does not log it.

### QR code

`GetEABCredentialQRCodeRequest`: `credential_id`, `size` (`int32`, in pixels; 0 =
256, negative = `InvalidArgument`; on REST the query parameter `size`).
`GetEABCredentialQRCodeResponse`: `qr_code` (`bytes`, PNG), `content_type`
(always `image/png`), `timestamp`. REST and MCP carry the PNG as base64 in JSON,
in `payload.qrCode` and `qr_code`; REST does not answer with a raw image.

### Enrollment URL

`GetEABEnrollmentURLRequest`: `credential_id`, `path` (optional override; on
REST the query parameter `path`).
`GetEABEnrollmentURLResponse`: `url`, `timestamp`.

The URL is built from the configured base
(`https://<platform FQDN>:<REST port>`) with query parameters `kid`, `hmac` and
— when `path` is empty — `profile`. `ToURLWithPath` sets the path and omits
`profile`.

### Cleanup

`CleanupExpiredEABCredentialsRequest`: `tenant_id` (optional, see §5; REST reads
it from the body or the query).
`CleanupExpiredEABCredentialsResponse`: `deleted_count` (`int32`),
`status`, `timestamp`. A cleanup deletes the expired credentials of one tenant,
the caller's own (`cleanupExpiredEABCredentials`), on every transport.

---

## 4. Status and error mapping

| QUIC byte | Name | gRPC | REST | EAB cause |
|---|---|---|---|---|
| `0x00` | `StatusOK` | `OK` | 200 / 201 | — |
| `0x01` | `StatusInvalidRequest` | `InvalidArgument` / `FailedPrecondition` | 400 / 409 | Malformed payload (`InvalidArgument`, 400); `ErrCredentialExpired`, `ErrCredentialRevoked`, `ErrCredentialAlreadyUsed` (`FailedPrecondition`, REST 409; the configuration delivery calls send it as this byte, not as `StatusFailedPrecondition`: `configDeliveryErrorToQUICResponse`) |
| `0x02` | `StatusNotFound` | `NotFound` | 404 | `ErrCredentialNotFound` |
| `0x03` | `StatusUnauthorized` | `Unauthenticated` | 401 | Token invalid |
| `0x04` | `StatusInternalError` | `Internal` | 500 | `ErrKeyGenerationFailed`, `ErrQRCodeGenerationFailed`, `ErrFileExportFailed`, any unmatched error |
| `0x07` | `StatusPermissionDenied` | `PermissionDenied` | 403 | Missing `eab:*` permission or, on REST, `admin` role; another tenant's `tenant_id` or credential (§5) |
| `0x09` | `StatusInvalidArgument` | `InvalidArgument` | 400 | `ErrInvalidCredential`, `ErrInvalidProfileID`, `ErrInvalidTenantID`, `ErrInvalidExpiresAt`, `ErrEABInvalidHMACKey`, `ErrEABInvalidQRCodeSize`, `ErrEABUnsupportedSortField`, `ErrEABUnsupportedStatusFilter` |
| `0x0A` | `StatusUnavailable` | `Unavailable` | 503 | `ErrEABNotConfigured`, `ErrEABDeliveryNotConfigured` |

**503 on every EAB call means the platform is not QuicBaaS-backed** — the
service registry returned no `eab.Service`, so `requireService` refuses. It is
never `Unimplemented` and never a panic.

**503 on QR code or enrollment URL only** means the delivery handler is
absent (`requireDelivery`) while the credential service is fine. A missing
base URL is different: `GetEnrollmentURL` alone returns `InvalidArgument` / 400,
"base URL not configured".

MCP errors carry the same gRPC class (`ErrEABToolFailure`,
`pkg/api/daemon/mcp_eab.go`).

---

## 5. Authorization

The gRPC, QUIC and MCP permission tables are **default-deny**
([`docs/auth/architecture.md`](../auth/architecture.md)). A caller without the
permission is refused before the operation runs.

| Permission | gRPC and Unix RPCs, and their MCP tools | QUIC sub-opcodes |
|---|---|---|
| `eab:read` | `GetCredential`, `GetCredentialByKeyID`, `ListCredentials`, `ValidateCredential`, `GetCredentialQRCode`, `GetEnrollmentURL` | `EABSubGetCredential`, `EABSubGetCredentialByKeyID`, `EABSubListCredentials`, `EABSubValidateCredential`, `EABSubGetCredentialQRCode`, `EABSubGetEnrollmentURL` |
| `eab:write` | `CreateCredential`, `RevokeCredential`, `MarkCredentialUsed`, `CleanupExpiredCredentials` | `EABSubCreateCredential`, `EABSubRevokeCredential`, `EABSubMarkCredentialUsed` |
| `eab:delete` | `DeleteCredential` | `EABSubDeleteCredential`, `EABSubCleanupExpiredCredentials` |

The tables are `pkg/api/grpc/method_permissions.go`,
`pkg/api/quic/opcode_permissions.go` and `platformToolTable`
(`pkg/api/mcp/tool_permissions.go`). Cleanup needs `eab:delete` on QUIC and
`eab:write` on gRPC and MCP.

**REST needs the `admin` role** for every `/api/v1/eab/**` route
([`docs/auth/architecture.md`](../auth/architecture.md) §6c).

**`eab:read` reaches the HMAC secret.** The get and list operations omit
`hmac_key`, but the QR code and the enrollment URL embed it by design
(`pkg/eab/delivery.go`). Treat `eab:read` as credential-bearing.

### Tenants

Every transport applies one tenant decision, `scopeEABTenant`
(`pkg/api/daemon/eab_tenant_authz.go`), to every operation:

| Caller | `tenant_id` left out (create, list, cleanup) | Another tenant named, or another tenant's credential |
|---|---|---|
| A caller of a tenant | Its own tenant is used | `PermissionDenied` |
| A caller of the system tenant | The system tenant is used | `PermissionDenied` |
| A local operator on the Unix socket, root or the daemon's own user | The system tenant is used | `PermissionDenied` |
| A local operator of a daemon with no system tenant configured | `PermissionDenied` | `PermissionDenied` |
| A token without a tenant, or any other caller | `PermissionDenied` | `PermissionDenied` |

---

## 6. Pagination

`ListCredentials` is the only unbounded result set. It takes `PaginationRequest`
and returns `PaginationResponse` plus `total`. The server applies the tenant
decision of §5, collects and filters the credentials, sorts them, and then cuts
the page. A request with no pagination returns the full filtered result.

A list reads the credentials of the caller's tenant in one slice
(`ListByTenant`). A list with a profile reads that profile's credentials
(`ListByProfile`) and keeps those of the caller's tenant.

`ListByProfile` and `ListByTenant` on the Go `Service` interface are
**unpaginated** and return a full slice. They are backed by full store scans
([engineering.md](engineering.md) §6).

---

## 7. Versioning and deprecation

REST under `/api/v1`; gRPC package `platform.v1`; QUIC `ProtocolVersion` `0x01`
with EAB sub-opcodes `0x10`–`0x1A` under category `0xCF`. Nothing in this
feature is deprecated.

---

## 8. Related

- [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [user.md](user.md)
- [`docs/daemon/api.md`](../daemon/api.md) — transports, QUIC categories, the authorization catalogs
- [`docs/ca/`](../ca/) — the ACME surface
- [`docs/provisioning/`](../provisioning/) — the flow that consumes a credential
