# ACME External Account Binding — Architecture

> **Status: NORMATIVE** · Scope: `pkg/eab/` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

---

## 1. The problem

A machine being installed has no identity yet. It has an EK serial and a MAC
address, both of which an attacker on the same wire can read and replay. Before
the platform will hand that machine its configuration — and before it will sign
a Secure Boot DB digest on its behalf — something has to prove the machine was
*expected*.

ACME solves the same problem for account creation with **External Account
Binding** (RFC 8555 §7.3.4): the CA operator issues a `(key identifier, HMAC
key)` pair out of band, and the client proves possession of the HMAC key when it
creates its account.

This feature is that pair, issued and tracked by the platform, and consumed by
the **pre-enrollment provisioning flow** rather than only by ACME account
creation.

## 2. The shape chosen

**One credential = one `(KeyID, HMACKey)` pair, bound to a device profile and a
tenant, with an optional expiry and a four-state lifecycle.**

- `KeyID` is 16 random bytes, `base64url` without padding.
- `HMACKey` is 32 random bytes by default (`DefaultHMACKeyLength`), never fewer
  than `MinHMACKeyLength` (32).
- The pair is bound to `ProfileID` (a device profile) and `TenantID`.
- The lifecycle is `StatusActive → StatusRevoked | StatusExpired | StatusUsed`.
  Nothing returns a credential to `StatusActive`.

**The `hmac_key` field is filled exactly once**, in the `CreateCredential`
response. `GetCredential`, `GetCredentialByKeyID`, `ListCredentials` and
`ValidateCredential` omit it. The QR code and the enrollment URL embed the key by
design, for as long as the credential exists.

Delivery to the device is a separate concern (`pkg/eab/delivery.go`): the same
credential can be rendered as a JSON document, a PNG QR code, or an enrollment
URL with the pair in query parameters.

### Alternatives rejected

| Alternative | Why it was rejected |
|---|---|
| **Trust EK serial + MAC alone for pre-enrollment** | Both are readable off the wire and off the chassis. `configdelivery.validateIdentityFields` requires at least one of them *and* an EAB pair — the EK/MAC says *which* machine, the EAB pair says *that it was expected*. |
| **A long-lived shared enrollment secret for the fleet** | One leaked value enrolls every machine forever. Credentials are per-profile and per-tenant, and the issuer can give each one an expiry. |
| **Return the HMAC key from the read operations** | A secret that every read returns ends up pasted into a runbook. `eabCredentialToPb(cred, includeHMACKey)` is called with `true` on exactly one path. |
| **Delete on use** | An audit trail of *which* credential enrolled *which* machine is worth more than the storage. `MarkUsed` sets `StatusUsed` and stamps `UsedAt`; `Delete` and `CleanupExpired` are separate, explicit operations. |
| **Compare the HMAC key with `bytes.Equal`** | Byte-by-byte comparison leaks the shared prefix length through timing. `Validate` uses `crypto/subtle.ConstantTimeCompare`. |
| **Report validation failure as a transport error** | An enrollment client needs to distinguish "your credential is revoked" from "the network is broken". `ValidateCredential` returns `valid=false` plus `error_message` in a 200/`StatusOK` response; only infrastructure failures become transport errors. |
| **Its own QUIC top-level opcode** | The single-byte QUIC opcode space is fully allocated. EAB multiplexes as sub-opcodes `0x10`–`0x1A` under `OpProvisioningCategory` (`0xCF`), which is also semantically right: EAB exists to authenticate provisioning. |

## 3. Component boundaries

| Piece | Location | Owner |
|---|---|---|
| Credential domain model, lifecycle, validation | `pkg/eab/types.go`, `service.go` | this repo |
| Storage entity and DAOs | `pkg/eab/entity.go`, `dao.go`, `qrdb_dao.go` | this repo |
| Delivery rendering (JSON, QR, URL) | `pkg/eab/delivery.go` | this repo |
| gRPC service; REST and QUIC delegate to it | `pkg/api/daemon/eab_grpc_service.go` | this repo |
| Tenant decision of every transport | `pkg/api/daemon/eab_tenant_authz.go` | this repo |
| REST router | `pkg/webservice/v1/rest/eab/` | this repo |
| QUIC sub-opcode dispatch | `pkg/api/daemon/quic_eab.go`, `sdk/go/wire/quicwire/eab_opcodes.go` | this repo |
| MCP tools | `pkg/api/mcp/eab_tools.go`, `pkg/api/daemon/mcp_eab.go` | this repo |
| Go SDK client | `sdk/go/services/eab/client.go` | this repo |
| **Underlying key-value storage, secondary indexes, pagination** | go-qrdb via `go-quicbaas/sdk/go`, reached through `pkg/storage/quicbaas` | **not this repo** |
| **The ACME server that consumes an EAB binding** | go-xkms `TrustedCA` + ACME, re-exported — [`docs/ca/`](../ca/) | **not this repo** |
| **Device profiles a credential is bound to** | `pkg/device/` — [`docs/device/`](../device/) | this repo, separate feature |
| **The pre-enrollment flow that validates a credential** | `pkg/provisioning/configdelivery/` — [`docs/provisioning/`](../provisioning/) | this repo, separate feature |
| **Transport, opcode and authorization model** | [`docs/daemon/api.md`](../daemon/api.md) | this repo, cross-cutting |

## 4. Data flow

### Issuing

1. An operator (or an automation) calls `CreateCredential` with a `profile_id`,
   a `tenant_id`, and optionally `expires_in_seconds` and `hmac_key_length`.
2. `DefaultService.Generate` reads `crypto/rand` for the HMAC key (32 bytes, or
   the `hmac_key_length` of the request) and for the KeyID (16 bytes), and persists an `EABCredential` through the DAO into
   QuicBaaS-backed storage.
3. The response carries the HMAC key `base64url`-encoded in `hmac_key`.
4. Optionally the operator renders the credential for the device:
   `GetCredentialQRCode` (PNG bytes) or `GetEnrollmentURL` (a URL with `kid`,
   `hmac` and `profile` query parameters; when the request gives a `path`, only
   `kid` and `hmac`).

### Consuming — pre-enrollment

1. The installer fetches a single-use nonce:
   `GET /api/v1/provisioning/config/nonce`.
2. It posts `POST /api/v1/provisioning/config` with EK serial, MAC, nonce, and
   the EAB pair (`eab_key_id`, `eab_hmac`).
3. `configdelivery.Service.verifyNonceAndEAB` consumes the nonce, then calls
   `eab.Service.Validate(ctx, keyID, hmacKey)`.
4. `Validate` looks the credential up by KeyID, constant-time compares the HMAC
   key, and rejects revoked/expired/used credentials.
5. The platform resolves the device's profile and requires the credential to be
   bound to it — `ProfileID` equal, and `TenantID` equal when the profile names
   a tenant (`configdelivery.verifyEABBinding`, `ErrEABProfileMismatch`). Only
   then does it return the configuration; the same path guards
   `POST /api/v1/provisioning/sign` (remote Secure Boot DB digest signing), so
   a credential can neither fetch nor sign on another profile's behalf.

**The flow does not retire the credential.** `MarkCredentialUsed` is an explicit
call by whoever declares the enrollment complete.

### What crosses a boundary

| Crossing | What crosses |
|---|---|
| Platform → operator | The HMAC key, in the create response, a QR code or an enrollment URL |
| Platform → device | The HMAC key, in a QR code, a JSON file, or a URL |
| Device → platform | The HMAC key, on every pre-enrollment request |
| Platform → storage | The HMAC key at rest, as a `[]byte` field of `EABCredential` |

## 5. Trust boundaries

This feature is almost entirely trust boundary. Precisely:

1. **The HMAC key is a bearer credential.** Anyone holding `(KeyID, HMACKey)`
   can pass pre-enrollment for the bound profile until the credential expires,
   is revoked, or is marked used. A QR code photographed off a screen is a
   compromise. Treat exported files (`ToFile`, `ToQRCodeFile` — both written
   `0600`, in directories created `0750`) as key material.

2. **`ValidateCredential` is fail-closed.** A credential that cannot be found, whose
   HMAC key does not match, or whose status is revoked / expired / used yields a
   typed error and no credential. There is no "allow if the store is
   unreachable" path: a storage error propagates.

3. **An absent service is refused at the EAB surface.** When the platform is not
   QuicBaaS-backed, `Registry.EABService()` returns nil and every EAB operation
   returns `codes.Unavailable` (`ErrEABNotConfigured`).

4. **Tenancy is enforced by the transport layer, not by `pkg/eab`.**
   `eab.Service` takes a profile or a tenant as a filter and does not know the
   caller. `scopeEABTenant` and `eabCredentialOwned`
   (`pkg/api/daemon/eab_tenant_authz.go`) decide, for every transport, which
   tenant a caller may act on: its own, and no other. See [api.md](api.md) §5.

5. **Timing.** HMAC comparison is constant time
   (`subtle.ConstantTimeCompare`). The lookup that precedes it is not, so the
   existence of a KeyID is distinguishable from a wrong HMAC key by response
   *type* (`ErrCredentialNotFound` vs `ErrInvalidCredential`) — deliberately, so
   operators can debug enrollment, and acceptable because a KeyID is not itself
   a secret.

6. **Expiry is evaluated at validation time and written back.** A credential
   found expired during `Validate` has its stored status flipped to
   `StatusExpired` before the error is returned. If that write fails the
   validation still fails — the write-back is best-effort, the rejection is not.

7. **The enrollment URL puts the HMAC key in a query string.** `ToURL` /
   `ToURLWithPath` set `hmac=` as a query parameter. Query strings land in proxy
   logs, browser history and `Referer` headers. Prefer the QR code or the JSON
   file where you control the channel.

## 6. What this feature deliberately does not do

- **It does not run ACME.** It issues and tracks the binding material; the ACME
  server that verifies an `externalAccountBinding` JWS lives in go-xkms and is
  re-exported through [`docs/ca/`](../ca/).
- **It does not compute or verify the ACME EAB JWS.** `Validate` compares raw
  HMAC key bytes for the pre-enrollment flow. It is not an RFC 8555 §7.3.4
  signature check.
- **It does not authenticate the pre-enrollment request by itself.** It answers
  "is this pair valid"; `pkg/provisioning/configdelivery` decides what that
  permits.
- **It does not retire credentials automatically after use.** `MarkUsed` is an
  explicit call.
- **It does not expire credentials on a timer.** There is no background sweeper;
  `CleanupExpired` runs when something calls it.
- **It does not encrypt the HMAC key itself.** Protection at rest is the storage
  layer's: `EABCredential.HMACKey` is a `[]byte` field persisted through the
  DAO.
- **It has no CLI command group.** See [cli.md](cli.md).

## 7. Related

- [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md)
- [`docs/ca/`](../ca/) — the ACME surface an EAB credential ultimately binds to
- [`docs/device/`](../device/) — device profiles
- [`docs/daemon/api.md`](../daemon/api.md) — transports, QUIC categories, authorization
