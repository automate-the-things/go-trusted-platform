# Certificate Authority — API

> **Status: NORMATIVE** · Scope: CA and ACME routes on every transport · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> One row per capability across all six transports. A transport that does not
> carry a capability is written `MISSING`, never omitted.

---

## 1. The six transports

`sdk/go/protocol.go` declares six: `ProtocolEmbedded`, `ProtocolUnix`,
`ProtocolGRPC`, `ProtocolREST`, `ProtocolQUIC`, `ProtocolMCP`. **Unix is gRPC
over a Unix domain socket**, so gRPC and Unix share a column.
`ServiceRegistry.CA` carries the service in-process.

gRPC: `CAService`, 13 RPCs (`pkg/api/grpc/proto/ca.proto`).
REST: base path `/api/v1/ca` (`pkg/webservice/v1/rest/ca/router.go`), plus the
ACME protocol routes (§3).
QUIC: nine top-level opcodes, `0xA0`–`0xA8`, plus Sign CSR under the KMS
extended category (`0xCD`, sub-opcode `0x07`).
MCP: ten `ca_*` tools.

---

## 2. Capability matrix

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded |
|---|---|---|---|---|---|
| CA info | `GET /api/v1/ca/info` | `GetCAInfo` | `OpCAInfo` (`0xA0`) | `ca_info` | ✅ |
| Initialise the CA | `POST /api/v1/ca/init` (`ca:create`, web service only) | `InitCA` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | ✅ |
| Install CA certificates | `POST /api/v1/ca/trust/install` (`trust:write`, web service only) | `InstallCACertificates` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | ✅ |
| Uninstall CA certificates | `POST /api/v1/ca/trust/uninstall` (`trust:write`, web service only) | `UninstallCACertificates` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | ✅ |
| Issue certificate | `POST /api/v1/ca/certificates` | `IssueCertificate` | `OpCAIssue` (`0xA1`) | `ca_issue` | ✅ |
| Sign CSR (certify a KMS key for code signing) | `POST /api/v1/ca/sign-csr` | `SignCSR` | `OpKMSExtendedCategory` (`0xCD`) sub `KMSSubSignCSR` (`0x07`) | `ca_sign_csr` | ✅ |
| List certificates | `GET /api/v1/ca/certificates` | `ListCertificates` | `OpCAList` (`0xA5`) | `ca_list` | ✅ |
| Get certificate | `GET /api/v1/ca/certificates/{serial}` | `GetCertificate` | `OpCAGet` (`0xA4`) | `ca_get` | ✅ |
| Revoke certificate | `DELETE /api/v1/ca/certificates/{serial}` (web service), `POST /api/v1/ca/certificates/{serial}/revoke` (daemon listener) | `RevokeCertificate` | `OpCARevoke` (`0xA2`) | `ca_revoke` | ✅ |
| Renew certificate | `POST /api/v1/ca/certificates/{serial}/renew` | `RenewCertificate` | `OpCARenew` (`0xA3`) | `ca_renew` | ✅ |
| Verify certificate | `POST /api/v1/ca/certificates/verify` | `VerifyCertificate` | `OpCAVerify` (`0xA6`) | `ca_verify` | ✅ |
| Get CRL | `GET /api/v1/ca/crl` | `GetCRL` | `OpCACRL` (`0xA7`) | `ca_crl` | ✅ |
| Get CA bundle | `GET /api/v1/ca/bundle` | `GetCABundle` | `OpCABundle` (`0xA8`) | `ca_bundle` | ✅ |
| Get bootstrap bundle | `GET /api/v1/ca/bootstrap`, `GET /v1/ca/bootstrap` (web service only) | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | — |
| Get root certificate | `GET /api/v1/ca/root` (web service only) | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | — |
| Get intermediate certificate | `GET /api/v1/ca/intermediate` (web service only) | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | — |

Two shapes:

- **The CA administration set is missing from QUIC and MCP only**:
  `InitCA`, `InstallCACertificates` and `UninstallCACertificates` are served
  by gRPC, the embedded host and REST (`POST /api/v1/ca/init` with scope
  `ca:create`; `POST /api/v1/ca/trust/install` and
  `POST /api/v1/ca/trust/uninstall` with scope `trust:write`). The web service
  serves these three, renew and verify through the same `CAService`
  implementation gRPC serves.
- **Three REST routes have no counterpart anywhere else**: `/ca/root`,
  `/ca/intermediate`, `/ca/bootstrap`. They serve public trust material to
  clients that have none yet — a client that cannot establish trust cannot use
  a mutually authenticated transport.

### List certificates

Every transport answers the same `ListCertificatesResponse` for the same
request (`pkg/ca/certlist`): the root, the intermediate, then the other
certificates by start of validity and serial, each once. The order is fixed:
`pagination.sort_by` and `pagination.ascending` have no effect.

| `ListCertificatesRequest` | REST query | MCP argument | Meaning |
|---|---|---|---|
| `pagination.page` | `page` | `page` | Page number from 1; 0 or none is 1 |
| `pagination.page_size` | `page_size` (or `limit`) | `limit` | 0 or none is 50; a larger value than 1000 is lowered to 1000 |
| `status_filter` | `status_filter` | `status` | `valid`, `revoked`, `expired` or `pending`, with or without the `CERTIFICATE_STATUS_` prefix |
| `type_filter` | `type_filter` | `type` | `ca`, `server`, `client`, `code_signing` or `email`, with or without the `CERTIFICATE_TYPE_` prefix |
| `issuer_filter` | `issuer_filter` | `issuer` | The issuer's common name, exactly |
| `selector` | `selector` | `selector` | Refused: certificates carry no labels |

The filters apply before paging, and `pagination` in the reply holds the page
number, the page size used and the totals of the matching certificates. A page
past the last one is empty and still holds the totals. QUIC sends the proto
request and reply as its payload.

A selector, an unknown status or type, an unreadable page number and the
withdrawn `cursor` are `InvalidArgument` (REST 400), and the error names the
field. A CA without a certificate store is `FailedPrecondition` (REST 409). A
failed read of the store or of a revocation is `Internal` (REST 500), never a
shorter list.

### Public trust routes

What each public trust route answers with:

| Route | Body |
|---|---|
| `/ca/bootstrap` | **Raw PEM** (`application/pem-certificate-chain`), no envelope. The only route whose body can be written straight to a file |
| `/ca/bundle` | JSON envelope; the PEM bundle is a field of the message |
| `/ca/root`, `/ca/intermediate` | JSON envelope around a `CertificateSummary`: it describes the certificate and carries no PEM |
| `/ca/crl` | JSON envelope; the CRL is base64 DER |

`/ca/bootstrap` and `/ca/bundle` accept `store_type` and `algorithm` query
parameters that narrow the bundle. `/v1/ca/bootstrap`, outside the `/api`
prefix, serves the same bytes as `/api/v1/ca/bootstrap`: it is the path the
go-xkms trust fetcher asks for by default.

### Limits a caller should know

- **Initialise does not replace a CA.** On an initialised CA, `InitCA` answers
  "CA already initialised" with the existing CA's information. With `force` it
  is refused with `FailedPrecondition` (409 over REST).
- **List over gRPC** returns the root, the intermediate and the stored
  certificates, cut at `page_size` (default 50, maximum 1000). It ignores the
  page number and the status and issuer filters. The status it reports comes
  from the validity window alone, so a revoked certificate is not shown as
  revoked; use the CRL or `VerifyCertificate`.
- **List on the other transports** differs. The web service takes `limit`
  (default 50, maximum 1000), ignores `cursor` and always answers the first
  page. The daemon REST listener honours `page` and `page_size` (default 50,
  maximum 1000). QUIC `OpCAList` returns the root and the intermediate only,
  never the stored certificates. MCP `ca_list` ignores `cursor` and `status`.
- **The revocation reason** is recorded only by the web service's `DELETE`.
  The other transports accept a reason but do not record it.
- **Verify** always checks the chain, and an expired certificate fails that
  check whatever `verify_expiration` says.
- **Install and uninstall** act on the host platformd runs on. Install writes
  the certificate files and does not refresh the host's trust bundle
  (`update-ca-certificates`).

### The revocation verdict of a verification

`revoked` answers only a request that sets `verify_revocation` (QUIC
`CheckRevoked`). The CA's own list and the revocation record in the object
store are both read; either one makes the certificate revoked. When neither
says so and one of them could not be read, or there is no source to read,
the request fails (gRPC `Unavailable`, REST 503, QUIC `StatusUnavailable`):
an unknown status is never answered as `revoked: false`. An object store that
refuses the record's name cannot hold the record: the CA's list then decides,
and without a CA the request fails. Without the flag
the wire still carries the bool's zero value, which is no verdict; the
JavaScript SDK leaves `revoked` out in that case.

### One certificate on every transport

The gRPC service is the reference shape for a certificate. Its `Certificate`
carries the subject, SANs (only when the certificate has any), validity,
status, key family, signature algorithm, `is_ca`, `max_path_len`, key usages,
extended key usages, the SHA-256 fingerprint, PEM, and DER when
`include_der` asks for it.

The daemon's QUIC handler speaks its own wire structs: a flat
`CAIssueRequest` with a string `key_algorithm`, and a `Certificate` with
unix-second times and string enums. That `Certificate` carries
`max_path_len`, `key_usage`, `ext_key_usage`, `fingerprint_sha256` and
`der`, and `CAGetRequest` takes `include_der`. The SDK's QUIC adapter
translates both directions for `IssueCertificate`, `GetCertificate` and
`SignCSR` (`sdk/go/transport/quic/ca_sign_csr.go`, value maps in
`sdk/go/transport/internal/cawire`). A key algorithm the gRPC service
refuses is refused by the SDK before anything is sent.

REST has one wire format for issue, sign-csr and get: the gRPC messages as
proto-JSON. `POST /api/v1/ca/certificates` takes an `IssueCertificateRequest`
(`{"request": {"subject": {...}, "sans": {...}, "key_algorithm":
"KEY_ALGORITHM_ECDSA_P256", ...}}`), `POST /api/v1/ca/sign-csr` takes a
`SignCSRRequest`, and both answer an `IssueCertificateResponse`.
`GET /api/v1/ca/certificates/{serial}` takes `include_pem` and `include_der`
as query parameters and answers a `GetCertificateResponse`. Field names may be
snake_case or camelCase.

Two servers serve these routes, and they differ only in framing:

| Server | Code | Reply |
|--------|------|-------|
| CA webservice | `pkg/webservice/v1/rest/ca` | the message inside the `{code, success, payload}` envelope |
| Daemon REST listener | `pkg/api/rest` | the message bare |

The SDK's REST adapter sends the message as it is and unwraps the envelope
when one is present, so the same client works against either server.
`TestCARESTWire_*` (`pkg/api/daemon/ca_rest_wire_parity_test.go`) drives
the SDK against both real handlers over one CA for issue, get and sign-csr,
including the refusals, and against the web service for revoke, renew and
verify, scopes included.

Revoke, renew and verify are proto-JSON on the web service too. Revoke and
renew are item operations: the serial travels in the path and only in the
path, and the body carries the rest of the request (`reason`, `delete_keys`;
`valid_days`, `preserve_sans`, `new_sans`). A serial that is not 1–40 hex
digits is refused with 400 before the CA is asked. Verify takes a
`VerifyCertificateRequest` (`certificate_pem` or `certificate_der`, both
base64 in proto-JSON) and answers a `VerifyCertificateResponse`.

The daemon REST listener still answers list, revoke, renew and verify with
its own flat JSON, and it revokes with `POST .../{serial}/revoke`. The SDK's
revoke, renew and verify claims follow the web service.

The MCP `ca_issue` tool takes the request flat — subject fields including
`address` and `postal_code`, SANs as `dns_names` / `ip_addresses` /
`email_addresses` / `uris`, and the key algorithm as a string under
`algorithm` — and `ca_get` takes `include_pem` and `include_der`. Both answer
with the gRPC service's own reply. The SDK's MCP adapter flattens
`IssueCertificate` (`sdk/go/transport/mcp/ca.go`). An `algorithm` the tool
does not know is refused, never issued as the default. One difference
remains: `ca_issue` defaults an unset `valid_days` to 365 where gRPC passes
0 (the CA's default). Both tools need the scope gRPC needs, from the `certs`
family (§4).

The numbers of the CA tools (`valid_days`, `max_path_len`, `extend_days` and
the `reason` of `ca_revoke`) are refused with `InvalidArgument`, by an error
that names the argument, when they are negative, a fraction, text or too large
for the field. A `reason` must be one of the values of `RevocationReason`.

`TestCACertificateParity` (`pkg/api/daemon/ca_transport_parity_test.go`)
issues and reads one fully populated certificate over every transport. It
requires each transport to return the gRPC service's certificate and to ask
the CA for the same certificate.

**On the web service, revocation is `DELETE .../{serial}`**, and that is what
the SDK sends.

### Issuing from a CSR

Issue certificate always generates the key: the CA creates a new key in
`store_type` and certifies it. `store_type` must name a real store —
`software` / `pkcs8` / empty, `tpm2` / `tpm`, `pkcs11`, `awskms`, `gcpkms`,
`azurekv`, `vault`, `quantum`, `frost`. Any other name is an invalid request;
it never falls back to a new software key. It takes no CSR: `csr_pem` is a
reserved field of `CertificateRequest`.

**Sign CSR** is the separate operation that certifies a key that already
exists — a key that never leaves a KMS or HSM. It takes only `csr_pem` and
`valid_days`, and every transport applies the same policy
(`issuance.SignCSR` in `pkg/ca/issuance`) before the CA is reached:

- The CSR's self-signature must verify.
- Its subject must be **one common name and nothing else**. `O`, `OU`, `C`,
  `serialNumber` or any other attribute is refused, and so is any SAN (DNS,
  IP, URI or email). The CA copies the subject and SANs into the
  certificate, and the platform's mTLS reads an identity from CN and a
  tenant from O.
- The common name must be the ID of a key the platform KMS holds, and the
  CSR's public key must equal that key's public key, read through the SDK
  KMS. A CSR for any other key, or one naming no KMS key, is refused.
- The usages are fixed, not requested: key usage `digitalSignature`, extended
  key usage **`codeSigning` only**. The certificate can never act as a TLS
  server or client identity.

A refused CSR is the caller's error: `InvalidArgument` / 400 /
`StatusInvalidArgument`. The flow is `platformctl kms key csr` then
`platformctl ca sign-csr` (see `cli.md`); the netboot fleet key is certified
this way.

---

## 3. ACME (RFC 8555)

`pkg/webservice/v1/router/acme.go` implements the protocol server. **REST only —
by specification, not as a gap.** ACME clients speak HTTP.

The base path is `/api/v1/acme`. The limits are fixed in
`ACMERouter.RegisterRoutes`; there is no configuration key for them.

| Route | Method | Purpose | Limit per client |
|---|---|---|---|
| `/directory` | `GET` | Service directory | 1000 / hour |
| `/new-nonce` | `GET`, `HEAD` | Anti-replay nonce | 1000 / minute |
| `/new-account` | `POST` | Account registration | 100 / hour, shared |
| `/account/{id}` | `POST` | Account management | 100 / hour, shared |
| `/key-change` | `POST` | Account key rollover | 100 / hour, shared |
| `/new-order` | `POST` | New certificate order | 500 / hour |
| `/orders` | `POST` | The account's orders | 100 / minute |
| `/order/{id}` | `POST` | Order state | 100 / minute |
| `/order/{id}/finalize` | `POST` | CSR submission | 500 / hour |
| `/authz/{id}` | `GET`, `POST` | Authorization state | 100 / minute |
| `/challenge/{id}` | `POST` | Challenge response | 100 / minute |
| `/cert/{id}` | `POST` | Certificate download | 100 / hour |
| `/revoke-cert` | `POST` | Revocation | 50 / hour |
| `/ca-bundle`, `/ca-bundle/{storeType}`, `/ca-bundle/{storeType}/{keyAlgo}` | `GET` | CA bundle | none: public trust material |

"Shared" means the three account routes draw on one limiter: a client that
spends its 100 requests on one of them has none left for the others. A client
is identified by `trustedca.ACMEClientID`: the account URL in the request's
JWS, or the client address when there is none.

The challenge types this platform's device enrollment relies on — `endorse-01`,
`enroll-01`, `device-attest-01` — are **go-xkms's** to implement; this repository
hosts the server. It offers the first two; it has no verifier for
`device-attest-01` yet, so `platformd` does not start when a web service with
ACME enabled lists that one, and the error names it ([acme.md](acme.md)).

---

## 4. Authorization

**`CAService` is in the gRPC scope catalog** with all 13 methods mapped onto
permissions go-qrdb registers. A permission outside go-qrdb's registry
cannot be held by any role, so these are the only names that can authorize:

| Methods | Permission |
|---------|------------|
| `InitCA` | `ca:create` |
| `SignCSR` | `ca:sign-csr` (wildcard-only: no role holds it by name, so only `ca:*` or `*:*` covers it) |
| `GetCAInfo`, `GetCABundle`, `GetCRL` | `ca:read` |
| `IssueCertificate`, `RenewCertificate` | `certs:generate` |
| `RevokeCertificate` | `certs:revoke` |
| `GetCertificate`, `VerifyCertificate` | `certs:read` |
| `ListCertificates` | `certs:list` |
| `InstallCACertificates`, `UninstallCACertificates` | `trust:write` (they change the system trust store) |

**Every `ca_*` MCP tool needs the scope of its gRPC twin:**

| MCP tool | Scope | gRPC twin |
|---|---|---|
| `ca_issue`, `ca_renew` | `certs:generate` | `IssueCertificate`, `RenewCertificate` |
| `ca_revoke` | `certs:revoke` | `RevokeCertificate` |
| `ca_get`, `ca_verify` | `certs:read` | `GetCertificate`, `VerifyCertificate` |
| `ca_list` | `certs:list` | `ListCertificates` |
| `ca_info`, `ca_crl`, `ca_bundle` | `ca:read` | `GetCAInfo`, `GetCRL`, `GetCABundle` |
| `ca_sign_csr` | `ca:sign-csr` | `SignCSR` (below) |

QUIC's operation catalog (`pkg/api/quic/opcode_permissions.go`) requires the
same scopes for the operations it maps, and
`TestQUICAuthzContract_ScopesMatchGRPC` pins the parity. No transport uses
`ca:write`: go-qrdb does not register it, so no role could hold it. A token without the scope is refused with
`AuthErrorPermissionDenied`. The map is `PlatformTools.MCPToolPermissions`
(`pkg/api/mcp/tool_permissions.go`) and `AuthorizationChecker`
(`pkg/api/mcp/authz.go`) enforces it; a tool absent from it is denied
(`AuthErrorToolNotClassified`).

The REST split below is by role and by public route, not by scope, so MCP
does not copy it: `ca_info`, `ca_crl` and `ca_bundle` need `ca:read` over MCP
although their REST routes are public.

ACME authenticates by its own protocol mechanisms (account keys, EAB) rather
than by platform tokens.

### Sign CSR needs `ca:sign-csr`, granted only to the platform admin

A code-signing certificate for a KMS key is what every netbooted device's
boot chain trusts, so Sign CSR has an admin-level scope of its own,
`ca:sign-csr`. **`certs:generate` does not grant it, and neither does `*:generate`**;
`ca:sign-csr`, `ca:*` and `*:*` do. Grant it to the platform admin only —
and remember that `ca:*` and `*:*` carry it.

Each transport's handler checks it itself and fails closed, so a transport
that authenticates without scopes cannot reach it:

| Transport | Allowed caller | Refused |
|---|---|---|
| REST, platformd listener (`/api/v1/ca/sign-csr`) | Platform token granting `ca:sign-csr`, through the listener's shared `ScopeGuard` (`RequireToken`) | No token, a token the validator rejects, or an operator client certificate alone → 401 (`ErrRouteUnauthenticated`); token without the scope, or no guard → 403 (`ErrRouteForbidden`) |
| REST, web service (`/api/v1/ca/sign-csr`) | Platform token granting `ca:sign-csr` | No token → 401; token without the scope → 403 (`ErrSignCSRScopeRequired`) |
| gRPC (TCP) | Platform token granting `ca:sign-csr` | mTLS or a legacy token alone → `PermissionDenied` |
| Unix (gRPC over the socket) | Root (uid 0), by peer credentials, or a platform token granting `ca:sign-csr` | Any other uid → `PermissionDenied` |
| QUIC | Platform token granting `ca:sign-csr` | Anything else, including an operator client certificate alone → `StatusPermissionDenied` |
| MCP (`ca_sign_csr`) | Platform token granting `ca:sign-csr` | Anything else, including an operator client certificate alone → refused |
| Embedded | Root, by the identity the embedder attaches through `ServiceRegistry.CallerContext`, or a context carrying a `ca:sign-csr` platform token | Any other uid, or no identity attached → `PermissionDenied` |

On QUIC and MCP an operator client certificate presented with no token
authenticates with `*:*`, which opens every other tool; sign-csr does not
count that grant (`tokenAuthorizedContext` in `pkg/api/quic`, the token
check in `MCPServiceProvider.CASignCSR`), so only a token's grant reaches
`issuance.AuthorizeSignCSR`, the one rule every transport shares.

`platformctl ca sign-csr` run as root on the platformd host therefore works
with no token configured; from anywhere else it needs a `ca:sign-csr` token.

The embedded transport runs no interceptors, so it cannot learn who is
calling; the embedder says so. platformctl's embedded host
(`pkg/api/daemon/embedded_host.go`), which serves both the desktop GUI's
standalone mode and a CLI context whose transport is `embedded`, attaches its
own process's credentials (`peercred.ContextWithProcessCredentials`, the PID
and effective UID and GID) to every call. In-process callers then hold exactly
what that process would hold as a Unix socket peer: a GUI or CLI running as
root may sign, and any other uid is refused. A registry with no `CallerContext` attaches
nothing, and sign-csr refuses every call that brings no token. None of this
reaches the network transports, which never use the embedded connection.

The embedded host brings up the node's CA the way `platformd serve` does,
through the same function, `daemon.AttachNodeCA`. It calls
`App.LoadOrInitCA`, which loads the CA from storage, or initializes it when
there is none yet, and then sets it as the daemon's CA service. A node with
no CA configured, or whose CA can be neither loaded nor initialized, still
hosts everything else. Its embedded registry still carries the CA service, so
every CA call, `ca sign-csr` included, answers `FailedPrecondition` with `ErrCANotInitialized`
("certificate authority not initialized"), not an unregistered method.
Authorization runs first, so a non-root caller is still refused sign-csr with
`PermissionDenied`.

`InitCA` hands the CA it brings up to the embedded QuicBaaS, as start-up does.
When the embedded QuicBaaS refuses that CA, `InitCA` fails with `Internal`
(`embedded QuicBaaS refused the CA: ...`) and nothing stays published.
`App.ActivateCA` sets `App.CA` only after the embedded QuicBaaS accepted the
CA, so `App.CA` keeps what it held. It puts the embedded ceremony CA back to
what it was, and the daemon's CA holder is not set. Every CA reader
then agrees that there is no new CA: heartbeat, NTS, the ceremony, gRPC, REST,
QUIC, attestation and boot delivery. A retried `InitCA` loads the stored CA
and hands it to the embedded QuicBaaS again.

### REST is split, and the privileged half is gated on `admin`

`POST/GET /api/v1/ca/certificates` and `GET/DELETE
/api/v1/ca/certificates/{serial}` require an authenticated caller holding
`admin`. Issuance and revocation are privileged, and the list of
certificates this CA has issued is an inventory of every identity on the
platform. `POST /api/v1/ca/sign-csr` is in the same gated half and in
addition requires `ca:sign-csr` (above).

Renew, revoke, verify, init and the two trust routes are in the gated half
and each also takes the scope of its gRPC twin:

| Route | Scope |
|---|---|
| `POST /api/v1/ca/certificates/{serial}/renew` | `certs:generate` |
| `DELETE /api/v1/ca/certificates/{serial}` | `certs:revoke` |
| `POST /api/v1/ca/certificates/verify` | `certs:read` |
| `POST /api/v1/ca/init` | `ca:create` |
| `POST /api/v1/ca/trust/install`, `POST /api/v1/ca/trust/uninstall` | `trust:write` |

Under platform-token auth a request with no token is refused with 401 and a
token without the scope with 403, before the handler runs. Under the legacy
JWT handler the role gate alone applies, because its sessions carry roles,
not scopes. Devices, VPN and the provisioning gateway are scoped the same
way. Sign CSR differs: its handler checks its scope itself and fails closed.

`GET /api/v1/ca/bootstrap`, `GET /v1/ca/bootstrap`, `/ca/crl`, `/ca/bundle`, `/ca/root`,
`/ca/intermediate` and `/ca/info` stay **public**, and must: the
trust-bootstrap fetch exists to serve a client that does not trust this
platform yet, RFC 5280 relying parties retrieve a CRL anonymously, and the
rest is the CA's own chain — already presented on every TLS handshake.

The split is `CARouter.RegisterRoutes` (gated) versus
`CARouter.RegisterPublicRoutes` and `CARouter.RegisterCanonicalRoutes`
(ungated), asserted exactly in both
directions by `pkg/webservice/v1/rest/ca/router_test.go`. Nothing that
mutates CA state and nothing that enumerates issued certificates may join
the public half. **This does not change the gRPC or MCP positions above.**

---

## 5. Status and error mapping

| QUIC byte | Name | REST | CA cause |
|---|---|---|---|
| `0x00` | `StatusOK` | 200; 201 for issue and sign-csr | — |
| `0x01` | `StatusInvalidRequest` | 400 | Payload that does not decode |
| `0x02` | `StatusNotFound` | 404 | Unknown serial, an empty CA bundle; on `/ca/root` and `/ca/intermediate` also a CA that does not hold that certificate |
| `0x03` | `StatusUnauthorized` | 401 | Token missing or invalid |
| `0x04` | `StatusInternalError` | 500 | Signing or keystore failure |
| `0x07` | `StatusPermissionDenied` | 403 | Missing scope; Sign CSR without `ca:sign-csr` |
| `0x09` | `StatusInvalidArgument` | 400 | Missing common name or serial, unknown store type or key algorithm, a CSR the Sign CSR policy refuses |
| `0x0A` | `StatusUnavailable` | 503 | CA not wired into the daemon, or not initialised; over QUIC also a list with no certificate store, and a renewal whose key stores are unavailable |
| `0x0B` | `StatusNotImplemented` | 501 on the daemon listener, 500 on the web service | The CA does not support a CRL |

`POST /api/v1/ca/init` with `force` on an initialised CA answers 409. Over
gRPC, a call to a CA that is not initialised answers `FailedPrecondition`, and
`GetCRL` on a CA that does not support a CRL answers `Unimplemented`.

ACME authenticates by its own protocol mechanisms (account keys, EAB) rather
than by platform tokens, so the token rows above do not apply to it. A 429 on
an ACME route is the rate limiter (§3) doing its job, not a fault.

---

## 6. Versioning

Platform routes under `/api/v1`; gRPC package `platform.v1`. ACME routes follow
RFC 8555's own directory-driven shape and are not versioned by the platform.
Nothing deprecated.
