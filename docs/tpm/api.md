# Physical TPM 2.0 — API

> **Status: NORMATIVE** · Scope: TPM and device-identity routes on every transport · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> One row per capability across all six transports. A transport that does not
> carry a capability is written `MISSING`, never omitted.

---

## 1. The six transports

`sdk/go/protocol.go` declares six: `ProtocolEmbedded`, `ProtocolUnix`,
`ProtocolGRPC`, `ProtocolREST`, `ProtocolQUIC`, `ProtocolMCP`. **Unix is gRPC
over a Unix domain socket**, so gRPC and Unix share a column. Framing, status
bytes and the category-opcode rule are in
[`docs/daemon/api.md`](../daemon/api.md) §4 and are not repeated here.

| Surface | Where |
|---|---|
| gRPC | `TPMService`, **31 RPCs** (`pkg/api/grpc/proto/tpm.proto`); `IDevIDService`, **20 RPCs** (`idevid.proto`) |
| Embedded | `ServiceRegistry.TPM` (`platformv1.TPMServiceServer`) and `ServiceRegistry.IDevID` — the embedded adapter dispatches gRPC method strings, so **embedded coverage equals gRPC coverage exactly** |
| REST | web service: `/api/v1/tpm` (`pkg/webservice/v1/rest/tpm/router.go`) and `/api/v1/idevid` (`pkg/webservice/v1/rest/idevid/router.go`); daemon REST listener: `/api/v1/tpm` (`pkg/api/rest/tpm_handlers.go`, mounted by `RESTServer.SetTPMHandlers`) and `POST /api/v1/idevid/ldevid` (`pkg/api/daemon/rest_idevid_ldevid.go`) |
| QUIC | category opcode `OpTPM2Category` = **`0x99`**, sub-opcode in `payload[0]` (`pkg/api/quic/tpm_handlers.go`); device identity uses **top-level** opcodes `0x56`–`0x5F`, `0x6B`–`0x6E`, `0x78`–`0x7B` |
| MCP | 31 `platform_tpm_*` tools (`pkg/api/mcp/tpm_tools.go`) plus 17 `idevid_*` / `iak_*` tools (`idevid_tools.go`, `ldevid_tools.go`) |

**Two REST servers serve `/api/v1/tpm`.** The web service mounts its router;
platformd's own REST listener mounts `restapi.TPMHandlers`. On the daemon
listener every route needs a platform bearer token granting the scope in §9.
**Every daemon-listener route calls one RPC of the daemon's `TPMService`** —
the same `TPMGRPCService` that gRPC, Unix and embedded call, with no TPM logic
of its own — and speaks the SDK wire contract, so both SDK REST adapters work
against it (`TestTPMRoutesServeTheSDKContract`,
`pkg/api/rest/tpm_handlers_test.go`; `TestTPMQuoteParity_*`,
`pkg/api/daemon/tpm_quote_transport_parity_test.go`):

- The request is the RPC's request message. The body is protojson, with either
  the camelCase JSON name (the JavaScript SDK) or the proto name (the Go SDK)
  of each field, and enums given by name or number. An empty body is the empty
  request.
- Query parameters and path parameters set fields of the same message, by
  either name: a `uint32` handle or index in decimal or `0x` hex, an enum by
  name or number, a bool, a string, and one parameter per element of a
  repeated field (`?indices=0&indices=7`). A path parameter wins over a query
  parameter of the same name. A field of a nested message takes a dotted path
  (`a.b`); bytes and whole messages travel only in the body.
- **A field the message does not have is `400`, never a silent default** — in
  the body (`ErrInvalidRequestBody`, `unknown field "x"`) or as a parameter
  (`ErrInvalidQueryParameter`). So is a parameter that does not parse, or a
  single-valued field given twice. The TPM service is not called.
- The reply is the bare protojson response message, with camelCase keys and
  every field present. An RPC error is the standard error envelope, its status
  mapped from the gRPC code.

The path-parameter forms the JavaScript SDK calls are
`DELETE /tpm/{ek,srk,ak}/{handle}` and `GET`/`PUT`/`DELETE /tpm/nvram/{index}`;
the Go SDK sends the key deletes to `DELETE /tpm/{ek,srk,ak}` with the
fields in the body, and the NV reads, writes and undefines to the same
`/tpm/nvram/{index}` routes, the other fields (password, offset, size, data)
in the body. `POST /tpm/nvram` defines an index. `GET /tpm/pcrs` (parameters) and `POST /tpm/pcrs`
(body) both call `GetPCRs`. `POST /tpm/activate-credential` calls
`TPMService.ActivateCredential` (`credentialBlob`, `encryptedSecret` →
`secret`) under `tpm:write`, its gRPC twin's scope. The IDevID-shaped body
(`credential_blob`, `secret`) is a `400`.
`POST /tpm/certify` calls `TPMService.Certify` under `tpm:read`.
`GET /tpm/capabilities` and `GET /tpm/platform` call `GetCapabilities` and
`GetPlatformAttributes` under `tpm:read`; `POST /tpm/pcrs/extend` calls
`ExtendPCR` under `tpm:write`. The routes with no `TPMService` RPC behind
them — `csr/idevid` and `POST /tpm/iak` — are not served by the daemon
listener. The daemon listener's
`/tpm/idevid*`, `/tpm/iak*` and `/tpm/device/attributes`
routes are its device-identity routes (`pkg/api/daemon/rest_idevid.go`), not
`TPMHandlers`. The cells in §3–§8 name the web service routes.

---

## 2. Sub-opcode reference for the `0x99` category

The first payload byte selects the operation. Full constant list in
[engineering.md](engineering.md) §7.

| Sub-op | Constant | Sub-op | Constant |
|---|---|---|---|
| `0x01` | `SubOpTPM2Info` | `0x12` | `SubOpTPM2ExtendPCR` |
| `0x02` | `SubOpTPM2Provision` | `0x13` | `SubOpTPM2EventLog` |
| `0x03` | `SubOpTPM2Clear` | `0x14` | `SubOpTPM2Random` |
| `0x04` | `SubOpTPM2GetEK` | `0x15` | `SubOpTPM2Seal` |
| `0x05` | `SubOpTPM2CreateEK` | `0x16` | `SubOpTPM2Unseal` |
| `0x06` | `SubOpTPM2DeleteEK` | `0x17` | `SubOpTPM2Capabilities` |
| `0x07` | `SubOpTPM2GetEKCert` | `0x18` | `SubOpTPM2NVRead` |
| `0x08` | `SubOpTPM2ImportEKCert` | `0x19` | `SubOpTPM2NVWrite` |
| `0x09` | `SubOpTPM2GetSRK` | `0x1A` | `SubOpTPM2NVDelete` |
| `0x0A` | `SubOpTPM2CreateSRK` | `0x1B` | `SubOpTPM2NVList` |
| `0x0B` | `SubOpTPM2DeleteSRK` | `0x1C` | `SubOpTPM2IDevIDCSR` |
| `0x0C` | `SubOpTPM2GetIAK` | `0x1D` | `SubOpTPM2LDevIDCSR` |
| `0x0D` | `SubOpTPM2CreateIAK` | `0x1E` | `SubOpTPM2PlatformAttrs` |
| `0x0E` | `SubOpTPM2DeleteIAK` | `0x1F` | `SubOpTPM2GetIDevID` |
| `0x0F` | `SubOpTPM2Quote` | `0x20` | `SubOpTPM2MakeCred` |
| `0x10` | `SubOpTPM2VerifyQuote` | `0x21` | `SubOpTPM2ActivateCred` |
| `0x11` | `SubOpTPM2ReadPCRs` | `0x22` | `SubOpTPM2Certify` |

`0x23` is `SubOpTPM2IDevIDChain`.

`0x1D` and `0x23` never reach the TPM2 handler:
`QUICServiceHandler.handleTPM2Category` intercepts them and routes to the IDevID
service, because LDevID issuance is CA-backed and the chain is checked against
the platform's trust anchors.

---

## 3. Device and lifecycle

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded |
|---|---|---|---|---|---|
| TPM info | `GET /api/v1/tpm/info` | `Info` | `0x99` · `0x01` | `platform_tpm_info` | ✅ |
| Provision | `POST /api/v1/tpm/provision` | `Provision` | `0x99` · `0x02` | `platform_tpm_provision` | ✅ |
| Clear | `POST /api/v1/tpm/clear` | `Clear` | `0x99` · `0x03` | `platform_tpm_clear` | ✅ |
| Capabilities | `GET /api/v1/tpm/capabilities` | `GetCapabilities` | `0x99` · `0x17` | `platform_tpm_capabilities` | ✅ |
| Platform attributes | `GET /api/v1/tpm/platform` | `GetPlatformAttributes` | `0x99` · `0x1E` | `platform_tpm_platform` | ✅ |

**Capabilities and platform attributes have one reader (`pkg/api/tpmattrs`).**
gRPC, Unix, embedded and both REST servers reach it through `TPMService`;
QUIC `0x17` / `0x1E` and MCP `platform_tpm_capabilities` /
`platform_tpm_platform` call it directly, so every transport returns the same
fields. Capabilities are `algorithms`, `commands` and `ecc_curves`
(`TPM2_GetCapability`); a list the TPM refuses fails the call with
`FailedPrecondition` naming the list. Platform attributes are `device`,
`is_fips`, `pcr_extended`, `can_seal`, `is_simulator`, `manufacturer` and the
`ek`, `srk` and `iak` key references (`handle`, `algorithm`). That call never
fails on a partly provisioned TPM: an attribute the TPM cannot report is
false or empty, and a key that is not provisioned is absent (a null message
on gRPC and REST, a nil field on QUIC, missing `<key>_handle` /
`<key>_algorithm` keys on MCP).

**`Info` returns two views of the same thing.** `Properties["info"]` is
go-xkms's verbatim multi-line report; `Manufacturer`, `MaxNvramSize`,
`FipsMode`, `Capabilities` and the NV index list are the structured, canonical
fields. Parse the structured fields. If the underlying `FixedProperties` read
fails the call still succeeds with the text fallback and empty structured
fields — check for an empty `Manufacturer` before trusting them.

**`Info` reports the TPM version and the allocated PCR banks on every
transport.** The version is `TPM_VERSION_2_0` on gRPC/Unix and REST and the
string `"2.0"` (`tpmattrs.Version`) on QUIC (`version`), MCP (`version`) and
`platformctl tpm info -o json`. The PCR banks come from one reader,
`tpmattrs.ActivePCRBanks`, which reads PCR 0 of every bank the TPM allocates:
`PcrBanks` (`PCR_BANK_SHA1`, `PCR_BANK_SHA256`, ...) on gRPC/Unix and REST, and
lower-case hash names (`sha1`, `sha256`, ...) in `pcr_banks` on QUIC, MCP and
the CLI. Like the `FixedProperties` fields this read fails soft: a TPM that
refuses it returns an empty bank list and the call still succeeds.

**`Info` also publishes the configured SRK handles**, so a client probes the real
handle instead of assuming the default. Every transport carries the same two
keys, as `0x%08X` strings, built by `tpmsrk.InfoProperties`: `platform_srk_handle`
(`tpm.platform-srk.srk-handle`, default `0x81000002`) and `ssrk_handle`
(`tpm.ssrk.handle`, default `0x81000001`). They are in `Properties` on gRPC/Unix,
REST (`properties`) and QUIC, and top-level keys of the MCP `platform_tpm_info`
result. `platformctl tpm status` uses `platform_srk_handle` for its PlatformSRK
row.

Request/response schemas: `TPMInfoRequest`/`TPMInfoResponse`,
`TPMProvisionRequest` (`owner_password`, `endorsement_password`, `create_ek`,
`create_srk`, `create_ak`, plus optional `KeyAttributes` for each) /
`TPMProvisionResponse` (`status`, `ek_public`, `srk_public`, `ak_public`,
`ek_certificate`), `TPMClearRequest` (`owner_password`, `confirm`) /
`TPMClearResponse` (`status`).

**Provision and Clear act on `owner_password`.** Provision ignores its other
request fields.
Provision sets only `status` in its reply; read the keys with the calls in §4.
Clear presents `owner_password` as the lockout hierarchy auth.

---

## 4. Keys

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded |
|---|---|---|---|---|---|
| Get EK | `GET /api/v1/tpm/ek` | `GetEK` | `0x99` · `0x04` | `platform_tpm_ek` | ✅ |
| Create EK | `POST /api/v1/tpm/ek` | `CreateEK` | `0x99` · `0x05` | `platform_tpm_ek_create` | ✅ |
| Delete EK | `DELETE /api/v1/tpm/ek` | `DeleteEK` | `0x99` · `0x06` | `platform_tpm_ek_delete` | ✅ |
| Get EK certificate | `GET /api/v1/tpm/ek/certificate` | `GetEKCertificate` | `0x99` · `0x07` | `platform_tpm_ek_cert` | ✅ |
| Import EK certificate | `POST /api/v1/tpm/ek/certificate` | `ImportEKCertificate` | `0x99` · `0x08` | `platform_tpm_ek_import_cert` | ✅ |
| Get SRK | `GET /api/v1/tpm/srk?handle=` | `GetSRK` | `0x99` · `0x09` | `platform_tpm_srk` (`handle` arg) | ✅ |
| Create SRK | `POST /api/v1/tpm/srk` | `CreateSRK` | `0x99` · `0x0A` | `platform_tpm_srk_create` | ✅ |
| Delete SRK | `DELETE /api/v1/tpm/srk` | `DeleteSRK` | `0x99` · `0x0B` | `platform_tpm_srk_delete` | ✅ |
| Get AK / IAK | `GET /api/v1/tpm/ak` | `GetAK` | `0x99` · `0x0C` (`GetIAK`) | `platform_tpm_iak` | ✅ |
| Create AK / IAK | `POST /api/v1/tpm/ak` | `CreateAK` | `0x99` · `0x0D` (`CreateIAK`) | `platform_tpm_iak_create` | ✅ |
| Delete AK / IAK (refused, §8) | `DELETE /api/v1/tpm/ak`; daemon listener also `DELETE /api/v1/tpm/ak/{handle}` | `DeleteAK` | `0x99` · `0x0E` (`DeleteIAK`) | `platform_tpm_iak_delete` | ✅ |

**AK and IAK are the same key under two names.** gRPC and REST say `ak`; QUIC
and MCP say `iak`. A client author who learns one transport will not find the
capability on the other by name. Recorded in [engineering.md](engineering.md)
§13.

**`GetSRK` dispatches on the requested persistent handle, on every transport.**
The platform has two storage root keys and they are different keys: the
storage-hierarchy SSRK and the platform-hierarchy PlatformSRK that parents the
Platform KeyStore. All six transports resolve a handle identically, through the
single dispatch in `pkg/api/tpmsrk`:

| requested handle | resolves to |
|---|---|
| absent, or `0` | SSRK |
| `0x81000001` | SSRK |
| `0x81000002` | PlatformSRK |
| the configured `tpm.platform-srk.srk-handle` | PlatformSRK |
| the configured `tpm.ssrk.handle` | SSRK |
| anything else | **not found** — never a fall-through to the SSRK |

Each transport carries the handle in its own idiom: REST as the `?handle=`
query parameter (hex or decimal), gRPC/Unix in `GetSRKRequest.handle`, QUIC in
the `0x99` · `0x09` payload, MCP as the `handle` tool argument. A malformed
handle is rejected rather than defaulted, because `0` is itself a meaningful
handle: defaulting it would answer with the SSRK, which is a key the caller did
not ask for.

**The default handles and the configured handles both resolve.** The dispatch
matches the defaults `0x81000001` / `0x81000002` and the handles the daemon is
configured with, which `Info` publishes (above). A request for any other handle is
not found even when that key exists. The response carries the handle the key
actually occupies (the configured one), so a caller that compares it against
the default it requested will misfire on any deployment that overrides it —
read the handle from `Info` instead.

Key algorithms across all transports: `RSA-2048`, `RSA-3072`, `RSA-4096`,
`ECDSA-P256`, `ECDSA-P384`, `ECDSA-P521` (`KeyAlgorithm` in
`sdk/go/services/tpm/types.go`).

**The create calls build the key `tpm.ek`, `tpm.ssrk` and `tpm.iak`
configure.** The gRPC request fields of `CreateEK`, `CreateSRK` and `CreateAK`
are ignored, and the reply carries `status` and `handle` only; read the public
key with the matching get.

---

## 5. Sealing, PCRs, attestation, entropy

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded |
|---|---|---|---|---|---|
| Seal | `POST /api/v1/tpm/seal` | `Seal` | `0x99` · `0x15` | `platform_tpm_seal` | ✅ |
| Unseal | `POST /api/v1/tpm/unseal` | `Unseal` | `0x99` · `0x16` | `platform_tpm_unseal` | ✅ |
| Read PCRs | `GET /api/v1/tpm/pcrs`, `POST /api/v1/tpm/pcrs` | `GetPCRs` | `0x99` · `0x11` | `platform_tpm_pcrs` | ✅ |
| Extend PCR | `POST /api/v1/tpm/pcrs/extend` | `ExtendPCR` | `0x99` · `0x12` | `platform_tpm_pcr_extend` | ✅ |
| Quote (TLS only — bound, see below) | `POST /api/v1/tpm/quote` | `Quote` (refused over Unix) | `0x99` · `0x0F` | `platform_tpm_quote` (refused over stdio) | refused — no TLS |
| Verify quote | `POST /api/v1/tpm/quote/verify` | `VerifyQuote` | `0x99` · `0x10` | `platform_tpm_verify_quote` | ✅ |
| Certify | `POST /api/v1/tpm/certify` | `Certify` | `0x99` · `0x22` | `platform_tpm_certify` | ✅ |
| Event log | `GET /api/v1/tpm/eventlog` | `GetEventLog` | `0x99` · `0x13` | `platform_tpm_eventlog` | ✅ |
| Get random | `POST /api/v1/tpm/random` | `GetRandom` | `0x99` · `0x14` | `platform_tpm_random` | ✅ |

`POST /api/v1/tpm/pcrs` is an alias of the `GET` route that takes the index
list and bank selection in a body. Both dispatch to the same handler.

**Certify has one implementation (`pkg/api/tpmcertify`).** gRPC, Unix,
embedded and both REST servers reach it through `TPMService.Certify`; QUIC
`0x22` and MCP `platform_tpm_certify` call `tpmcertify.Certify` directly. It
calls the SDK's `TrustedPlatformModule.CertifyKey` (re-exported in
`sdk/go/xkms`), so the IAK signs a `TPMS_ATTEST` naming the key. The request
is `key_handle`, `key_password` (the key's authValue, empty for none) and
`nonce`. The handle must be persistent (`0x81000000`–`0x81FFFFFF`) and the
nonce at most 64 bytes: a zero handle, a transient handle or a longer nonce
is `InvalidArgument` and the TPM is not called. A handle the TPM does not
hold is `NotFound`, a daemon without a TPM is `Unavailable`, and any other
TPM failure is `Internal`. The configured IDevID is certified under its admin
policy. The reply carries `certify_info` (the `TPMS_ATTEST` bytes),
`signature`, `signature_algorithm` (its x509 name), `certify_info_signature`
(the marshalled `TPMT_SIGNATURE`), `attesting_key_public` and
`attested_key_public` (PKIX DER), the TPM public areas of both keys, and the
`nonce`. Every transport returns the same attestation and the same refusals
(`TestTPMCertifyParity_*`, `pkg/api/daemon/tpm_certify_parity_test.go`).

**PCR extend has one validator (`pkg/api/tpmpcr`).** gRPC `ExtendPCR` (and
so Unix, embedded and both REST servers), QUIC `0x12` and MCP
`platform_tpm_pcr_extend` all call `tpmpcr.Extend`: the index must be 0–23
and the data non-empty (both `InvalidArgument`, and the TPM is not touched),
and the bank defaults to `sha256`. The request is `index`, `hash_alg` and
`data` (`ExtendPCRRequest`; `hashAlg` in the REST body, `pcr_index`,
`hash_alg` and base64 `data` in the MCP arguments, and `hash_alg` in
`TPM2ExtendPCRRequest` on QUIC); a successful extend
answers `success: true` with `PCR <index> extended` (`tpmpcr.ExtendedMessage`)
on every transport — gRPC's `status`, QUIC's `TPM2StatusResponse` and the MCP
result's `success` / `message`.
On gRPC a daemon without a TPM is `Unavailable` and a TPM failure is
`Internal`. Every transport is scoped `tpm:write` (`TestTPMParity_ExtendPCR`,
`pkg/api/daemon/tpm_attrs_parity_test.go`).

**The SDK reaches `GetCapabilities`, `GetPlatformAttributes` and `ExtendPCR`
over QUIC and MCP.** The SDK QUIC adapter routes them onto `0x99` ·
`0x17` / `0x1E` / `0x12` (`sdk/go/transport/quic/tpm_attrs.go`) and shares the
server's wire bodies through `sdk/go/wire/quicwire/tpm_attrs.go`: the two reads
send the sub-opcode alone, `ExtendPCR` sends `TPM2ExtendPCRRequest`, and the
replies decode into the proto messages — `ecc_curves`, the key references and
an absent key as a nil field included. The SDK MCP adapter routes them onto
`platform_tpm_capabilities`, `platform_tpm_platform` and
`platform_tpm_pcr_extend` (`sdk/go/transport/mcp/tpm_attrs.go`): `ExtendPCR`
sends `pcr_index`, `hash_alg` and base64 `data`, the tool's `success` /
`message` become the reply's `status`, and the `<key>_handle` /
`<key>_algorithm` pairs fold back into `ek`, `srk` and `iak`.

**A quote is bound to the connection it is requested over.** The node
never quotes the nonce as sent: it derives the TLS exporter binding of the
connection the request arrived on, quotes `SHA-256(nonce ‖ channel_binding)`
and returns `channel_binding` so the caller can check the echo against its own
connection. A request with no TLS state (Unix, embedded, MCP over stdio, plain
HTTP) is refused with `ErrChannelBindingRequired` before the TPM is touched.
The SDK `tpm` client checks the echo with `sdk/go/quotebind` and refuses a
quote bound elsewhere (`quotebind.ErrQuoteNotBound` inside `ErrQuoteFailed`).
`VerifyQuote` takes the same optional `channel_binding` to recompute the
qualifying data; a passing verify is not channel proof. The contract and its
tests are in [attestation/api.md](../attestation/api.md) §5.1a.

**A quote is verified under the scheme it declares.** `Quote` returns
`signature_algorithm`, the IAK's TPMT_SIGNATURE scheme as an
`x509.SignatureAlgorithm` name (`SHA256-RSAPSS`, `SHA256-RSA`,
`ECDSA-SHA256`), read from the IAK key attributes with
`vm.QuoteSignatureAlgorithm` before the TPM is asked to sign. An IAK that
declares no scheme is refused (gRPC `FailedPrecondition`) and no quote is
taken. `VerifyQuote` takes `signature_algorithm` back on every transport —
REST and gRPC/Unix through the proto field (`signatureAlgorithm` in the REST
protojson body), QUIC `TPM2VerifyQuoteRequest.signature_algorithm`, MCP
`platform_tpm_verify_quote` argument `signature_algorithm` — and checks the
signature with `vm.VerifyQuoteSignatureWithAlgorithm`. A missing, unknown or
mismatched scheme returns `verified: false` with
`signature_verification_failed: …`; the scheme is never inferred from the key
type.

Schemas: `SealRequest` (`data`, `cn`, `parent_handle`, `parent_password`,
`password`, `pcr_indices`, `pcr_bank`, `overwrite`) / `SealResponse`
(`status`, `sealed_data`, `public_key`, `private_key`); `UnsealRequest`
(`cn`, `parent_handle`, `parent_password`, `password`, `pcr_indices`,
`pcr_bank`) / `UnsealResponse` (`status`, `data`); `QuoteRequest`
(`ak_handle`, `ak_password`, `pcr_indices`, `pcr_bank`, `nonce`) /
`QuoteResponse` (`status`, `quote`, `signature`, `pcr_values`, `event_log`,
`channel_binding`, `signature_algorithm`); `VerifyQuoteRequest` carries the
required `signature_algorithm` and an optional `channel_binding`.

The TPM service reads a part of these messages:

- **Seal** uses `data`, `cn` (default `platform-sealing-key`), `password`,
  `pcr_indices` and `pcr_bank` (default SHA-256). The parent is always the
  Shared SRK. The reply carries `status` and `sealed_data`.
- **Unseal** uses `cn` (required) and `password`. The reply carries `data`.
- **Quote** uses `pcr_indices` and `nonce`. The reply carries every field but
  `status` and `pcr_values`.
- **VerifyQuote** ignores `expected_pcrs`: it does not compare PCR values.

**`ak_public` names the key that signed the quote, on every transport.** It is
the attestation key's PKIX DER — the `ak_public` proto field on REST and
gRPC/Unix (`akPublic` in the protojson body), raw bytes in QUIC
`TPM2VerifyQuoteRequest.ak_public`, and the base64 `platform_tpm_verify_quote`
argument `ak_public` on MCP. Left empty, the platform IAK verifies. The MCP
service provider (`MCPServiceProvider`) serves
the quote tools on the same `TPMGRPCService` as gRPC, so there is one quote
path and one verifier (`pkg/api/daemon/tpm_quote_tools.go`).

**The SDK `tpm` client reaches `Quote` and `VerifyQuote` on every transport.**
The SDK QUIC adapter routes both onto `0x99` · `0x0F` / `0x10`
(`sdk/go/transport/quic/tpm_quote.go`), encoding the `quicwire.TPM2Quote*`
bodies the server decodes, so `ak_public`, `channel_binding` and
`signature_algorithm` arrive on QUIC as they do on gRPC. The SDK MCP adapter
routes both onto `platform_tpm_quote` / `platform_tpm_verify_quote`
(`sdk/go/transport/mcp/tpm_quote.go`); the verify arguments are the proto's own
JSON names. Over Unix, MCP and embedded the SDK refuses `Quote` with
`transport.ErrChannelBindingUnavailable` inside `ErrQuoteFailed` and the TPM is
not touched; `VerifyQuote` works there. The
cross-transport tests are `pkg/api/daemon/tpm_quote_transport_parity_test.go`.

**There is no `platform_policy` field on `SealRequest` on any transport.**
Sealing under the platform PCR policy is a server-side property of how the
parent key was created, not a per-request option. The CLI's `--policy` flag has
nowhere to go (see [cli.md](cli.md) §6).

**QUIC bounds:** random requests are capped at 1024 bytes
(`ErrTPM2InvalidNumBytes`); the PCR index of an extend must be 0–23
(`tpmpcr.ErrInvalidIndex`). Payloads are capped at `MaxPayloadSize` (16 MiB) —
see [`docs/daemon/api.md`](../daemon/api.md) §4.

---

## 6. NVRAM

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded |
|---|---|---|---|---|---|
| **Define NV index** | `POST /api/v1/tpm/nvram` | `DefineNVRAM` | `MISSING` | `MISSING` | ✅ |
| Read NV index | `GET /api/v1/tpm/nvram/{index}` | `ReadNVRAM` | `0x99` · `0x18` | `platform_tpm_nv_read` | ✅ |
| Write NV index | `PUT /api/v1/tpm/nvram/{index}` | `WriteNVRAM` | `0x99` · `0x19` | `platform_tpm_nv_write` | ✅ |
| Undefine NV index | `DELETE /api/v1/tpm/nvram/{index}` | `UndefineNVRAM` | `0x99` · `0x1A` | `platform_tpm_nv_delete` | ✅ |
| List NV indexes | `GET /api/v1/tpm/info` (`nvIndexes`) | `Info` (`nv_indexes`) | `0x99` · `0x1B` | `platform_tpm_nv_list` | ✅ (`Info`) |

**Neither QUIC nor MCP can define an NV index.** Both can read, write and delete
one but cannot create it; a QUIC- or MCP-only client must have the index defined
for it through REST, gRPC or embedded.

**Every transport lists the defined indexes.** QUIC `0x1B`, MCP
`platform_tpm_nv_list` and the `nv_indexes` field of `Info` all read the TPM's
`FixedProperties().NVIndexes` and carry the same five fields per index
(`handle`, `type`, `size`, `auth_read`, `auth_write`). The one difference is
the failure: QUIC and MCP fail the call when the fixed properties cannot be
read, while `Info` succeeds with an empty list (§3).

Read, write and undefine share one implementation (`pkg/api/tpmnv`) on gRPC,
REST (through the gRPC service), QUIC and MCP, so validation and the
auth-hierarchy behaviour are identical on every transport: the index's own
public attributes select AUTHREAD / OWNERREAD / PPREAD. Index 0 and empty
write data are `InvalidArgument`, a TPM with no transport is `Unavailable`,
a read `size` of 0 reads from `offset` to the end of the index, and a `size`
past the end of the index stops at the end. A read `offset` at or past the end
of the index is `InvalidArgument` (`tpmnv.ErrOffsetPastEnd`). Offsets are 16-bit: gRPC and REST refuse an `offset`
above 65535 with `InvalidArgument` (`ErrNVOffsetOutOfRange`).
The MCP tools take `index`, `size`, `offset` and `password` (read), `index`,
`data`, `offset` and `password` (write), and `index` and `parent_password`
(delete) — the same fields as the proto and the QUIC structs.

**NV bounds.** `pkg/api/tpmnv` also refuses, with `InvalidArgument` and before
the TPM is touched, an index outside the NV handle range
`0x01000000`–`0x01FFFFFF` (`tpmnv.CheckIndex`) on read, write and undefine, and
a write whose offset plus data length runs past the 65535-byte NV offset space
(`tpmnv.CheckSpan`), so no chunk of it is written. A read needs no span check:
it is clamped to the index. gRPC `DefineNVRAM` applies the same index check
and refuses a `size` above 65535.

**REST NV routes.** The web service serves read, write and undefine only on
`/api/v1/tpm/nvram/{index}`, behind the admin gate like every `/tpm` route. The
index comes from the path (decimal or `0x` hex; one that does not parse is
`400`) and wins over any `index` in the body; the optional JSON body carries
the rest of the request — `password`, `offset`, `size` for a read, `data`,
`offset`, `password` for a write, `password`, `parentPassword` for an
undefine. A malformed body
is `400`.

---

## 7. Credential activation

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded |
|---|---|---|---|---|---|
| MakeCredential | `POST /api/v1/tpm/make-credential` | `MakeCredential` | `0x99` · `0x20` | `platform_tpm_make_credential` | ✅ |
| ActivateCredential (TPMService) | `POST /api/v1/tpm/activate-credential` | `ActivateCredential` | `0x99` · `0x21` | `platform_tpm_activate_credential` | ✅ |
| ActivateCredential (IDevIDService) | `POST /api/v1/idevid/activate-credential` | `IDevIDService.ActivateCredential` | `0x6E` (`OpActivateCredential`) | `activate_credential` | ✅ |

**The MakeCredential/ActivateCredential pair is the proof-of-possession step in
device enrollment**. On REST both servers serve the TPMService pair at
`POST /api/v1/tpm/make-credential` (`akName`, `secret`, `ekCert`, `iakPub` →
`credentialBlob`, `encryptedSecret`, `secret`) and
`POST /api/v1/tpm/activate-credential` (`credentialBlob`, `encryptedSecret` →
`secret`), each calling the RPC of the same name. A missing `credentialBlob`
or `encryptedSecret` is `400` and the TPM is not called. The Go SDK's REST
adapter maps both RPCs; the JavaScript SDK reaches only the IDevID
ActivateCredential, the one under `/api/v1/idevid`.

`TPM2MakeCredentialRequest` (QUIC) takes `ak_name`, `secret`, `ek_cert`,
`iak_pub`: with `ek_cert` and `iak_pub` present the **verifier** path runs;
otherwise the local EK is used with `ak_name`.

---

## 8. Device identity — IDevID, IAK, LDevID

REST base path `/api/v1/idevid`. QUIC uses **top-level** opcodes here, except
where the table names a `0x99` sub-opcode.

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded |
|---|---|---|---|---|---|
| Generate IDevID | `POST /api/v1/idevid/generate` | `GenerateIDevID` | `0x56` | `idevid_generate` | ✅ |
| IDevID info | `GET /api/v1/idevid`, `GET /api/v1/idevid/info` | `GetIDevIDInfo` | `0x57` | `idevid_info` | ✅ |
| IDevID exists | `GET /api/v1/idevid/exists` | `HasIDevID` | `0x78` | `idevid_exists` | ✅ |
| Delete IDevID (refused, below) | `DELETE /api/v1/idevid`, `DELETE /api/v1/tpm/idevid` | `DeleteIDevID` | `0x58` | `idevid_delete` | ✅ |
| IDevID CSR | `POST /api/v1/idevid/csr` | `CreateIDevIDCSR` | `0x59`, also `0x99` · `0x1C` | `idevid_csr` | ✅ |
| Install IDevID certificate | `POST /api/v1/idevid/certificate` | `InstallIDevIDCertificate` | `0x5A` | `idevid_install_cert` | ✅ |
| Get IDevID certificate | `GET /api/v1/idevid/certificate` | `GetIDevIDCertificate` | `0x5B` | `idevid_get_cert` | ✅ |
| Get IDevID certificate chain | `GET /api/v1/idevid/chain` | `GetIDevIDChain` | `0x99` · `0x23` | `idevid_get_chain` | ✅ |
| Delete IDevID certificate | `DELETE /api/v1/idevid/certificate` | `DeleteIDevIDCertificate` | `0x7A` | `idevid_delete_cert` | ✅ |
| Get IDevID public key | `GET /api/v1/idevid/info` (`keyInfo.publicKeyPem`) | `GetIDevIDInfo` | `0x99` · `0x1F`, also `0x57` | `idevid_info` | ✅ |
| **List expiring IDevIDs** | `GET /api/v1/idevid/expiring` | `MISSING` | `MISSING` | `MISSING` | `MISSING` |
| Generate IAK | `POST /api/v1/idevid/iak/generate` | `GenerateIAK` | `0x5C` | `iak_generate` | ✅ |
| IAK info | `GET /api/v1/idevid/iak` | `GetIAKInfo` | `0x5D` | `iak_info` | ✅ |
| IAK exists | `GET /api/v1/idevid/iak/exists` | `HasIAK` | `0x79` | `iak_exists` | ✅ |
| Delete IAK (refused, below) | `DELETE /api/v1/idevid/iak`, `DELETE /api/v1/tpm/iak` | `DeleteIAK` | `0x5E` | `iak_delete` | ✅ |
| IAK CSR | `POST /api/v1/idevid/iak/csr` | `CreateIAKCSR` | `0x5F` | `iak_csr` | ✅ |
| Install IAK certificate | `POST /api/v1/idevid/iak/certificate` | `InstallIAKCertificate` | `0x6B` | `iak_install_cert` | ✅ |
| Get IAK certificate | `GET /api/v1/idevid/iak/certificate` | `GetIAKCertificate` | `0x6C` | `iak_get_cert` | ✅ |
| Delete IAK certificate | `DELETE /api/v1/idevid/iak/certificate` | `DeleteIAKCertificate` | `0x7B` | `iak_delete_cert` | ✅ |
| Create LDevID | `POST /api/v1/idevid/ldevid` | `CreateLDevID` | `0x99` · `0x1D` | `idevid_create_ldevid` | ✅ |
| Device attributes | `GET /api/v1/idevid/attributes` | `GetDeviceAttributes` | `0x6D` | `device_attributes` | ✅ |
| Flush transient contexts | `POST /api/v1/idevid/flush` | `FlushTransientContexts` | `MISSING` | `MISSING` | ✅ |

### Daemon REST routes

The REST cells above are the web service's routes. The daemon REST server
serves the same operations under `/api/v1/tpm`
(`registerIDevIDRoutes`, `pkg/api/daemon/rest_idevid.go`). Each `idevid` route
has an `iak` twin with the same shapes: replace `idevid` with `iak` in the path.

| Route | Request body | Response fields |
|---|---|---|
| `GET /api/v1/tpm/idevid` | — | `exists`, `handle`, `algorithm`, `created_at` |
| `GET /api/v1/tpm/idevid/exists` | — | `exists` |
| `POST /api/v1/tpm/idevid/generate` | `algorithm`, `overwrite` | `handle`, `algorithm`, `public_key_pem`, `created_at` |
| `DELETE /api/v1/tpm/idevid` | — | refused with `409`, below |
| `POST /api/v1/tpm/idevid/csr` | `common_name`, `organization`, `organizational_unit`, `country`, `province`, `locality`, `dns_names`, `email_addresses`, `include_tcg_attrs` | `csr_pem` |
| `POST /api/v1/tpm/idevid/install` | `certificate_pem` (required) | `installed`, `message` |
| `GET /api/v1/tpm/idevid/cert` | — | `certificate_pem`, `subject`, `issuer`, `serial_number`, `not_before`, `not_after` |
| `DELETE /api/v1/tpm/idevid/cert` | — | `deleted`, `message` |
| `GET /api/v1/tpm/device/attributes` | — | `tpm_manufacturer`, `tpm_model`, `tpm_version`, `platform_manufacturer`, `platform_model`, `platform_version`, `platform_serial` |

- Every `POST` needs a JSON body; an empty body answers `400`. The body is
  limited to 1 MiB.
- `handle` is a hexadecimal string. `created_at` is the Unix time of the call,
  not of the key's creation. `public_key_pem` is empty here; read the key with
  `GET /api/v1/idevid/info`.
- `csr_pem` is base64 of the packed TCG-CSR-IDEVID structure.
- `subject` and `issuer` are the certificate's common names, `serial_number` is
  decimal, and `not_before` and `not_after` are Unix times.
- The info route answers `200` with `exists: false` when the key cannot be read.
  The certificate `GET` answers `404` when the certificate cannot be read, and
  the install route answers `400` when `certificate_pem` is missing or is not
  PEM.
- With no TPM service the routes answer `503`; a TPM failure answers `500`,
  except where stated above or below.

### Notes on the operations

**`GetIDevIDChain` returns the certificates and the server's verdict.** It needs
`idevid:read` on every transport. `certificates` starts with the certificate the
device holds now; each certificate after it is the issuer of the one before. The
server checks the chain against the platform's trust anchors, so no client does.
`verdict.status` is one of:

| Status | Meaning |
|---|---|
| `IDEVID_CHAIN_STATUS_VALID` | Every certificate is in force and signed by the next, and the root is an anchor of the platform |
| `IDEVID_CHAIN_STATUS_INVALID` | The chain is complete and a certificate in it fails |
| `IDEVID_CHAIN_STATUS_INCOMPLETE` | A certificate is missing. The answer carries the ones that are known, and the chain was not checked |

Unless the chain is valid, `verdict.position` (1 is the device's certificate),
`verdict.certificate` (its subject) and `verdict.reason` name the certificate
that fails or is missing. An invalid or incomplete chain is an answer, not an
error. The call fails with `NOT_FOUND` when the device holds no IDevID
certificate, and with `FAILED_PRECONDITION` when the daemon has no TPM.

The platform uses the certificates it kept at enrollment or install only while
they belong to the certificate the device holds. Otherwise the answer is the
device's certificate alone, `INCOMPLETE`. `idevid_get_chain` takes `include_pem`
(default `true`).

**The IDevID public key is part of `GetIDevIDInfo`.** Its `key_info` carries
the persistent handle, the algorithm and `public_key_pem` on REST, gRPC/Unix,
MCP (`idevid_info`), embedded and QUIC `0x57`. QUIC `0x99` · `0x1F` is the
same key read inside the TPM category: `handle`, `algorithm` and the raw
`public_key` bytes, `NotFound` when no IDevID exists.

**The generate and CSR calls read no request field.** The IDevID and IAK are
built from `tpm.idevid` and `tpm.iak`; `algorithm`, `overwrite` and the CSR
subject fields are accepted and ignored. `GenerateIDevID` creates the IAK
first. `GenerateIAK` answers `AlreadyExists` when the daemon already holds an
IAK. `csr_pem` carries the packed bytes of a TCG-CSR-IDEVID structure, not
PEM.

**`GET /api/v1/idevid/expiring` is REST-only and has no gRPC method behind
it.** It is the only certificate-expiry surface in the feature, and the only
way to reach it is HTTP.

**The Go SDK's REST adapter maps every `IDevIDService` RPC to the web
service's route above** (`sdk/go/transport/rest/adapter.go`; `CreateLDevID` in
`ldevid.go`) except `DeleteIDevID` and `DeleteIAK`, which go to the daemon
listener's `DELETE /api/v1/tpm/idevid` / `/api/v1/tpm/iak` so the refusal
below arrives as `409` and keeps its class. For every other RPC, `platformv1.NewIDevIDServiceClient` over
REST reaches the same
handlers a browser does (`TestSDKREST_*`,
`pkg/webservice/v1/rest/idevid/ldevid_test.go`). `POST /api/v1/idevid/ldevid` is served by both the
web service and the daemon listener (`pkg/api/daemon/rest_idevid_ldevid.go`).

**Delete IDevID and Delete IAK are refused.** No transport evicts the key, and none reports a deletion that did
not happen. gRPC and Unix `DeleteIDevID` / `DeleteIAK`, QUIC `0x58` / `0x5E`,
the MCP `idevid_delete` / `iak_delete` tools and REST
`DELETE /api/v1/tpm/idevid` / `DELETE /api/v1/tpm/iak` all refuse with
`FailedPrecondition` (`ErrDeviceIdentityKeyNotDeletable`) and change nothing —
no key, no certificate, no state. The TPM service's Delete AK / IAK
(§4) names the same IAK and answers the same: gRPC and Unix
`TPMService/DeleteAK` (any `handle`), QUIC `0x99` · `0x0E`, MCP
`platform_tpm_iak_delete`, `DELETE /api/v1/tpm/ak` on both REST servers and
`DELETE /api/v1/tpm/ak/{handle}` on the daemon listener refuse before the TPM
is reached, even with no TPM injected. Both REST servers serve
`DELETE /api/v1/tpm/idevid` and `DELETE /api/v1/tpm/iak`; the web service also
serves `DELETE /api/v1/idevid` / `DELETE /api/v1/idevid/iak` on the same handlers,
behind the admin role gate. On the wire the class is QUIC status `0x0C`
(`StatusFailedPrecondition`) and HTTP `409` on both REST servers, the
platform's status for `FailedPrecondition`: the daemon listener's
IDevID-family mapping, shared with LDevID, and on the web service `protorest`'s
shared mapping. The SDK's REST transport reads a `409` on a `DELETE` back as
`FailedPrecondition` (a delete cannot collide with an existing resource) and on
any other method as `AlreadyExists`, so the refusal keeps its class. The SDK returns
`*idevid.ErrIdentityKeyNotDeletable`, and `platformctl tpm idevid delete` /
`platformctl tpm iak delete` exit `1` with the refusal.

The certificate deletes (Delete IDevID Certificate, Delete IAK Certificate)
are real on every transport and answer in gRPC's classes: daemon REST
`DELETE /api/v1/tpm/idevid/cert` / `DELETE /api/v1/tpm/iak/cert` and QUIC
`0x7A` / `0x7B` call the shared IDevID service, as gRPC, Unix and MCP do. No
TPM is `FailedPrecondition` (QUIC `0x0C`, HTTP `409` on both REST servers), a
missing certificate `NotFound` (`404`), a bad NV index `InvalidArgument`
(`400`) and any other TPM failure `Internal` (`500`); with no IDevID service
wired the daemon REST and QUIC handlers answer `Unavailable` (`503`).

---

## 9. Authorization

Platform tokens carry an `scp` claim in the qrdb-canonical
`"<resource>:<action>"` form. Enforcement is per operation — gRPC
`RequireScope`, QUIC `AuthorizeRequest`, MCP `AuthorizeTool` — and **all three
catalogs are default-deny** ([`docs/daemon/api.md`](../daemon/api.md) §5).

| Surface | Coverage |
|---|---|
| gRPC `TPMService` | **every RPC scoped** in `pkg/api/grpc/method_permissions.go`: `tpm:read` for the observers plus `Quote`, `VerifyQuote`, `Certify`, `ReadNVRAM`, `Unseal` and `MakeCredential`; `tpm:write` for `ActivateCredential`, the `Create*` calls, `DefineNVRAM`, `WriteNVRAM`, `ExtendPCR`, `ImportEKCertificate`, `Provision` and `Seal`; `tpm:delete` for `DeleteAK`, `DeleteEK`, `DeleteSRK`, `UndefineNVRAM` and `Clear` |
| gRPC `IDevIDService` | **every RPC scoped**: `idevid:read` for the `Get*` / `Has*` calls; `idevid:write` for CSR, generate, install, `CreateLDevID`, `ActivateCredential` and `FlushTransientContexts`; `idevid:delete` for the four `Delete*` calls |
| MCP — `platform_tpm_quote`, `platform_tpm_verify_quote`, `platform_tpm_certify` | **scoped `tpm:read`** in `pkg/api/mcp/tool_permissions.go`, the scope of their gRPC twins |
| MCP — `platform_tpm_nv_*` tools | **scoped** in `pkg/api/mcp/tool_permissions.go` on their gRPC twins' tiers: `tpm:read` for `nv_list` (`Info`) and `nv_read`, `tpm:write` for `nv_write`, `tpm:delete` for `nv_delete` |
| MCP — `platform_tpm_pcr_extend` | **scoped `tpm:write`** in `pkg/api/mcp/tool_permissions.go`, the scope of gRPC `ExtendPCR` and QUIC's `SubOpTPM2ExtendPCR` |
| MCP — `platform_tpm_*` tools with a gRPC twin | **scoped** in `pkg/api/mcp/tool_permissions.go` on the gRPC tiers, except `platform_tpm_unseal`, which needs `tpm:write`; the table is in [MCP reference](#mcp-reference) |
| MCP — `platform_tpm_capabilities`, `platform_tpm_platform` | **scoped** `tpm:read`, the scope of their gRPC twins `GetCapabilities` and `GetPlatformAttributes` and of QUIC `0x17` and `0x1E` |
| MCP — `platform_tpm_{ek,srk,iak}_delete` | **scoped `tpm:delete`** in `pkg/api/mcp/tool_permissions.go`, the scope of gRPC `DeleteEK`/`DeleteSRK`/`DeleteAK`. `ek_delete` and `srk_delete` evict the configured persistent key; `iak_delete` is refused with `FailedPrecondition` (§8) |
| MCP — `idevid_*` / `iak_*` tools | **scoped** in `pkg/api/mcp/tool_permissions.go` with their gRPC twins' scopes, IAK tools included: `idevid:read` for info, exists and get-cert; `idevid:write` for generate, CSR, install-cert and `idevid_create_ldevid`; `idevid:delete` for the deletes. The tools call the shared `IDevIDGRPCService`, so each answers with its gRPC message and error class |
| MCP — `device_attributes`, `activate_credential` | **scoped** `idevid:read` and `idevid:write`, the scopes of gRPC `GetDeviceAttributes` and `IDevIDService/ActivateCredential`. They make the same TPM calls as those methods but answer with the MCP provider's errors, not the gRPC status |
| QUIC `0x99` category | **every sub-opcode scoped** in `pkg/api/quic/opcode_permissions.go`, which is fail-closed: `tpm:read` for the observers plus `Quote`, `VerifyQuote`, `Certify`, `Unseal`, `MakeCred` and the NV reads; `tpm:write` for `Provision`, the `Create*` calls, `ImportEKCert`, `ExtendPCR`, `Seal`, `NVWrite`, the IDevID CSR and `ActivateCred`; `tpm:delete` for `Clear`, the `Delete*` calls and `NVDelete`. The exception is `LDevIDCSR` (`0x1D`): the daemon serves it with `IDevIDService.CreateLDevID`, so it takes `idevid:write` |
| QUIC device-identity opcodes | **scoped** with their gRPC `IDevIDService` twins' scopes: `idevid:read` for info, has, get-cert and device attributes; `idevid:write` for generate, CSR, install-cert and activate-credential; `idevid:delete` for the deletes. One `idevid:*` grant covers the same operation on gRPC, QUIC and MCP |
| REST — web service | route-level middleware only; no per-operation TPM scope (below) |
| REST — daemon listener, `TPMHandlers` | **every route scoped** in `TPMHandlers.routes` (`pkg/api/rest/tpm_handlers.go`), on the gRPC tiers: `tpm:read` for the `GET` routes plus `POST pcrs`, `quote`, `quote/verify`, `certify`, `make-credential`, `random` and `unseal`; `tpm:write` for `provision`, `POST ek`, `POST ek/certificate`, `POST srk`, `POST ak`, `POST`/`PUT nvram`, `pcrs/extend`, `seal` and `activate-credential`; `tpm:delete` for `clear` and every `DELETE` (`ek`, `srk`, `ak`, `nvram`, with or without the path parameter). Each route goes through the listener's shared `ScopeGuard` (`pkg/api/rest/route_scope.go`): a bearer platform token must grant the route's scope, and without one a verified operator client certificate (`*:*`) is accepted. No credential or a rejected token is `401` (`ErrRouteUnauthenticated`); a token without the scope, or no guard, is `403` (`ErrRouteForbidden`) |

**Concretely: on gRPC, `Clear` and `DeleteEK` need `tpm:delete`, `Unseal`
needs `tpm:read`, and `DeleteIDevID` needs `idevid:delete`.** Note that
`Unseal` sits in the read tier. On MCP `platform_tpm_unseal` needs `tpm:write`,
and `idevid_delete` needs `idevid:delete` as on gRPC. On QUIC, `SubOpTPM2Clear` needs
`tpm:delete` and `SubOpTPM2Unseal` `tpm:read`, matching gRPC.

### Web service REST is gated on the `admin` role

`/api/v1/tpm/**` requires an authenticated caller holding `admin` — including
`POST /tpm/clear`, `POST /tpm/provision`, EK/SRK/AK create and delete,
seal/unseal and the NVRAM define/write/undefine routes. Reads are gated with
the writes: the event log, the PCR banks and NVRAM contents describe the
platform's measured state, which is what an attacker preparing to forge a
quote reads first.

`/api/v1/idevid/**` — the node's own IDevID and IAK, their CSRs and
certificate install/delete, LDevID issuance, and `activate-credential` — is gated the same
way. It is the identity every other node authenticates this one by.

See
[`docs/auth/architecture.md`](../auth/architecture.md) §6c. **This does not
change the gRPC or MCP positions above.**

---

## 10. Status and error mapping

QUIC status bytes are the platform-wide vocabulary
([`docs/daemon/api.md`](../daemon/api.md) §4). TPM-specific causes:

| QUIC byte | Name | REST | gRPC | TPM cause |
|---|---|---|---|---|
| `0x00` | `StatusOK` | 200 | `OK` | — |
| `0x01` | `StatusInvalidRequest` | 400 | `InvalidArgument` | `ErrTPM2MissingSubOpcode`, `ErrTPM2DecodingFailed`; a quote with no channel binding |
| `0x02` | `StatusNotFound` | 404 | `NotFound` | upstream error text matching `not found` / `does not exist` / `no such` |
| `0x03` | `StatusUnauthorized` | 401 | `Unauthenticated` | Token invalid |
| `0x04` | `StatusInternalError` | 500 | `Internal` | `ErrTPM2OperationFailed`, `ErrTPM2EncodingFailed`, anything unclassified |
| `0x05` | `StatusTimeout` | — | `DeadlineExceeded` | the deadline passed while the request waited for the TPM lock |
| `0x06` | `StatusAlreadyExists` | 409 | `AlreadyExists` | `tpmek.ErrEKExists` (Create EK at an occupied EK handle); upstream text matching `already exists` / `duplicate` |
| `0x07` | `StatusPermissionDenied` | 403 | `PermissionDenied` | upstream text matching `permission` / `denied` / `unauthorized` / `forbidden` / `authorization` |
| `0x09` | `StatusInvalidArgument` | 400 | `InvalidArgument` | `ErrTPM2MissingData`, `ErrTPM2MissingCN`, `ErrTPM2MissingCertificate`, `ErrTPM2MissingCredentialBlob`, `ErrTPM2MissingEncryptedSecret`, `ErrTPM2InvalidNumBytes`, `tpmpcr.ErrInvalidIndex`; upstream text matching `invalid` / `required` / `must be` / `cannot be` |
| `0x0A` | `StatusUnavailable` | 503 | `Unavailable` | `ErrTPM2ServiceNotAvailable` — **the daemon has no TPM handle** |
| `0x0B` | `StatusNotImplemented` | 501 | `Unimplemented` | `ErrTPM2UnknownSubOpcode` |
| `0x01` | `StatusInvalidRequest` | 409 | `FailedPrecondition` | `tpmek.ErrNotConfigured` / `tpmek.ErrAlgorithm` (Create EK when `tpm.ek` names no handle, or an algorithm with no EK template); on gRPC and MCP also upstream text matching `TPM` / `tpm` / `handle` |
| `0x0C` | `StatusFailedPrecondition` | 409 | `FailedPrecondition` | the refused deletes (`ErrDeviceIdentityKeyNotDeletable`); a certificate delete with no TPM |

**503 on any TPM operation means the daemon has no TPM**, not that the operation
failed. Check `platformctl tpm status` and the `"TPM target resolved"` log line
before looking at anything else.

**gRPC status codes are derived by substring matching on the upstream error
message** (`TPMGRPCService.mapError`, [engineering.md](engineering.md) §6). They
are advisory. Do not build client control flow on the difference between
`FailedPrecondition` and `Internal`.

Panics in a QUIC handler are recovered into `StatusInternalError`; gRPC has the
equivalent in `pkg/api/daemon/recovery_interceptor.go`.

---

## REST reference

The `/api/v1/tpm` routes of platformd's REST listener. The cross-transport
contract is [api.md](api.md).

Base URL: `https://localhost:8443/api/v1/tpm`

These are the routes platformd's own REST listener serves through
`restapi.TPMHandlers` (`pkg/api/rest/tpm_handlers.go`). The web service's
`/api/v1/tpm` router is described in [api.md](api.md) §3–§8.

Every `TPMHandlers` route checks a scope. A platform bearer token
(`Authorization: Bearer <token>`) must grant it; a request without a token is
accepted when it carries a verified operator client certificate
([api.md](api.md) §9):

| Scope | Routes |
|-------|--------|
| `tpm:read` | every `GET`, plus `POST pcrs`, `quote`, `quote/verify`, `certify`, `make-credential`, `random`, `unseal` |
| `tpm:write` | `POST provision`, `ek`, `ek/certificate`, `srk`, `ak`, `activate-credential`, `nvram`, `pcrs/extend`, `seal`; `PUT nvram` |
| `tpm:delete` | `POST clear`, every `DELETE` |

`GET`/`DELETE /iak`, `GET`/`DELETE /idevid` and `GET /device/attributes` are
the listener's device-identity routes (`pkg/api/daemon/rest_idevid.go`),
described in [api.md](api.md) §8. `DELETE /idevid` and `DELETE /iak` are
refused with `409 Conflict` — the platform's status for the gRPC class
`FailedPrecondition`, the class every other transport returns — and change
nothing: no key, no certificate, no state. The certificates have their
own `DELETE /idevid/cert` and `DELETE /iak/cert`, which do delete and answer
in gRPC's classes: no TPM is `409`, a missing certificate `404`, any
other TPM failure `500` (api.md §8). The web
service serves the same two `DELETE` paths, behind its admin role gate, with
the same `409` and the same error message
(`pkg/webservice/v1/rest/idevid/router.go`).

The listener also serves `POST /api/v1/idevid/ldevid` (`CreateLDevID`,
`rest_idevid_ldevid.go`), the same path the web service serves. The web
service's `/api/v1/idevid` routes — the ones the Go SDK's REST adapter maps for
every `IDevIDService` RPC except `DeleteIDevID` and `DeleteIAK`, which it sends
to the listener's `DELETE /api/v1/tpm/idevid` and `/api/v1/tpm/iak` so the
refusal keeps its class — are in [api.md](api.md) §8.

### Wire contract

Every route calls one RPC of the daemon's `TPMService` — the service gRPC,
Unix and embedded call — and speaks that RPC's messages
(`pkg/api/grpc/proto/tpm.proto`):

- **Request.** The body is the RPC's request message as protojson. Each field
  may be spelled with its camelCase JSON name (`pcrIndices`, what the
  JavaScript SDK sends) or its proto name (`pcr_indices`, what the Go SDK
  sends); enums by name (`PCR_BANK_SHA256`) or number (`2`); bytes as base64.
  An empty body is the empty request.
- **Parameters.** Query and path parameters set fields of the same message, by
  either name. A `uint32` takes decimal or `0x` hex (`0x81000002`), an enum its
  name or number, a bool `true`/`false`, and a repeated field one parameter per
  element (`?indices=0&indices=7`). A path parameter wins over a query
  parameter of the same name. Bytes and message fields travel only in the body.
- **Refusals.** A field the message does not have is `400`, in the body
  (`unknown field "x"`) or as a parameter (`ErrInvalidQueryParameter`), and
  so is a parameter that does not parse or a single-valued field given twice.
  The TPM is not touched.
- **Response.** The bare protojson response message, camelCase keys, every
  field present (empty lists `[]`, empty maps `{}`, unset messages `null`).

### Routes

| Route | RPC | Request fields (body, or parameters where shown) |
|-------|-----|------|
| `GET /info` | `Info` | none |
| `GET /capabilities` | `GetCapabilities` | none |
| `GET /platform` | `GetPlatformAttributes` | none |
| `POST /provision` | `Provision` | `ownerPassword`, `endorsementPassword`, `createEk`, `createSrk`, `createAk`, `ekAttributes`, `srkAttributes`, `akAttributes` |
| `POST /clear` | `Clear` | `ownerPassword`, `confirm` |
| `GET /ek` | `GetEK` | `?algorithm=&handle=` |
| `POST /ek` | `CreateEK` | `attributes`, `persistent` |
| `DELETE /ek`, `DELETE /ek/{handle}` | `DeleteEK` | `handle`, `algorithm`, `password` |
| `GET /ek/certificate` | `GetEKCertificate` | `?algorithm=&handle=` |
| `POST /ek/certificate` | `ImportEKCertificate` | `certificate` (DER, base64), `format`, `nvramIndex` |
| `GET /srk` | `GetSRK` | `?algorithm=&handle=` |
| `POST /srk` | `CreateSRK` | `attributes`, `persistent`, `parentHandle`, `parentPassword` |
| `DELETE /srk`, `DELETE /srk/{handle}` | `DeleteSRK` | `handle`, `algorithm`, `password` |
| `GET /ak` | `GetAK` | `?algorithm=&handle=` |
| `POST /ak` | `CreateAK` | `attributes`, `persistent`, `parentHandle`, `parentPassword` |
| `DELETE /ak`, `DELETE /ak/{handle}` | `DeleteAK` (refused, `409`) | `handle`, `algorithm`, `password` (ignored) |
| `POST /make-credential` | `MakeCredential` | `akName`, `secret`, `ekCert`, `iakPub` |
| `POST /activate-credential` | `ActivateCredential` | `credentialBlob`, `encryptedSecret` |
| `POST /quote` | `Quote` | `akHandle`, `akPassword`, `pcrIndices`, `pcrBank`, `nonce` |
| `POST /quote/verify` | `VerifyQuote` | `quote`, `signature`, `signatureAlgorithm`, `akPublic`, `nonce`, `expectedPcrs`, `channelBinding`, … |
| `POST /certify` | `Certify` | `keyHandle`, `keyPassword`, `nonce` |
| `GET /pcrs`, `POST /pcrs` | `GetPCRs` | `indices`, `bank` (`GET`: `?indices=0&indices=7&bank=PCR_BANK_SHA256`) |
| `POST /pcrs/extend` | `ExtendPCR` | `index` (0-23), `hashAlg` (default `sha256`), `data` (base64, not empty) |
| `GET /eventlog` | `GetEventLog` | `?format=` |
| `POST /nvram` | `DefineNVRAM` | `index`, `size`, `password`, `attributes`, `parentPassword` |
| `GET /nvram`, `GET /nvram/{index}` | `ReadNVRAM` | `index`, `password`, `offset`, `size` (`?offset=&size=` on the path form) |
| `PUT /nvram`, `PUT /nvram/{index}` | `WriteNVRAM` | `index`, `data`, `password`, `offset` |
| `DELETE /nvram`, `DELETE /nvram/{index}` | `UndefineNVRAM` | `index`, `parentPassword`, `password` |
| `POST /random` | `GetRandom` | `numBytes` |
| `POST /seal` | `Seal` | `data`, `cn`, `parentHandle`, … |
| `POST /unseal` | `Unseal` | `cn`, `parentHandle`, `parentPassword`, `password`, `pcrIndices`, `pcrBank` |

The path forms (`/ek/{handle}`, `/nvram/{index}`) are what the JavaScript SDK
calls. The Go SDK sends `DeleteEK`, `DeleteSRK` and `DeleteAK` to the bare
route with the fields in the body, and `ReadNVRAM`, `WriteNVRAM` and
`UndefineNVRAM` to `/nvram/{index}` with the index in the path and the other
fields in the body — the web service serves only that form.

`DELETE /ak` and `DELETE /ak/{handle}` are refused: `DeleteAK` names the IAK,
which is not evicted, so it answers `FailedPrecondition` as `DELETE
/api/v1/tpm/iak` does, and both REST servers send it as `409` with the typed
error's message through the shared mapping. The TPM is not touched.

#### Info

`Info` reports the TPM's identity and the configured SRK handles
([api.md](api.md) §3). `manufacturer` is `null` when the fixed properties
could not be read; the text report in `properties.info` is still returned.

```json
{
  "version": "TPM_VERSION_2_0",
  "manufacturer": { "name": "Infineon", "id": 0, "model": "SLB9670", "firmwareVersion": "7.85" },
  "capabilities": [{ "name": "maxRSAKeyBits", "supported": true, "value": "2048" }],
  "pcrBanks": ["PCR_BANK_SHA256"],
  "maxNvramSize": 2048,
  "isSimulator": false,
  "fipsMode": true,
  "properties": { "info": "...", "platform_srk_handle": "0x81000002", "ssrk_handle": "0x81000001" },
  "nvIndexes": [{ "handle": 29360130, "type": "ordinary", "size": 1024, "authRead": true, "authWrite": false }]
}
```

There is no availability flag. A TPM is available exactly when this call
succeeds; without one the daemon answers `503 Service Unavailable`.

#### Quote and verify

```json
POST /api/v1/tpm/quote
{ "nonce": "dGVzdG5vbmNl", "pcrIndices": [0, 7], "pcrBank": "PCR_BANK_SHA256" }

200 OK
{
  "quote": "…", "signature": "…", "signatureAlgorithm": "SHA256-RSAPSS",
  "pcrValues": [], "eventLog": "…", "channelBinding": "…"
}
```

The quote covers `SHA-256(nonce ‖ channel_binding)`, where `channel_binding` is
the TLS exporter of the connection the request arrived on; a request over
plain HTTP is refused. `POST /quote/verify` takes the quote, the
`signatureAlgorithm` the quote declared, `akPublic` and the same `nonce` and
`channelBinding`. A quote that does not verify is still `200 OK`, with
`verified: false` and the reason in `message`. See [api.md](api.md) §5.

### Error responses

A refused request, or an RPC error, is the standard error body:

```json
{ "error": "invalid query parameter handle=\"persistent\": not a valid uint32", "code": 400, "timestamp": "2026-10-13T10:30:00Z" }
```

| Status | Cause |
|--------|-------|
| `400 Bad Request` | A malformed or unknown body field (`ErrInvalidRequestBody`) or URL parameter (`ErrInvalidQueryParameter`); the RPC's `InvalidArgument` |
| `401 Unauthorized` | Neither a bearer token nor a verified client certificate, or a token the validator rejects (`ErrRouteUnauthenticated`); the RPC's `Unauthenticated` |
| `403 Forbidden` | The token lacks the route's scope, or the listener has no scope guard (`ErrRouteForbidden`); the RPC's `PermissionDenied` |
| `404 Not Found` | The RPC's `NotFound` |
| `409 Conflict` | The RPC's `AlreadyExists`, `Aborted` or `FailedPrecondition`, including the refused `DELETE /ak` and `DELETE /ak/{handle}` |
| `500 Internal Server Error` | Any other RPC error, or a response that cannot be encoded |
| `501 Not Implemented` | The RPC's `Unimplemented` |
| `503 Service Unavailable` | No TPM service (`ErrTPMServiceNotAvailable`), or the RPC's `Unavailable` |
| `504 Gateway Timeout` | The RPC's `DeadlineExceeded` |

### cURL examples

```bash
AUTH=(--cacert ca.crt --cert client.crt --key client.key -H "Authorization: Bearer $TOKEN")

# TPM info
curl "${AUTH[@]}" https://localhost:8443/api/v1/tpm/info

# The SRK at a given handle
curl "${AUTH[@]}" "https://localhost:8443/api/v1/tpm/srk?handle=0x81000002"

# Read PCRs 0 and 7 from the SHA-256 bank
curl "${AUTH[@]}" "https://localhost:8443/api/v1/tpm/pcrs?indices=0&indices=7&bank=PCR_BANK_SHA256"

# Quote
curl "${AUTH[@]}" -H "Content-Type: application/json" \
  -d '{"nonce":"dGVzdG5vbmNl","pcrIndices":[0,7]}' \
  https://localhost:8443/api/v1/tpm/quote

# Read 32 bytes of an NV index
curl "${AUTH[@]}" "https://localhost:8443/api/v1/tpm/nvram/0x1c00002?size=32"

# Random bytes
curl "${AUTH[@]}" -H "Content-Type: application/json" \
  -d '{"numBytes":32}' https://localhost:8443/api/v1/tpm/random
```

---

## gRPC reference

`platform.v1.TPMService` messages over gRPC. The cross-transport contract is
[api.md](api.md).

Package: `platform.v1`
Service: `TPMService`
Port: `10443`

### Service Definition

```protobuf
service TPMService {
  // Info returns TPM capabilities and information
  rpc Info(TPMInfoRequest) returns (TPMInfoResponse);

  // GetCapabilities returns the algorithms, commands and ECC curves the TPM implements
  rpc GetCapabilities(TPMCapabilitiesRequest) returns (TPMCapabilitiesResponse);

  // GetPlatformAttributes describes the TPM device and its provisioned identity keys
  rpc GetPlatformAttributes(TPMPlatformAttributesRequest) returns (TPMPlatformAttributesResponse);

  // Provision initializes the TPM with required keys
  rpc Provision(TPMProvisionRequest) returns (TPMProvisionResponse);

  // Clear clears the TPM (requires owner authorization)
  rpc Clear(TPMClearRequest) returns (TPMClearResponse);

  // EK operations
  rpc CreateEK(CreateEKRequest) returns (CreateEKResponse);
  rpc GetEK(GetEKRequest) returns (GetEKResponse);
  rpc GetEKCertificate(GetEKCertificateRequest) returns (GetEKCertificateResponse);
  rpc ImportEKCertificate(ImportEKCertificateRequest) returns (ImportEKCertificateResponse);
  rpc DeleteEK(DeleteEKRequest) returns (DeleteEKResponse);

  // SRK operations
  rpc CreateSRK(CreateSRKRequest) returns (CreateSRKResponse);
  rpc GetSRK(GetSRKRequest) returns (GetSRKResponse);
  rpc DeleteSRK(DeleteSRKRequest) returns (DeleteSRKResponse);

  // AK/IAK operations
  rpc CreateAK(CreateAKRequest) returns (CreateAKResponse);
  rpc GetAK(GetAKRequest) returns (GetAKResponse);
  rpc DeleteAK(DeleteAKRequest) returns (DeleteAKResponse);

  // Seal/Unseal operations
  rpc Seal(SealRequest) returns (SealResponse);
  rpc Unseal(UnsealRequest) returns (UnsealResponse);

  // Attestation operations
  rpc Quote(QuoteRequest) returns (QuoteResponse);
  rpc VerifyQuote(VerifyQuoteRequest) returns (VerifyQuoteResponse);
  rpc Certify(CertifyRequest) returns (CertifyResponse);
  rpc GetEventLog(GetEventLogRequest) returns (GetEventLogResponse);
  rpc GetPCRs(GetPCRsRequest) returns (GetPCRsResponse);
  rpc ExtendPCR(ExtendPCRRequest) returns (ExtendPCRResponse);

  // Credential activation
  rpc MakeCredential(MakeCredentialRequest) returns (MakeCredentialResponse);
  rpc ActivateCredential(TPMActivateCredentialRequest) returns (TPMActivateCredentialResponse);

  // NVRAM operations
  rpc DefineNVRAM(DefineNVRAMRequest) returns (DefineNVRAMResponse);
  rpc WriteNVRAM(WriteNVRAMRequest) returns (WriteNVRAMResponse);
  rpc ReadNVRAM(ReadNVRAMRequest) returns (ReadNVRAMResponse);
  rpc UndefineNVRAM(UndefineNVRAMRequest) returns (UndefineNVRAMResponse);

  // Random number generation
  rpc GetRandom(GetRandomRequest) returns (GetRandomResponse);
}
```

### Enums

```protobuf
enum KeyAlgorithm {
  KEY_ALGORITHM_UNSPECIFIED = 0;
  KEY_ALGORITHM_RSA_2048 = 1;
  KEY_ALGORITHM_RSA_3072 = 2;
  KEY_ALGORITHM_RSA_4096 = 3;
  KEY_ALGORITHM_ECDSA_P256 = 4;
  KEY_ALGORITHM_ECDSA_P384 = 5;
  KEY_ALGORITHM_ECDSA_P521 = 6;
  KEY_ALGORITHM_ED25519 = 7;
  KEY_ALGORITHM_DILITHIUM2 = 8;
  KEY_ALGORITHM_DILITHIUM3 = 9;
  KEY_ALGORITHM_DILITHIUM5 = 10;
}

enum PCRBank {
  PCR_BANK_UNSPECIFIED = 0;
  PCR_BANK_SHA1 = 1;
  PCR_BANK_SHA256 = 2;
  PCR_BANK_SHA384 = 3;
  PCR_BANK_SHA512 = 4;
  PCR_BANK_SM3_256 = 5;
}

enum TPMVersion {
  TPM_VERSION_UNSPECIFIED = 0;
  TPM_VERSION_1_2 = 1;
  TPM_VERSION_2_0 = 2;
}

enum HashAlgorithm {
  HASH_ALGORITHM_UNSPECIFIED = 0;
  HASH_ALGORITHM_SHA1 = 1;
  HASH_ALGORITHM_SHA256 = 2;
  HASH_ALGORITHM_SHA384 = 3;
  HASH_ALGORITHM_SHA512 = 4;
  HASH_ALGORITHM_SHA3_256 = 5;
  HASH_ALGORITHM_SHA3_384 = 6;
  HASH_ALGORITHM_SHA3_512 = 7;
}
```

### TPM Information

#### Info

Returns TPM device information and capabilities.

**Request:**
```protobuf
message TPMInfoRequest {}
```

**Response:**
```protobuf
message TPMInfoResponse {
  TPMVersion version = 1;
  TPMManufacturer manufacturer = 2;
  repeated TPMCapability capabilities = 3;
  repeated PCRBank pcr_banks = 4;
  uint32 max_nvram_size = 5;
  bool is_simulator = 6;
  bool fips_mode = 7;
  map<string, string> properties = 8;
  repeated NVIndex nv_indexes = 9;
}

message TPMManufacturer {
  string name = 1;
  uint32 id = 2;     // not set
  string model = 3;
  string firmware_version = 4;
}

message TPMCapability {
  string name = 1;
  bool supported = 2;
  string value = 3;
}

message NVIndex {
  uint32 handle = 1;
  string type = 2;   // ordinary | counter | extend | bits | pin_pass | pin_fail
  uint32 size = 3;
  bool auth_read = 4;
  bool auth_write = 5;
}
```

`properties["info"]` carries the TPM's text summary. `manufacturer`,
`capabilities`, `max_nvram_size`, `fips_mode` and `nv_indexes` come from the
TPM fixed properties; when that read fails they are left empty.

**Go Example:**
```go
response, err := client.Info(ctx, &platformv1.TPMInfoRequest{})
if err != nil {
    log.Fatal(err)
}

fmt.Printf("Manufacturer: %s\n", response.GetManufacturer().GetName())
fmt.Printf("Version: %v\n", response.Version)
fmt.Printf("FIPS Mode: %v\n", response.FipsMode)
```

#### Provision

Provisions the TPM under the owner hierarchy. Only `owner_password` is read,
and only `status` is set in the response.

**Request:**
```protobuf
message TPMProvisionRequest {
  string owner_password = 1;
  string endorsement_password = 2;
  bool create_ek = 3;
  bool create_srk = 4;
  bool create_ak = 5;
  KeyAttributes ek_attributes = 6;
  KeyAttributes srk_attributes = 7;
  KeyAttributes ak_attributes = 8;
}
```

**Response:**
```protobuf
message TPMProvisionResponse {
  Status status = 1;
  bytes ek_public = 2;
  bytes srk_public = 3;
  bytes ak_public = 4;
  bytes ek_certificate = 5;
}
```

#### Clear

Clears the TPM. `owner_password` is presented as the lockout hierarchy's
authorization. Scope `tpm:delete`.

**Request:**
```protobuf
message TPMClearRequest {
  string owner_password = 1;
  bool confirm = 2;
}
```

**Response:**
```protobuf
message TPMClearResponse {
  Status status = 1;
}
```

### Endorsement Key Operations

#### GetEK

Retrieves the Endorsement Key public portion.

**Request:**
```protobuf
message GetEKRequest {
  KeyAlgorithm algorithm = 1;
  uint32 handle = 2;
}
```

**Response:**
```protobuf
message GetEKResponse {
  bytes public_key = 1;
  uint32 handle = 2;
  KeyAlgorithm algorithm = 3;
}
```

#### GetEKCertificate

Retrieves the EK certificate.

**Request:**
```protobuf
message GetEKCertificateRequest {
  KeyAlgorithm algorithm = 1;
  uint32 handle = 2;
}
```

**Response:**
```protobuf
message GetEKCertificateResponse {
  bytes certificate = 1;
  string format = 2;
}
```

`certificate` is the DER certificate. The request fields are not read and
`format` is not set.

#### CreateEK

Creates the Endorsement Key that `tpm.ek` configures. The request fields are not
read; the response carries `status` and `handle`, not `public_key`.

**Request:**
```protobuf
message CreateEKRequest {
  KeyAttributes attributes = 1;
  bool persistent = 2;
}
```

**Response:**
```protobuf
message CreateEKResponse {
  Status status = 1;
  bytes public_key = 2;
  uint32 handle = 3;
}
```

#### ImportEKCertificate

Imports an EK certificate.

**Request:**
```protobuf
message ImportEKCertificateRequest {
  bytes certificate = 1;
  string format = 2;      // PEM or DER
  uint32 nvram_index = 3;
}
```

Only `certificate` is read; an empty one is `InvalidArgument`.

**Response:**
```protobuf
message ImportEKCertificateResponse {
  Status status = 1;
}
```

#### DeleteEK

Evicts the EK that `tpm.ek` configures from its persistent handle
(`TPM2_EvictControl`, TPM 2.0 Library Part 3 §28.5), authorised by the
`tpm.ek` hierarchy auth it was persisted with, so a following `CreateEK`
at the same handle succeeds. The status message is `EK evicted`. An empty
handle (`TPM_RC_HANDLE`) is `NotFound`; a `tpm.ek` without a handle is
`FailedPrecondition`. `handle` must name the configured `tpm.ek` handle: any
other handle, or none, is `InvalidArgument` and evicts nothing. `algorithm`
and `password` are not read.

**Request:**
```protobuf
message DeleteEKRequest {
  uint32 handle = 1;
  KeyAlgorithm algorithm = 2;
  string password = 3;
}
```

**Response:**
```protobuf
message DeleteEKResponse {
  Status status = 1;
}
```

### Storage Root Key Operations

#### GetSRK

Retrieves the Storage Root Key.

**Request:**
```protobuf
message GetSRKRequest {
  KeyAlgorithm algorithm = 1;
  uint32 handle = 2;
}
```

**Response:**
```protobuf
message GetSRKResponse {
  bytes public_key = 1;
  uint32 handle = 2;
  KeyAlgorithm algorithm = 3;
}
```

#### CreateSRK

Creates the Shared SRK that `tpm.ssrk` configures and persists it at its
handle (`0x81000001` by default). The key is built from the configuration, not
read back from the handle, so it works on a cleared TPM. The request fields are
not read; the response carries `status` and `handle`, not `public_key`. With
`encrypt-sessions` on, the EK salts the session. An occupied handle is
`AlreadyExists`; a `tpm.ssrk` without a handle is `FailedPrecondition`.

**Request:**
```protobuf
message CreateSRKRequest {
  KeyAttributes attributes = 1;
  bool persistent = 2;
  uint32 parent_handle = 3;
  string parent_password = 4;
}
```

**Response:**
```protobuf
message CreateSRKResponse {
  Status status = 1;
  bytes public_key = 2;
  uint32 handle = 3;
}
```

#### DeleteSRK

Evicts the Shared SRK that `tpm.ssrk` configures from its persistent handle
(`TPM2_EvictControl`, TPM 2.0 Library Part 3 §28.5), authorised by the
`tpm.ssrk` hierarchy auth it was persisted with, so a following `CreateSRK`
at the same handle succeeds. The status message is `SRK evicted`. An empty
handle (`TPM_RC_HANDLE`) is `NotFound`; a `tpm.ssrk` without a handle is
`FailedPrecondition`. `handle` must name the configured `tpm.ssrk` handle:
any other handle, or none, is `InvalidArgument` and evicts nothing.
`algorithm` and `password` are not read.

**Request:**
```protobuf
message DeleteSRKRequest {
  uint32 handle = 1;
  KeyAlgorithm algorithm = 2;
  string password = 3;
}
```

**Response:**
```protobuf
message DeleteSRKResponse {
  Status status = 1;
}
```

### Attestation Key Operations

#### GetAK

Retrieves the Attestation Key.

**Request:**
```protobuf
message GetAKRequest {
  KeyAlgorithm algorithm = 1;
  uint32 handle = 2;
}
```

**Response:**
```protobuf
message GetAKResponse {
  bytes public_key = 1;
  uint32 handle = 2;
  KeyAlgorithm algorithm = 3;
  bytes name = 4;  // the AK's TPM name (TPM2B_NAME)
}
```

#### CreateAK

Creates the Attestation Key, the node's IAK. The request fields are not read; the
response carries `status` and `handle`, not `public_key` or `credential_blob`.

**Request:**
```protobuf
message CreateAKRequest {
  KeyAttributes attributes = 1;
  bool persistent = 2;
  uint32 parent_handle = 3;
  string parent_password = 4;
}
```

**Response:**
```protobuf
message CreateAKResponse {
  Status status = 1;
  bytes public_key = 2;
  uint32 handle = 3;
  bytes credential_blob = 4;
}
```

#### DeleteAK

Refused with `FAILED_PRECONDITION` (`ErrDeviceIdentityKeyNotDeletable`),
whatever the request: the AK this service names is the IAK, which is not
evicted, so it answers as `IDevIDService.DeleteIAK` and the TPM is not touched.

**Request:**
```protobuf
message DeleteAKRequest {
  uint32 handle = 1;
  KeyAlgorithm algorithm = 2;
  string password = 3;
}
```

**Response:**
```protobuf
message DeleteAKResponse {
  Status status = 1;
}
```

### Seal and Unseal Operations

#### Seal

Seals data to the TPM with optional PCR policy.

**Request:**
```protobuf
message SealRequest {
  bytes data = 1;
  string cn = 2;
  uint32 parent_handle = 3;
  string parent_password = 4;
  string password = 5;
  repeated uint32 pcr_indices = 6;
  PCRBank pcr_bank = 7;
  bool overwrite = 8;
}
```

**Response:**
```protobuf
message SealResponse {
  Status status = 1;
  bytes sealed_data = 2;
  bytes public_key = 3;
  bytes private_key = 4;
}
```

**Example:**
```go
response, err := client.Seal(ctx, &platformv1.SealRequest{
    Data:       []byte("my-secret-data"),
    Cn:         "app-secret",
    PcrIndices: []uint32{7, 8, 9},
    PcrBank:    platformv1.PCRBank_PCR_BANK_SHA256,
})
```

The daemon always seals under the SSRK: `parent_handle`, `parent_password` and
`overwrite` are not read, and only `sealed_data` is returned. Unseal reads only
`cn` and `password`. See [Sealing](engineering.md#sealing-and-pcr-policies).

#### Unseal

Unseals data from the TPM.

**Request:**
```protobuf
message UnsealRequest {
  string cn = 1;
  uint32 parent_handle = 2;
  string parent_password = 3;
  string password = 4;
  repeated uint32 pcr_indices = 5;
  PCRBank pcr_bank = 6;
}
```

**Response:**
```protobuf
message UnsealResponse {
  Status status = 1;
  bytes data = 2;
}
```

### Attestation Operations

#### Quote

Generates a TPM quote over selected PCRs.

**Request:**
```protobuf
message QuoteRequest {
  uint32 ak_handle = 1;
  string ak_password = 2;
  repeated uint32 pcr_indices = 3;
  PCRBank pcr_bank = 4;
  bytes nonce = 5;
}
```

**Response:**
```protobuf
message QuoteResponse {
  Status status = 1;
  bytes quote = 2;
  bytes signature = 3;
  repeated PCRValue pcr_values = 4;
  bytes event_log = 5;
  // TLS exporter of the request's connection; the TPM quoted
  // SHA-256(nonce || channel_binding).
  bytes channel_binding = 6;
  // The IAK's signature scheme, e.g. "SHA256-RSAPSS".
  string signature_algorithm = 7;
}
```

**Example:**
```go
nonce := make([]byte, 32)
rand.Read(nonce)

response, err := client.Quote(ctx, &platformv1.QuoteRequest{
    PcrIndices: []uint32{0, 1, 2, 3, 7, 8, 9},
    Nonce:      nonce,
})
```

Only `pcr_indices` and `nonce` are read; the quote is signed by the IAK.
`pcr_values` is not filled. A request that did not arrive over TLS is refused.
See [Attestation](attestation.md#quote-request-example).

#### VerifyQuote

Verifies a TPM quote.

**Request:**
```protobuf
message VerifyQuoteRequest {
  bytes quote = 1;
  bytes signature = 2;
  bytes ak_public = 3;
  bytes nonce = 4;
  repeated PCRValue expected_pcrs = 5;
  // When set, the quote must carry SHA-256(nonce || channel_binding).
  bytes channel_binding = 6;
  // The scheme QuoteResponse declared; required, the signature is checked
  // under it.
  string signature_algorithm = 7;
}
```

**Response:**
```protobuf
message VerifyQuoteResponse {
  Status status = 1;
  bool verified = 2;
  string message = 3;
  repeated PCRValue actual_pcrs = 4;
}
```

An empty `ak_public` verifies against the node's own IAK. `expected_pcrs` is
not compared and `actual_pcrs` is not filled; see
[Attestation](attestation.md#verification-example).

#### Certify

The IAK certifies that the key at a persistent handle is resident in this TPM
(TPM2_Certify). Scope `tpm:read`. A zero or non-persistent handle, or a nonce
over 64 bytes, is `InvalidArgument`; a handle the TPM does not hold is
`NotFound` ([api.md](api.md) §5).

**Request:**
```protobuf
message CertifyRequest {
  uint32 key_handle = 1;
  string key_password = 2;  // the key's authValue; empty when it has none
  bytes nonce = 3;          // echoed in certify_info's extraData; at most 64 bytes
}
```

**Response:**
```protobuf
message CertifyResponse {
  Status status = 1;
  bytes certify_info = 2;              // the TPMS_ATTEST the IAK signed
  bytes signature = 3;                 // RSA bytes or ASN.1 DER ECDSA (r, s)
  string signature_algorithm = 4;      // x509.SignatureAlgorithm name
  bytes certify_info_signature = 5;    // marshalled TPMT_SIGNATURE
  bytes attesting_key_public = 6;      // IAK, PKIX DER
  bytes attested_key_public = 7;       // certified key, PKIX DER
  bytes attesting_key_public_area = 8; // IAK TPMT_PUBLIC
  bytes attested_key_public_area = 9;  // certified key TPMT_PUBLIC
  bytes nonce = 10;
}
```

### Credential Activation

#### MakeCredential

Wraps a secret for a TPM (TPM2_MakeCredential). Scope `tpm:read`. With both
`ek_cert` (DER) and `iak_pub`, the challenge is made for the TPM that holds that
EK; otherwise it is made with the local EK for the key named by `ak_name`. An
empty `secret` is replaced with a random one. The response returns the
plaintext `secret` for the caller to compare.

**Request:**
```protobuf
message MakeCredentialRequest {
  bytes ak_name = 1;
  bytes secret = 2;
  bytes ek_cert = 3;
  bytes iak_pub = 4;
}
```

**Response:**
```protobuf
message MakeCredentialResponse {
  bytes credential_blob = 1;
  bytes encrypted_secret = 2;
  bytes secret = 3;
}
```

#### ActivateCredential

Recovers the secret (TPM2_ActivateCredential). Scope `tpm:write`. Both fields
are required; an empty one is `InvalidArgument`.

**Request:**
```protobuf
message TPMActivateCredentialRequest {
  bytes credential_blob = 1;
  bytes encrypted_secret = 2;
}
```

**Response:**
```protobuf
message TPMActivateCredentialResponse {
  bytes secret = 1;
}
```

### PCR Operations

#### GetPCRs

Reads PCR values. Empty `indices` reads PCRs 0-23.

**Request:**
```protobuf
message GetPCRsRequest {
  repeated uint32 indices = 1;
  PCRBank bank = 2;
}
```

**Response:**
```protobuf
message GetPCRsResponse {
  repeated PCRValue pcr_values = 1;
}

message PCRValue {
  uint32 index = 1;
  PCRBank bank = 2;
  bytes value = 3;
}
```

#### ExtendPCR

Extends PCR `index` (0-23) in the `hash_alg` bank (`sha1`, `sha256`, `sha384`
or `sha512`; `sha256` when empty) with `data`. Scope `tpm:write`. An index past
23 or empty `data` is `InvalidArgument` and the TPM is not called; a bank the
TPM does not have is the TPM's refusal; QUIC `0x12` and MCP `platform_tpm_pcr_extend` run the same validator
(`pkg/api/tpmpcr`). A successful extend returns `status` with `success: true`
and the message `PCR <index> extended`, the pair QUIC and MCP return.

```protobuf
message ExtendPCRRequest {
  uint32 index = 1;
  string hash_alg = 2;
  bytes data = 3;
}

message ExtendPCRResponse {
  Status status = 1;
}
```

### Capabilities and Platform Attributes

#### GetCapabilities

Returns TPM2_GetCapability's algorithm, command and ECC-curve names. Scope
`tpm:read`. A list the TPM refuses is `FailedPrecondition` naming the list.

```protobuf
message TPMCapabilitiesRequest {}

message TPMCapabilitiesResponse {
  repeated string algorithms = 1;
  repeated string commands = 2;
  repeated string ecc_curves = 3;
}
```

#### GetPlatformAttributes

Describes the TPM device and its provisioned EK, SRK and IAK. Scope
`tpm:read`. An attribute the TPM cannot report is false or empty; a key that is
not provisioned is absent.

```protobuf
message TPMPlatformAttributesRequest {}

message TPMPlatformAttributesResponse {
  string device = 1;
  bool is_fips = 2;
  bool pcr_extended = 3;
  bool can_seal = 4;
  bool is_simulator = 5;
  string manufacturer = 6;
  TPMKeyRef ek = 7;
  TPMKeyRef srk = 8;
  TPMKeyRef iak = 9;
}

message TPMKeyRef {
  uint32 handle = 1;
  string algorithm = 2;
}
```

QUIC `0x17` / `0x1E` and MCP `platform_tpm_capabilities` /
`platform_tpm_platform` read the same values through `pkg/api/tpmattrs`.

### Event Log

#### GetEventLog

Retrieves the TPM event log.

**Request:**
```protobuf
message GetEventLogRequest {
  string format = 1;  // json, binary, text
}
```

**Response:**
```protobuf
message GetEventLogResponse {
  bytes event_log = 1;
  string format = 2;
  uint64 event_count = 3;
  repeated EventLogEntry entries = 4;
}

message EventLogEntry {
  uint32 event_num = 1;
  uint32 pcr_index = 2;
  string event_type = 3;
  uint32 digest_count = 4;
  repeated EventDigest digests = 5;
  uint32 event_size = 6;
  string event_string = 7;
}

message EventDigest {
  string algorithm_id = 1;
  string digest = 2;
}
```

The request's `format` is not read: `event_log` is the raw log and `format` is
always `tcg2`. When the log cannot be parsed, `entries` is empty.

### NVRAM Operations

#### DefineNVRAM

Defines an NVRAM index. `index` and `size` are required. With no `attributes`
the index is AUTHREAD, AUTHWRITE and NO_DA.

**Request:**
```protobuf
message DefineNVRAMRequest {
  uint32 index = 1;
  uint32 size = 2;
  string password = 3;
  repeated string attributes = 4;  // AUTHWRITE, AUTHREAD, ...
  string parent_password = 5;      // owner hierarchy auth, when set
}
```

**Response** (`status` is not set):
```protobuf
message DefineNVRAMResponse {
  Status status = 1;
}
```

#### WriteNVRAM

Writes data to NVRAM.

**Request:**
```protobuf
message WriteNVRAMRequest {
  uint32 index = 1;
  bytes data = 2;
  string password = 3;
  uint32 offset = 4;
}
```

**Response** (`status` is not set):
```protobuf
message WriteNVRAMResponse {
  Status status = 1;
}
```

#### ReadNVRAM

Reads data from NVRAM.

**Request:**
```protobuf
message ReadNVRAMRequest {
  uint32 index = 1;
  string password = 2;
  uint32 offset = 3;
  uint32 size = 4;
}
```

**Response:**
```protobuf
message ReadNVRAMResponse {
  bytes data = 1;
}
```

#### UndefineNVRAM

Deletes an NVRAM index. `password` is not read.

**Request:**
```protobuf
message UndefineNVRAMRequest {
  uint32 index = 1;
  string parent_password = 10;  // owner hierarchy auth, when set
  string password = 2;
}
```

**Response** (`status` is not set):
```protobuf
message UndefineNVRAMResponse {
  Status status = 1;
}
```

### Random Number Generation

#### GetRandom

Gets random bytes from the TPM's RNG. `num_bytes` defaults to 32; more than 1024
is `InvalidArgument`.

**Request:**
```protobuf
message GetRandomRequest {
  uint32 num_bytes = 1;
}
```

**Response:**
```protobuf
message GetRandomResponse {
  bytes random_bytes = 1;
}
```

**Example:**
```go
response, err := client.GetRandom(ctx, &platformv1.GetRandomRequest{
    NumBytes: 32,
})
```

### Common Types

#### KeyAttributes

```protobuf
message KeyAttributes {
  string cn = 1;
  KeyAlgorithm algorithm = 2;
  HashAlgorithm hash = 3;
  uint32 handle = 4;
  bool persistent = 5;
  string password = 6;
  map<string, string> metadata = 7;
}
```

#### Status

```protobuf
message Status {
  bool success = 1;
  string message = 2;
  ErrorDetail error = 3;
}
```

### Error Handling

gRPC status codes:

| Code | Description |
|------|-------------|
| `NOT_FOUND` | Key or object not found |
| `ALREADY_EXISTS` | Object already exists |
| `INVALID_ARGUMENT` | Invalid request parameters |
| `UNAVAILABLE` | The daemon has no TPM |
| `UNAUTHENTICATED` | The caller presented no valid credentials |
| `PERMISSION_DENIED` | The caller lacks the method's scope, or the TPM refused the authorization |
| `CANCELED`, `DEADLINE_EXCEEDED` | The call ended while it waited for the TPM |
| `FAILED_PRECONDITION` | PCR mismatch or TPM not ready; `IDevIDService.DeleteIDevID` and `DeleteIAK` and `TPMService.DeleteAK`, always |
| `INTERNAL` | Server error |

`IDevIDService.DeleteIDevID` and `DeleteIAK` are refused: the key is
TPM-resident and is not evicted, and the refusal changes nothing — no key, no
certificate, no state. The certificates
are deleted with `DeleteIDevIDCertificate` and `DeleteIAKCertificate`. Every
transport answers the same; see [api.md](api.md) §8. `TPMService.DeleteAK`
names the same IAK and gives the same refusal, even with no TPM attached.

```go
resp, err := client.GetEK(ctx, &platformv1.GetEKRequest{})
if err != nil {
    if st, ok := status.FromError(err); ok {
        if st.Code() == codes.NotFound {
            // Handle not found
        }
    }
    return err
}
```

### Connection Example

```go
import (
    "google.golang.org/grpc"
    "google.golang.org/grpc/credentials"
    "google.golang.org/grpc/credentials/insecure"
    platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

creds, err := credentials.NewClientTLSFromFile("ca.crt", "")
if err != nil {
    return err
}

conn, err := grpc.NewClient("localhost:10443", grpc.WithTransportCredentials(creds))
if err != nil {
    return err
}
defer conn.Close()

client := platformv1.NewTPMServiceClient(conn)
```

Over the Unix socket:

```go
conn, err := grpc.NewClient(
    "unix:///run/platformd.sock",
    grpc.WithTransportCredentials(insecure.NewCredentials()),
)
if err != nil {
    return err
}
defer conn.Close()

client := platformv1.NewTPMServiceClient(conn)
```

---

## QUIC reference

The TPM opcodes of the platform QUIC protocol. The cross-transport contract
is [api.md](api.md).

Port: `9444` (UDP)
Protocol: QUIC with TLS 1.3

### Protocol Overview

The QUIC protocol uses a binary frame format with MessagePack encoding for low-latency TPM operations.

#### Frame Format

**Request:**
```
+--------+-----------+----------+-------------+---------+
| Opcode | Token Len | Token    | Payload Len | Payload |
| 1 byte | 2 bytes   | variable | 4 bytes     | variable|
+--------+-----------+----------+-------------+---------+
```

Lengths are big-endian (`quicwire.WriteRequest`, `ReadResponse`). An error
response carries the error text as its payload.

**Response:**
```
+--------+-------------+---------+
| Status | Payload Len | Payload |
| 1 byte | 4 bytes     | variable|
+--------+-------------+---------+
```

### Category Opcode (0x99 - TPM2Category)

TPM operations use a category opcode (`OpTPM2Category`, 0x99) with a sub-opcode
in the first byte of the payload (`sdk/go/wire/quicwire/tpm_opcodes.go`). An
unknown sub-opcode is `0x0B` NotImplemented; a daemon without a TPM answers
`0x0A` Unavailable.

### Sub-Operation Codes

#### Device Information and Management

| SubOp | Name | Description |
|-------|------|-------------|
| `0x01` | Info | Get TPM device information |
| `0x02` | Provision | Provision TPM with owner auth |
| `0x03` | Clear | Clear TPM state |
| `0x17` | Capabilities | Get TPM capabilities |

#### Endorsement Key Operations

| SubOp | Name | Description |
|-------|------|-------------|
| `0x04` | GetEK | Retrieve Endorsement Key |
| `0x05` | CreateEK | Create Endorsement Key |
| `0x06` | DeleteEK | Delete Endorsement Key |
| `0x07` | GetEKCert | Get EK certificate |
| `0x08` | ImportEKCert | Import EK certificate |

#### Storage Root Key Operations

| SubOp | Name | Description |
|-------|------|-------------|
| `0x09` | GetSRK | Retrieve a Storage Root Key: optional `handle`, the SSRK by default or the PlatformSRK |
| `0x0A` | CreateSRK | Create Storage Root Key |
| `0x0B` | DeleteSRK | Delete Storage Root Key |

#### Initial Attestation Key Operations

| SubOp | Name | Description |
|-------|------|-------------|
| `0x0C` | GetIAK | Retrieve Initial Attestation Key |
| `0x0D` | CreateIAK | Create Initial Attestation Key |
| `0x0E` | DeleteIAK | Refused with `StatusFailedPrecondition` (`0x0C`), as `OpIAKDelete` (`0x5E`): the IAK is not deleted ([api.md](api.md) §8) |
| `0x1F` | GetIDevID | Get Initial Device ID |

#### Attestation Operations

| SubOp | Name | Description |
|-------|------|-------------|
| `0x0F` | Quote | Generate quote over PCRs |
| `0x10` | VerifyQuote | Verify quote signature |
| `0x13` | EventLog | Get TPM event log |
| `0x20` | MakeCred | Create a TPM2_MakeCredential challenge |
| `0x21` | ActivateCred | Activate a challenge and recover the wrapped secret |
| `0x22` | Certify | IAK certifies a persistent key (`TPM2CertifyRequest` → `TPM2CertifyResponse`) |
| `0x23` | IDevIDChain | Get the IDevID certificate chain and its verdict (`GetIDevIDChainRequest` → `GetIDevIDChainResponse`) |

#### PCR Operations

| SubOp | Name | Description |
|-------|------|-------------|
| `0x11` | ReadPCRs | Read PCR values |
| `0x12` | ExtendPCR | Extend PCR with data |

#### Random

| SubOp | Name | Description |
|-------|------|-------------|
| `0x14` | Random | Random bytes from the TPM (`num_bytes`) |

#### Seal/Unseal Operations

| SubOp | Name | Description |
|-------|------|-------------|
| `0x15` | Seal | Seal data to TPM |
| `0x16` | Unseal | Unseal TPM-sealed data |

#### NVRAM Operations

| SubOp | Name | Description |
|-------|------|-------------|
| `0x18` | NVRead | Read NVRAM index |
| `0x19` | NVWrite | Write NVRAM index |
| `0x1A` | NVDelete | Delete NVRAM index |
| `0x1B` | NVList | List NVRAM indices |

#### Device Identifier Operations

| SubOp | Name | Description |
|-------|------|-------------|
| `0x1C` | IDevIDCSR | Create Initial DevID CSR |
| `0x1D` | LDevIDCSR | Create Local DevID CSR |

#### Platform Operations

| SubOp | Name | Description |
|-------|------|-------------|
| `0x1E` | PlatformAttrs | Get platform attributes |

### Device Identity Key Delete

The IDevID service has top-level opcodes of its own. Two of them are always
refused:

| Opcode | Name | Answer |
|--------|------|--------|
| `0x58` | IDevIDDelete | `0x0C` FailedPrecondition; nothing is changed |
| `0x5E` | IAKDelete | `0x0C` FailedPrecondition; nothing is changed |

The key is TPM-resident and is not evicted; the refusal deletes no key, no
certificate and no state, as on every other transport. The
certificates have their own opcodes, `0x7A` IDevIDDeleteCert and `0x7B`
IAKDeleteCert, which do delete and answer in gRPC's classes: no TPM is
`0x0C` FailedPrecondition, a missing certificate NotFound, and no IDevID
service wired `Unavailable` (api.md §8).

### Status Codes

| Code | Name | Description |
|------|------|-------------|
| `0x00` | OK | Success |
| `0x01` | InvalidRequest | Invalid request format |
| `0x02` | NotFound | Resource not found |
| `0x03` | Unauthorized | Missing or rejected token |
| `0x04` | InternalError | Server error |
| `0x05` | Timeout | The deadline passed while the request waited for the TPM |
| `0x06` | AlreadyExists | Resource already exists |
| `0x07` | PermissionDenied | Scope missing |
| `0x08` | ResourceExhausted | Limit reached |
| `0x09` | InvalidArgument | Invalid request field |
| `0x0A` | Unavailable | The daemon has no TPM, or the request was cancelled while it waited for the TPM |
| `0x0B` | NotImplemented | Unknown sub-opcode |
| `0x0C` | FailedPrecondition | The gRPC class `FailedPrecondition`: the operation is refused in the current state |

### Payload Encoding

All payloads use MessagePack encoding with `codec` struct tags.

#### Info (0x01)

**Request Payload:**
```messagepack
{}
```

**Response Payload:**
```go
type TPM2InfoResponse struct {
    Info         string            `codec:"info"`
    Version      string            `codec:"version"`
    Manufacturer string            `codec:"manufacturer"`
    Model        string            `codec:"model"`
    FWVersion    string            `codec:"fw_version"`
    IsSimulator  bool              `codec:"is_simulator"`
    FIPSMode     bool              `codec:"fips_mode"`
    MaxNVRAMSize uint32            `codec:"max_nvram_size"`
    PCRBanks     []string          `codec:"pcr_banks"` // "sha1", "sha256", ...; empty when the PCR read fails
    Properties   map[string]string `codec:"properties"`
    Timestamp    int64             `codec:"timestamp"`
}
```

#### Provision (0x02)

**Request Payload:**
```go
type TPM2ProvisionRequest struct {
    OwnerPassword string `codec:"owner_password"`
}
```

**Response Payload:**
```go
type TPM2StatusResponse struct {
    Success   bool   `codec:"success"`
    Message   string `codec:"message"`
    Timestamp int64  `codec:"timestamp"`
}
```

#### Clear (0x03)

**Request Payload:**
```go
type TPM2ClearRequest struct {
    OwnerPassword string `codec:"owner_password"`
}
```

`owner_password` is passed to the TPM as the lockout authorization.

**Response Payload:**
```go
type TPM2StatusResponse struct {
    Success   bool   `codec:"success"`
    Message   string `codec:"message"`
    Timestamp int64  `codec:"timestamp"`
}
```

#### GetEK (0x04)

**Request Payload:**
```messagepack
{}
```

**Response Payload:**
```go
type TPM2KeyResponse struct {
    Handle    uint32 `codec:"handle"`
    PublicKey []byte `codec:"public_key"`
    Algorithm string `codec:"algorithm"`
    Timestamp int64  `codec:"timestamp"`
    Name      []byte `codec:"name,omitempty"` // set by GetIAK only
}
```

#### CreateEK (0x05)

**Request Payload:**
```messagepack
{}
```

The EK is built from `tpm.ek` (the TCG EK Credential Profile template of its
algorithm, RSA unless it names ECC, under the endorsement hierarchy) and
persisted at the configured EK handle, so it can be created after
`TPM2_Clear` has emptied the handle. An occupied EK handle is refused with
`StatusAlreadyExists` (0x06); a `tpm.ek` with no handle, or with an algorithm
that has no EK template, is refused with `StatusInvalidRequest` (0x01, gRPC
`FailedPrecondition`).

**Response Payload:**
```go
type TPM2KeyResponse struct {
    Handle    uint32 `codec:"handle"`
    PublicKey []byte `codec:"public_key"`
    Algorithm string `codec:"algorithm"`
    Timestamp int64  `codec:"timestamp"`
    Name      []byte `codec:"name,omitempty"` // set by GetIAK only
}
```

#### DeleteEK (0x06)

**Request Payload:**
```messagepack
{"handle": <uint32>}
```

The EK that `tpm.ek` configures is evicted from its persistent handle
(`TPM2_EvictControl`, TPM 2.0 Library Part 3 §28.5) with the `tpm.ek`
hierarchy auth; the message is `EK evicted`. The handle must name the
configured `tpm.ek` handle: any other handle, or an absent payload, is
InvalidArgument and evicts nothing. An empty handle is NotFound.
DeleteSRK (`0x0B`) does the same for the Shared SRK `tpm.ssrk` configures,
answering `SRK evicted`. Its payload is `{"handle": <uint32>}` and the handle
must name the configured `tpm.ssrk` handle: any other handle, or an absent
payload, is InvalidArgument and evicts nothing.

**Response Payload:**
```go
type TPM2StatusResponse struct {
    Success   bool   `codec:"success"`
    Message   string `codec:"message"`
    Timestamp int64  `codec:"timestamp"`
}
```

#### GetEKCert (0x07)

**Request Payload:**
```messagepack
{}
```

**Response Payload:**
```go
type TPM2CertificateResponse struct {
    Certificate []byte `codec:"certificate"`
    Timestamp   int64  `codec:"timestamp"`
}
```

#### ImportEKCert (0x08)

**Request Payload:**
```go
type TPM2ImportEKCertRequest struct {
    Certificate []byte `codec:"certificate"`
}
```

**Response Payload:**
```go
type TPM2StatusResponse struct {
    Success   bool   `codec:"success"`
    Message   string `codec:"message"`
    Timestamp int64  `codec:"timestamp"`
}
```

#### CreateSRK (0x0A)

**Request Payload:**
```messagepack
{}
```

The Shared SRK is created from `tpm.ssrk` and persisted at its handle; it is
never read back from the handle first, so it works on a cleared TPM. An
occupied handle is refused with `StatusAlreadyExists` (0x06); a `tpm.ssrk`
with no handle is refused with `StatusInvalidRequest` (0x01, gRPC
`FailedPrecondition`).

**Response Payload:**
```go
type TPM2KeyResponse struct {
    Handle    uint32 `codec:"handle"`
    PublicKey []byte `codec:"public_key"`
    Algorithm string `codec:"algorithm"`
    Timestamp int64  `codec:"timestamp"`
    Name      []byte `codec:"name,omitempty"` // set by GetIAK only
}
```

#### GetSRK (0x09)

**Request Payload:**
```go
type TPM2GetSRKRequest struct {
    Handle uint32 `codec:"handle"` // 0 or an empty payload: the SSRK
}
```

A handle that names no SRK is NotFound.

**Response Payload:** `TPM2KeyResponse`.

#### GetIAK (0x0C)

**Request Payload:**
```messagepack
{}
```

**Response Payload:**
```go
type TPM2KeyResponse struct {
    Handle    uint32 `codec:"handle"`
    PublicKey []byte `codec:"public_key"`
    Algorithm string `codec:"algorithm"`
    Timestamp int64  `codec:"timestamp"`
    Name      []byte `codec:"name,omitempty"`
}
```

`name` is the IAK's TPM name (the nameAlg digest of its public area), as on gRPC `GetAKResponse.name`; other key responses leave it unset.

#### CreateIAK (0x0D)

No request payload. The response is `TPM2StatusResponse`, not a key response;
`message` is `IAK created at handle 0x%08X`. Read the key with GetIAK.

#### Quote (0x0F)

**Request Payload:**
```go
type TPM2QuoteRequest struct {
    PCRIndices []uint32 `codec:"pcr_indices"`
    Nonce      []byte   `codec:"nonce"`
}
```

**Response Payload:**
```go
type TPM2QuoteResponse struct {
    Quote              []byte `codec:"quote"`
    Signature          []byte `codec:"signature"`
    SignatureAlgorithm string `codec:"signature_algorithm"`
    EventLog           []byte `codec:"event_log"`
    ChannelBinding     []byte `codec:"channel_binding"`
    Timestamp          int64  `codec:"timestamp"`
}
```

The TPM quotes SHA-256(nonce || channel_binding), where `channel_binding` is
the TLS exporter of the connection. The types are in
`sdk/go/wire/quicwire/tpm_quote.go`.

`TPM2VerifyQuoteRequest` (0x10) carries `quote`, `signature`, `nonce`,
`ak_public` (empty: the node's IAK), `channel_binding` and
`signature_algorithm`; the signature is checked under `signature_algorithm`
and fails without it. The response is `TPM2VerifyQuoteResponse`: `verified`,
`message` and `timestamp`.

#### Certify (0x22)

`TPM2CertifyRequest` carries `key_handle`, `key_password` and `nonce`.
`TPM2CertifyResponse` carries `certify_info`, `signature`,
`signature_algorithm`, `certify_info_signature`, `attesting_key_public`,
`attested_key_public`, `attesting_key_public_area`,
`attested_key_public_area` and `nonce`.

#### GetIDevID (0x1F) and IDevIDCSR (0x1C)

Neither reads a request payload. GetIDevID answers `handle`, `public_key`,
`algorithm` and `timestamp`. IDevIDCSR answers `csr` and `timestamp`; `csr` is
the TCG CSR structure encoded as MessagePack.

#### Capabilities (0x17) and PlatformAttrs (0x1E)

Neither reads a request payload. Capabilities answers `algorithms`,
`commands`, `ecc_curves` and `timestamp`. PlatformAttrs answers `device`,
`is_fips`, `pcr_extended`, `can_seal`, `is_simulator`, `manufacturer`,
`timestamp`, and `ek`, `srk` and `iak`, each with `handle` and `algorithm` and
left out when the key is absent.

#### ReadPCRs (0x11)

**Request Payload:**
```go
type TPM2ReadPCRsRequest struct {
    Indices []uint32 `codec:"indices"`
}
```

**Response Payload:**
```go
type TPM2ReadPCRsResponse struct {
    PCRValues []*TPM2PCRValue `codec:"pcr_values"`
    Timestamp int64           `codec:"timestamp"`
}

type TPM2PCRValue struct {
    Index     uint32 `codec:"index"`
    Bank      string `codec:"bank"`
    Value     []byte `codec:"value"`
    Timestamp int64  `codec:"timestamp"`
}
```

An empty `indices` reads PCRs 0-23.

#### ExtendPCR (0x12)

**Request Payload:**
```go
type TPM2ExtendPCRRequest struct {
    PCRIndex int    `codec:"pcr_index"` // 0-23
    HashAlg  string `codec:"hash_alg"`  // default sha256
    Data     []byte `codec:"data"`      // required
}
```

**Response Payload:**
```go
type TPM2StatusResponse struct {
    Success   bool   `codec:"success"`
    Message   string `codec:"message"`
    Timestamp int64  `codec:"timestamp"`
}
```

#### EventLog (0x13)

**Permission:** `tpm:read`

**Request Payload:** empty (the sub-opcode byte only).

**Response Payload:**
```go
type TPM2EventLogResponse struct {
    EventLog   []byte              `codec:"event_log"`   // raw TCG2 log
    Format     string              `codec:"format"`      // "tcg2"
    EventCount uint64              `codec:"event_count"` // number of entries
    Timestamp  int64               `codec:"timestamp"`
    Entries    []TPM2EventLogEntry `codec:"entries"`
}

type TPM2EventLogEntry struct {
    EventNum    uint32            `codec:"event_num"`
    PCRIndex    uint32            `codec:"pcr_index"`
    EventType   string            `codec:"event_type"`   // e.g. EV_S_CRTM_VERSION
    DigestCount uint32            `codec:"digest_count"`
    Digests     []TPM2EventDigest `codec:"digests"`
    EventSize   uint32            `codec:"event_size"`
    EventString string            `codec:"event_string"`
}

type TPM2EventDigest struct {
    AlgorithmID string `codec:"algorithm_id"` // e.g. sha256
    Digest      string `codec:"digest"`       // hex encoded
}
```

The entries carry the same fields as gRPC `GetEventLogResponse.entries`.
When the raw log does not parse, `event_log` is still answered, `entries`
is empty and `event_count` is 0.

#### Random (0x14)

**Permission:** `tpm:read`

**Request Payload:**
```go
type TPM2RandomRequest struct {
    NumBytes uint32 `codec:"num_bytes"` // default 32, max 1024
}
```

**Response Payload:**
```go
type TPM2RandomResponse struct {
    RandomBytes []byte `codec:"random_bytes"`
    Timestamp   int64  `codec:"timestamp"`
}
```

A `num_bytes` above 1024 answers InvalidArgument.

#### MakeCredential (0x20)

**Permission:** `tpm:read`

**Request Payload:**
```go
type TPM2MakeCredentialRequest struct {
    AKName []byte `codec:"ak_name"` // AK TPM name (local EK path)
    Secret []byte `codec:"secret"`  // credential secret
    EKCert []byte `codec:"ek_cert"` // external EK certificate (verifier path)
    IAKPub []byte `codec:"iak_pub"` // external IAK public (verifier path)
}
```

**Response Payload:**
```go
type TPM2MakeCredentialResponse struct {
    CredentialBlob  []byte `codec:"credential_blob"`
    EncryptedSecret []byte `codec:"encrypted_secret"`
    Secret          []byte `codec:"secret"`
    Timestamp       int64  `codec:"timestamp"`
}
```

With both `ek_cert` and `iak_pub` set, the credential is made for the
external EK (verifier path); otherwise it is made for the local EK and
`ak_name`.

#### ActivateCredential (0x21)

**Permission:** `tpm:write`

**Request Payload:**
```go
type TPM2ActivateCredentialRequest struct {
    CredentialBlob  []byte `codec:"credential_blob"`  // required
    EncryptedSecret []byte `codec:"encrypted_secret"` // required
}
```

**Response Payload:**
```go
type TPM2ActivateCredentialResponse struct {
    Secret    []byte `codec:"secret"`
    Timestamp int64  `codec:"timestamp"`
}
```

#### Seal (0x15)

**Request Payload:**
```go
type TPM2SealRequest struct {
    Data     []byte `codec:"data"`     // required
    CN       string `codec:"cn"`       // default "platform-sealing-key"
    Password string `codec:"password"` // empty: no password
}
```

**Response Payload:**
```go
type TPM2SealResponse struct {
    SealedData []byte `codec:"sealed_data"`
    Timestamp  int64  `codec:"timestamp"`
}
```

`cn` names the sealed object; Unseal takes the same name. The parent is the
Shared SRK, as on gRPC and REST, so an object sealed on one of these transports
unseals on the others. The QUIC request carries no PCR selection.

#### Unseal (0x16)

**Request Payload:**
```go
type TPM2UnsealRequest struct {
    CN       string `codec:"cn"`       // required
    Password string `codec:"password"` // the password given at seal
}
```

**Response Payload:**
```go
type TPM2UnsealResponse struct {
    Data      []byte `codec:"data"`
    Timestamp int64  `codec:"timestamp"`
}
```

#### NVRead (0x18)

**Request Payload:**
```go
type TPM2NVReadRequest struct {
    Index    uint32 `codec:"index"`
    Size     uint16 `codec:"size"`     // 0 reads from offset to the end
    Offset   uint16 `codec:"offset"`
    Password string `codec:"password"`
}
```

**Response Payload:**
```go
type TPM2NVReadResponse struct {
    Index     uint32 `codec:"index"`
    Data      []byte `codec:"data"`
    Timestamp int64  `codec:"timestamp"`
}
```

#### NVWrite (0x19)

**Request Payload:**
```go
type TPM2NVWriteRequest struct {
    Index    uint32 `codec:"index"`
    Data     []byte `codec:"data"`
    Offset   uint16 `codec:"offset"`
    Password string `codec:"password"`
}
```

**Response Payload:** `TPM2StatusResponse`.

#### NVDelete (0x1A)

**Request Payload:**
```go
type TPM2NVDeleteRequest struct {
    Index          uint32 `codec:"index"`
    ParentPassword string `codec:"parent_password"` // owner hierarchy
}
```

**Response Payload:** `TPM2StatusResponse`.

#### NVList (0x1B)

No request payload.

**Response Payload:**
```go
type TPM2NVListResponse struct {
    Indexes   []*TPM2NVIndex `codec:"indexes"`
    Timestamp int64          `codec:"timestamp"`
}

type TPM2NVIndex struct {
    Handle    uint32 `codec:"handle"`
    Type      string `codec:"type"`
    Size      uint32 `codec:"size"`
    AuthRead  bool   `codec:"auth_read"`
    AuthWrite bool   `codec:"auth_write"`
}
```

Index 0, empty write data and an extend of a PCR index outside 0–23 are refused
with `InvalidArgument` before the TPM is touched. ReadPCRs and Quote do not
check the index range. The NV checks are shared with
gRPC, REST and MCP (`pkg/api/tpmnv`), the PCR checks with MCP
(`pkg/api/tpmpcr`).

### Connection Example

```go
import (
    "crypto/tls"
    "crypto/x509"
    "os"
    "time"

    "github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
    "github.com/quic-go/quic-go"
)

// Load platform CA certificate for TLS verification
caCert, _ := os.ReadFile("/path/to/ca.crt")
caCertPool := x509.NewCertPool()
caCertPool.AppendCertsFromPEM(caCert)

tlsConfig := &tls.Config{
    MinVersion: tls.VersionTLS13,
    RootCAs:    caCertPool,
    NextProtos: []string{quicwire.ALPNProtocol}, // "platform-quic"
}

quicConfig := &quic.Config{
    MaxIdleTimeout: 60 * time.Second,
}

conn, err := quic.DialAddr(ctx, "localhost:9444", tlsConfig, quicConfig)
if err != nil {
    return err
}
defer conn.CloseWithError(0, "done")

stream, err := conn.OpenStreamSync(ctx)
if err != nil {
    return err
}
defer stream.Close()

// Send TPM Info request (category 0x99, sub-opcode 0x01)
err = quicwire.WriteRequest(stream, &quicwire.Request{
    Opcode:  quicwire.OpTPM2Category,
    Token:   token,
    Payload: []byte{quicwire.SubOpTPM2Info},
})
if err != nil {
    return err
}

resp, err := quicwire.ReadResponse(stream)
if err != nil {
    return err
}
// resp.Status is a status code; resp.Payload is the MessagePack response
```

### Protocol Constants

From `sdk/go/wire/quicwire`:

```go
const (
    // Max payload size: 16MB
    MaxPayloadSize uint32 = 16 * 1024 * 1024

    // Max token size: 8KB
    MaxTokenSize uint16 = 8 * 1024

    // Category opcode for TPM2
    OpTPM2Category byte = 0x99

    // TLS ALPN
    ALPNProtocol = "platform-quic"
)
```

The port default is `DefaultQUICPort` (`pkg/config/daemon.go`).

### Notes

- All timestamps are Unix epoch in seconds
- Binary data is encoded as byte arrays in MessagePack
- Codec struct tags are required for proper serialization/deserialization
- MessagePack is the default payload codec (`quicwire.DecodePayload`)

---

## MCP reference

The TPM tools of the platform MCP server. The cross-transport contract is
[api.md](api.md).

Port: `9445` (HTTPS, path `/mcp`)
Protocol: Model Context Protocol (MCP) via JSON-RPC 2.0

### Overview

The MCP interface exposes TPM operations as tools for AI/LLM integration. All tools follow the MCP JSON-RPC 2.0 specification.

### Authorization

Each tool needs the scope of its gRPC twin, and fails with that method's error
class. A tool with no entry in `pkg/api/mcp/tool_permissions.go` is refused for
every caller. A name that is not a tool answers `-32601` with
`unknown tool: <name>`.

| Tools | Scope |
|---|---|
| `info`, `capabilities`, `platform`, `ek`, `ek_cert`, `srk`, `iak`, `pcrs`, `eventlog`, `random`, `nv_list`, `nv_read`, `make_credential`, `quote`, `verify_quote`, `certify` | `tpm:read` |
| `provision`, `ek_create`, `ek_import_cert`, `srk_create`, `iak_create`, `nv_write`, `activate_credential`, `seal`, `unseal`, `pcr_extend` | `tpm:write` |
| `clear`, `nv_delete`, `ek_delete`, `srk_delete`, `iak_delete` | `tpm:delete` |

Names are `platform_tpm_<tool>`. `unseal` is the one tool stricter than its
gRPC twin. `nv_list` takes the
scope of gRPC `Info`, and `pcr_extend` the scope of gRPC `ExtendPCR` and
QUIC's `SubOpTPM2ExtendPCR`. `capabilities` and `platform` take the scope of
gRPC `GetCapabilities` and `GetPlatformAttributes` and of their QUIC twins
(`0x99` · `0x17`, `0x99` · `0x1E`). `ek_delete` and
`srk_delete` evict the configured persistent key, exactly as gRPC `DeleteEK`
and `DeleteSRK` do. `iak_delete` takes the scope of its twins, gRPC
`TPMService/DeleteAK` and QUIC's `SubOpTPM2DeleteIAK` (`0x99` · `0x0E`), and
refuses as they do: `FailedPrecondition` (`ErrDeviceIdentityKeyNotDeletable`),
the answer of the IDevID tool `iak_delete`, with nothing flushed.

### Available Tools

#### Device Information and Management

| Tool | Description |
|------|-------------|
| `platform_tpm_info` | Get TPM device information |
| `platform_tpm_provision` | Provision TPM with owner authorization |
| `platform_tpm_clear` | Clear TPM and reset owner authorization |
| `platform_tpm_capabilities` | List the algorithms, commands and ECC curves the TPM implements |
| `platform_tpm_platform` | Describe the TPM device and its provisioned EK, SRK and IAK |

#### Endorsement Key Tools

| Tool | Description |
|------|-------------|
| `platform_tpm_ek` | Get Endorsement Key public key and handle |
| `platform_tpm_ek_create` | Create Endorsement Key |
| `platform_tpm_ek_delete` | Evict the persisted Endorsement Key |
| `platform_tpm_ek_cert` | Get EK certificate |
| `platform_tpm_ek_import_cert` | Import EK certificate |

#### Storage Root Key Tools

| Tool | Description |
|------|-------------|
| `platform_tpm_srk` | Get Storage Root Key |
| `platform_tpm_srk_create` | Create Storage Root Key |
| `platform_tpm_srk_delete` | Evict the persisted Shared SRK |

#### Initial Attestation Key Tools

| Tool | Description |
|------|-------------|
| `platform_tpm_iak` | Get Initial Attestation Key |
| `platform_tpm_iak_create` | Create Initial Attestation Key |
| `platform_tpm_iak_delete` | Refused: the IAK is not deleted (`FailedPrecondition`) |

#### Attestation Tools

| Tool | Description |
|------|-------------|
| `platform_tpm_quote` | Generate TPM quote for remote attestation |
| `platform_tpm_verify_quote` | Verify quote signature and freshness |
| `platform_tpm_certify` | IAK certifies a persistent key is resident in this TPM |
| `platform_tpm_pcrs` | Read Platform Configuration Registers |
| `platform_tpm_eventlog` | Retrieve TPM event log |
| `platform_tpm_make_credential` | Create a TPM2_MakeCredential challenge |
| `platform_tpm_activate_credential` | Activate a challenge and recover the wrapped secret |

#### Cryptographic Tools

| Tool | Description |
|------|-------------|
| `platform_tpm_seal` | Seal data to TPM with optional PCR policy |
| `platform_tpm_unseal` | Unseal TPM-sealed data |
| `platform_tpm_random` | Generate random bytes from TPM RNG |

#### IDevID and IAK Tools

These tools call the daemon's `IDevIDGRPCService`, so each answers with its
gRPC method's message and error class (`docs/tpm/api.md` §8). Each requires its
gRPC twin's scope; the IAK tools use the `idevid` resource too.

| Tool | gRPC method | Scope |
|------|-------------|-------|
| `idevid_info` | `GetIDevIDInfo` | `idevid:read` |
| `idevid_exists` | `HasIDevID` | `idevid:read` |
| `idevid_get_cert` | `GetIDevIDCertificate` | `idevid:read` |
| `idevid_get_chain` | `GetIDevIDChain` | `idevid:read` |
| `idevid_generate` | `GenerateIDevID` | `idevid:write` |
| `idevid_csr` | `CreateIDevIDCSR` | `idevid:write` |
| `idevid_install_cert` | `InstallIDevIDCertificate` | `idevid:write` |
| `idevid_create_ldevid` | `CreateLDevID` | `idevid:write` |
| `idevid_delete` | `DeleteIDevID` | `idevid:delete` |
| `idevid_delete_cert` | `DeleteIDevIDCertificate` | `idevid:delete` |
| `iak_info` | `GetIAKInfo` | `idevid:read` |
| `iak_exists` | `HasIAK` | `idevid:read` |
| `iak_get_cert` | `GetIAKCertificate` | `idevid:read` |
| `iak_generate` | `GenerateIAK` | `idevid:write` |
| `iak_csr` | `CreateIAKCSR` | `idevid:write` |
| `iak_install_cert` | `InstallIAKCertificate` | `idevid:write` |
| `iak_delete` | `DeleteIAK` | `idevid:delete` |
| `iak_delete_cert` | `DeleteIAKCertificate` | `idevid:delete` |

`idevid_delete` and `iak_delete` refuse with `FailedPrecondition` and change
nothing: the key stays in the TPM, as on every other transport. Info, CSR and get-cert answer `NotFound` for
a missing key or certificate, while exists answers `false`. An empty or
malformed certificate PEM is `InvalidArgument`.

#### NVRAM Tools

| Tool | Description | Scope |
|------|-------------|-------|
| `platform_tpm_nv_list` | List defined NVRAM indexes | `tpm:read` |
| `platform_tpm_nv_read` | Read NVRAM index | `tpm:read` |
| `platform_tpm_nv_write` | Write NVRAM index | `tpm:write` |
| `platform_tpm_nv_delete` | Undefine NVRAM index | `tpm:delete` |

The NV tools call `pkg/api/tpmnv`, the code gRPC and QUIC run, so they apply
the same bounds before the TPM is touched: the index must be an NV handle in
`0x01000000`-`0x01FFFFFF`, and a write's offset plus data length must fit the
65535-byte NV offset space (see [api.md](api.md)). The scopes are those of the
gRPC twins (`Info`, `ReadNVRAM`, `WriteNVRAM`, `UndefineNVRAM`).

### Tool Definitions

#### platform_tpm_info

Get TPM device information and capabilities.

**Input Schema:**
```json
{
  "type": "object",
  "properties": {}
}
```

**Example Response:**
```json
{
  "info": "...",
  "version": "2.0",
  "pcr_banks": ["sha1", "sha256"],
  "manufacturer": "IFX",
  "model": "SLB9670",
  "firmware_version": "7.85",
  "family": "2.0",
  "revision": 138,
  "vendor_id": "...",
  "fips_mode": true,
  "max_nvram_size": 2048,
  "lockout_counter": 0,
  "max_auth_fail": 31,
  "platform_srk_handle": "0x81000002",
  "ssrk_handle": "0x81000001",
  "is_simulator": false
}
```

`info` is the TPM's text summary. The fixed-property keys are absent when that
read fails; `is_simulator` comes from the TPM configuration. `pcr_banks` names
the banks the TPM allocates and is empty when the PCR read fails. Values shown
are examples.

#### platform_tpm_provision

Provision the TPM with owner authorization and create required keys. The result
is `{"success": true, "message": "TPM provisioned successfully"}`.

**Input Schema:**
```json
{
  "type": "object",
  "properties": {
    "owner_password": {
      "type": "string",
      "description": "Owner password (optional, uses default if empty)"
    }
  }
}
```

#### platform_tpm_clear

Clear the TPM, removing all keys and resetting owner authorization. The
password is presented as the lockout authorization. The result is
`{"success": true, "message": "TPM cleared successfully"}`.

**Input Schema:**
```json
{
  "type": "object",
  "properties": {
    "owner_password": {
      "type": "string",
      "description": "Owner password for authorization (optional)"
    }
  }
}
```

#### platform_tpm_ek

Get the Endorsement Key (EK) public key and handle. The result is `{"handle",
"public_key", "algorithm"}` with `public_key` base64-encoded.

**Input Schema:**
```json
{
  "type": "object",
  "properties": {}
}
```

#### platform_tpm_ek_cert

Get the Endorsement Key (EK) certificate in DER format (base64-encoded).
The result is `{"certificate", "subject", "issuer", "not_before", "not_after"}`.

**Input Schema:**
```json
{
  "type": "object",
  "properties": {}
}
```

#### platform_tpm_ek_import_cert

Import an EK certificate into the TPM NV storage. The result is
`{"success": true, "message": "EK certificate imported successfully"}`.

**Input Schema:**
```json
{
  "type": "object",
  "properties": {
    "certificate": {
      "type": "string",
      "description": "Base64-encoded DER certificate to import"
    }
  },
  "required": ["certificate"]
}
```

#### platform_tpm_ek_create

Create an Endorsement Key (EK) using the platform's configured algorithm. The
result is `{"success": true, "message": "EK created successfully", "handle": <handle>}`.

**Input Schema:**
```json
{
  "type": "object",
  "properties": {}
}
```

#### platform_tpm_ek_delete

Evict the Endorsement Key (EK) that `tpm.ek` configures from its persistent
handle (`TPM2_EvictControl`, TPM 2.0 Library Part 3 §28.5), authorised by the
`tpm.ek` hierarchy auth. The result is
`{"success": true, "message": "EK evicted", "handle": <handle>}`. The
required `handle` must name the configured `tpm.ek` handle; any other handle,
or none, is `InvalidArgument` and evicts nothing. An empty handle is
`NotFound`; a `tpm.ek` without a handle is `FailedPrecondition`.

**Input Schema:**
```json
{
  "type": "object",
  "properties": {
    "handle": {"type": "integer"}
  },
  "required": ["handle"]
}
```

#### platform_tpm_srk

Get a Storage Root Key (SRK) public key and handle: the SSRK by default, or
the PlatformSRK. The result is `{"handle", "public_key", "algorithm"}`.

**Input Schema:**
```json
{
  "type": "object",
  "properties": {
    "handle": {
      "type": "integer",
      "description": "0x81000001 (SSRK) or 0x81000002 (PlatformSRK); omitted or 0 means the SSRK"
    }
  }
}
```

#### platform_tpm_srk_create

Create the Shared SRK using the platform's configured algorithm. The result is
`{"success": true, "message": "SRK created successfully", "handle": <handle>}`.

**Input Schema:**
```json
{
  "type": "object",
  "properties": {}
}
```

#### platform_tpm_srk_delete

Evict the Shared SRK that `tpm.ssrk` configures from its persistent handle
(`TPM2_EvictControl`, TPM 2.0 Library Part 3 §28.5), authorised by the
`tpm.ssrk` hierarchy auth. The result is
`{"success": true, "message": "SRK evicted", "handle": <handle>}`. The
required `handle` must name the configured `tpm.ssrk` handle; any other
handle, or none, is `InvalidArgument` and evicts nothing. An empty handle is
`NotFound`; a `tpm.ssrk` without a handle is `FailedPrecondition`.

**Input Schema:**
```json
{
  "type": "object",
  "properties": {
    "handle": {"type": "integer"}
  },
  "required": ["handle"]
}
```

#### platform_tpm_iak

Get the Initial Attestation Key (IAK) public key and handle. The result is
`{"handle", "public_key", "algorithm", "name"}`; `name` is the key's TPM name,
base64-encoded.

**Input Schema:**
```json
{
  "type": "object",
  "properties": {}
}
```

#### platform_tpm_iak_create

Create an Initial Attestation Key (IAK) under the Endorsement Key hierarchy.
The result is `{"success": true, "message": "IAK created successfully", "handle": <handle>}`.

**Input Schema:**
```json
{
  "type": "object",
  "properties": {}
}
```

#### platform_tpm_iak_delete

Refused. The Initial Attestation Key (IAK) is TPM-resident and is not deleted;
the tool answers as `iak_delete` does, `FailedPrecondition`
(`ErrDeviceIdentityKeyNotDeletable`), and touches nothing. Delete the IAK
certificate with `iak_delete_cert`.

**Input Schema:**
```json
{
  "type": "object",
  "properties": {}
}
```

#### platform_tpm_quote

Generate a TPM quote for remote attestation, signed by the attestation key.

**Input Schema:**
```json
{
  "type": "object",
  "properties": {
    "nonce": {
      "type": "string",
      "description": "Base64-encoded nonce for freshness guarantee"
    },
    "pcrs": {
      "type": "array",
      "items": {"type": "integer"},
      "description": "PCR indices to include in the quote (0-23)"
    }
  },
  "required": ["nonce"]
}
```

The TPM quotes SHA-256(nonce || channel_binding), where `channel_binding` is
the TLS exporter of the connection and is returned with the quote.

#### platform_tpm_verify_quote

Verify a TPM quote against the attestation key that signed it — `ak_public`,
or the platform IAK when it is omitted — under the scheme the quote declares.
Requires scope `tpm:read`, as does `platform_tpm_quote`. The result is
`{"verified": bool, "message": string}`; a wrong scheme or key answers
`verified: false` with `signature_verification_failed: …`.

**Input Schema:**
```json
{
  "type": "object",
  "properties": {
    "quote": {
      "type": "string",
      "description": "Base64-encoded quote data"
    },
    "signature": {
      "type": "string",
      "description": "Base64-encoded quote signature"
    },
    "nonce": {
      "type": "string",
      "description": "Base64-encoded nonce used during quoting"
    },
    "channel_binding": {
      "type": "string",
      "description": "Base64-encoded channel binding the quote was produced under; the quote must then carry SHA-256(nonce || channel_binding)"
    },
    "ak_public": {
      "type": "string",
      "description": "Base64-encoded PKIX DER public key of the attestation key that signed the quote; omit it to verify against the platform IAK"
    },
    "signature_algorithm": {
      "type": "string",
      "description": "Signature scheme platform_tpm_quote declared, e.g. SHA256-RSAPSS; the signature is checked under it"
    }
  },
  "required": ["quote", "signature", "nonce", "signature_algorithm"]
}
```

#### platform_tpm_certify

Have the IAK certify that the key at a persistent handle is resident in this
TPM (TPM2_Certify). Requires scope `tpm:read`. It calls the same
`pkg/api/tpmcertify` layer as every other transport, so a zero or transient
handle, or a nonce over 64 bytes, is refused before the TPM is called
([api.md](api.md) §5). The result carries the `CertifyResponse` fields
(`certify_info`, `signature`, `signature_algorithm`, `certify_info_signature`,
`attesting_key_public`, `attested_key_public`, `attesting_key_public_area`,
`attested_key_public_area`, `nonce`), byte fields base64-encoded.

**Input Schema:**
```json
{
  "type": "object",
  "properties": {
    "key_handle": {
      "type": "integer",
      "description": "Persistent handle of the key to certify (0x81000000-0x81FFFFFF)"
    },
    "key_password": {
      "type": "string",
      "description": "Authorization value of the key, when it has one"
    },
    "nonce": {
      "type": "string",
      "description": "Base64-encoded qualifying data (at most 64 bytes) echoed in the attestation"
    }
  },
  "required": ["key_handle"]
}
```

#### platform_tpm_pcrs

Read Platform Configuration Register (PCR) values from the TPM. The result is
`{"banks": [{"algorithm", "pcrs": [{"index", "value"}]}]}` with each `value`
base64-encoded.

**Input Schema:**
```json
{
  "type": "object",
  "properties": {
    "indices": {
      "type": "array",
      "items": {"type": "integer"},
      "description": "PCR indices to read (0-23). If empty, reads all 24 PCRs."
    }
  }
}
```

#### platform_tpm_pcr_extend

Extend a PCR with measurement data (hash is computed by the TPM).

Scope `tpm:write`, the scope of gRPC `ExtendPCR` and QUIC's
`SubOpTPM2ExtendPCR`. The tool calls `pkg/api/tpmpcr`, the validator both run.
Empty `data` is `InvalidArgument`.

**Input Schema:**
```json
{
  "type": "object",
  "properties": {
    "pcr_index": {
      "type": "integer",
      "description": "PCR index to extend (0-23)"
    },
    "data": {
      "type": "string",
      "description": "Base64-encoded data to extend into the PCR"
    },
    "hash_alg": {
      "type": "string",
      "description": "PCR bank to extend: sha1, sha256, sha384 or sha512 (default sha256)"
    }
  },
  "required": ["pcr_index", "data"]
}
```

#### platform_tpm_eventlog

Retrieve the TPM event log (TCG PC Client format).

**Input Schema:**
```json
{
  "type": "object",
  "properties": {}
}
```

**Result:**

| Field | Type | Description |
|-------|------|-------------|
| `event_log` | string | The raw TCG2 event log, base64 |
| `format` | string | Always `"tcg2"` |
| `event_count` | integer | Number of parsed events |
| `entries` | array | The parsed events, as gRPC `EventLogEntry`: `event_num`, `pcr_index`, `event_type`, `digest_count`, `digests` (each `{algorithm_id, digest}`), `event_size`, `event_string` |

`entries` and `event_count` are absent when the log cannot be parsed; the raw `event_log` is still returned.

#### platform_tpm_capabilities

List the algorithm, command and ECC-curve names TPM2_GetCapability reports
(`algorithms`, `commands`, `ecc_curves`), the lists gRPC `GetCapabilities`
returns. A list the TPM refuses fails the call. Needs `tpm:read`. The fixed
properties (manufacturer, model, firmware, FIPS mode, ...) are in
`platform_tpm_info`.

**Input Schema:**
```json
{
  "type": "object",
  "properties": {}
}
```

#### platform_tpm_platform

Describe the TPM device. The result has `available`, `device`, `is_fips`,
`pcr_extended`, `can_seal`, `is_simulator` and `manufacturer`, and for each key
that is provisioned `ek_handle` and `ek_algorithm`, `srk_handle` and
`srk_algorithm`, `iak_handle` and `iak_algorithm`. Needs `tpm:read`.

**Input Schema:**
```json
{
  "type": "object",
  "properties": {}
}
```

#### platform_tpm_make_credential

Create a TPM2_MakeCredential challenge. With `ek_cert` and `iak_pub` the
challenge is made for that EK (verifier path); otherwise the local TPM's EK and
`ak_name` are used. The result is `{"credential_blob", "encrypted_secret",
"secret"}`, base64-encoded. Needs `tpm:read`.

**Input Schema:**
```json
{
  "type": "object",
  "properties": {
    "ak_name": {
      "type": "string",
      "description": "Base64-encoded AK name (local-EK path)"
    },
    "secret": {
      "type": "string",
      "description": "Base64-encoded secret to wrap (optional; random if omitted)"
    },
    "ek_cert": {
      "type": "string",
      "description": "Base64-encoded DER EK certificate (verifier path)"
    },
    "iak_pub": {
      "type": "string",
      "description": "Base64-encoded IAK public area (verifier path)"
    }
  }
}
```

#### platform_tpm_activate_credential

Activate a TPM2_MakeCredential challenge and recover the wrapped secret. The
result is `{"secret"}`, base64-encoded. Needs `tpm:write`.

**Input Schema:**
```json
{
  "type": "object",
  "properties": {
    "credential_blob": {
      "type": "string",
      "description": "Base64-encoded credential blob"
    },
    "encrypted_secret": {
      "type": "string",
      "description": "Base64-encoded encrypted secret"
    }
  },
  "required": ["credential_blob", "encrypted_secret"]
}
```

#### platform_tpm_random

Generate cryptographically secure random bytes from the TPM hardware RNG. The
result is `{"random_bytes", "num_bytes"}` with `random_bytes` base64-encoded.
More than 1024 bytes is refused.

**Input Schema:**
```json
{
  "type": "object",
  "properties": {
    "num_bytes": {
      "type": "integer",
      "description": "Number of random bytes to generate (1-1024, default: 32)",
      "default": 32
    }
  }
}
```

#### platform_tpm_seal

Seal data to the TPM, optionally binding to PCR state.

**Input Schema:**
```json
{
  "type": "object",
  "properties": {
    "data": {
      "type": "string",
      "description": "Base64-encoded data to seal"
    },
    "pcrs": {
      "type": "array",
      "items": {"type": "integer"},
      "description": "PCR indices for sealing policy (0-23)"
    },
    "cn": {
      "type": "string",
      "description": "Common name (key ID) of the sealed object; default platform-sealing-key"
    },
    "password": {
      "type": "string",
      "description": "Authorization value the unseal must present"
    }
  },
  "required": ["data"]
}
```

Runs gRPC `Seal` and returns `{"sealed_data"}`, base64-encoded. A PCR index outside 0-23 is
`-32602` (invalid params).

#### platform_tpm_unseal

Unseal TPM-sealed data.

**Input Schema:**
```json
{
  "type": "object",
  "properties": {
    "cn": {
      "type": "string",
      "description": "Common name of the sealed object"
    },
    "password": {
      "type": "string",
      "description": "Authorization value given at seal time"
    }
  },
  "required": ["cn"]
}
```

Runs gRPC `Unseal` and returns `{"data"}`, base64-encoded: an unknown `cn` is not-found, an empty one invalid
params. Requires `tpm:write`, where gRPC `Unseal` takes `tpm:read`.

#### platform_tpm_nv_list

List the defined NVRAM indexes. The result is `{"indexes": [{"handle",
"type", "size", "auth_read", "auth_write"}]}`, read from the TPM's fixed
properties.

**Input Schema:**
```json
{
  "type": "object",
  "properties": {}
}
```

#### platform_tpm_nv_read

Read data from an NVRAM index. The result is `{"index", "data", "size"}` with
`data` base64-encoded. A `size` that runs past the end of the index reads to
the end.

**Input Schema:**
```json
{
  "type": "object",
  "properties": {
    "index": {
      "type": "integer",
      "description": "NVRAM index to read from (0x01000000-0x01FFFFFF)"
    },
    "size": {
      "type": "integer",
      "description": "Number of bytes to read (optional, reads entire index if omitted)"
    },
    "offset": {
      "type": "integer",
      "description": "Byte offset to read from (default 0)"
    },
    "password": {
      "type": "string",
      "description": "Authorization password for the index or hierarchy its attributes select (optional)"
    }
  },
  "required": ["index"]
}
```

#### platform_tpm_nv_write

Write data to an NVRAM index. The result is `{"success", "message"}`. Data
that would run past offset 65535 is refused before any chunk is written.

**Input Schema:**
```json
{
  "type": "object",
  "properties": {
    "index": {
      "type": "integer",
      "description": "NVRAM index to write to (0x01000000-0x01FFFFFF)"
    },
    "data": {
      "type": "string",
      "description": "Base64-encoded data to write"
    },
    "offset": {
      "type": "integer",
      "description": "Byte offset to write at (default 0)"
    },
    "password": {
      "type": "string",
      "description": "Authorization password for the index or hierarchy its attributes select (optional)"
    }
  },
  "required": ["index", "data"]
}
```

#### platform_tpm_nv_delete

Undefine (delete) an NVRAM index. The result is `{"success", "message"}`.

**Input Schema:**
```json
{
  "type": "object",
  "properties": {
    "index": {
      "type": "integer",
      "description": "NVRAM index to undefine (0x01000000-0x01FFFFFF)"
    },
    "parent_password": {
      "type": "string",
      "description": "Owner hierarchy password (optional)"
    }
  },
  "required": ["index"]
}
```

`index` must fit in 32 bits, and `size` and `offset` in 16 bits. The values
are whole decimal numbers; anything else is refused with `-32602` (invalid params)
before the TPM is touched. Index 0 and empty `data` are refused the same way.
An index outside `0x01000000`-`0x01FFFFFF`, or a write past the NV offset space,
is refused by `pkg/api/tpmnv` before the TPM is touched.

### JSON-RPC Examples

#### Initialize Connection

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "initialize",
  "params": {
    "protocolVersion": "2024-11-05",
    "clientInfo": {
      "name": "tpm-client",
      "version": "1.0.0"
    }
  }
}
```

#### Call Tool

```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "method": "tools/call",
  "params": {
    "name": "platform_tpm_info",
    "arguments": {}
  }
}
```

#### Tool Response (Success)

```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "result": {
    "content": [
      {
        "type": "text",
        "text": "{\"info\":\"...\",\"manufacturer\":\"IFX\",\"model\":\"SLB9670\",\"firmware_version\":\"7.85\",\"is_simulator\":false}"
      }
    ]
  }
}
```

The `result` is an MCP `CallToolResult`: the tool's JSON object is the text of
its one `text` block (`pkg/api/mcp/server.go`,
[daemon api.md](../daemon/api.md) §1 "MCP tool results").

#### Tool Response (Error)

```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "error": {
    "code": -32004,
    "message": "service not available: tpm",
    "data": "platform_tpm_info"
  }
}
```

The code carries the error's class and `data` names the tool (see Error
Responses).

#### Quote Example

```json
{
  "jsonrpc": "2.0",
  "id": 3,
  "method": "tools/call",
  "params": {
    "name": "platform_tpm_quote",
    "arguments": {
      "nonce": "dGVzdG5vbmNl",
      "pcrs": [0, 1, 2, 3, 7, 8, 9]
    }
  }
}
```

#### Random Bytes Example

```json
{
  "jsonrpc": "2.0",
  "id": 4,
  "method": "tools/call",
  "params": {
    "name": "platform_tpm_random",
    "arguments": {
      "num_bytes": 64
    }
  }
}
```

### Connection

`platformd` serves MCP over HTTPS: POST JSON-RPC to `https://<host>:9445/mcp`
(default port `DefaultMCPPort`, `pkg/config/daemon.go`). The listener serves
TLS 1.3 only, with the daemon certificate; plain `http://` is not served. The
token goes in the `Authorization: Bearer` header. The MCP server package also
has a stdio transport, but the daemon runs it over HTTP, and `platform_tpm_quote`
is refused over stdio (no TLS connection to bind to). There is no
`platformctl mcp` command.

### Go Client Example

```go
type mcpRequest struct {
    JSONRPC string      `json:"jsonrpc"`
    ID      int64       `json:"id"`
    Method  string      `json:"method"`
    Params  interface{} `json:"params,omitempty"`
}

type mcpResponse struct {
    JSONRPC string          `json:"jsonrpc"`
    ID      int64           `json:"id"`
    Result  json.RawMessage `json:"result,omitempty"`
    Error   *mcpError       `json:"error,omitempty"`
}

// Call platform_tpm_info
req := mcpRequest{
    JSONRPC: "2.0",
    ID:      1,
    Method:  "tools/call",
    Params: map[string]interface{}{
        "name": "platform_tpm_info",
        "arguments": map[string]interface{}{},
    },
}

// The listener serves TLS 1.3 only; trust the platform CA.
client := &http.Client{Transport: &http.Transport{
    TLSClientConfig: &tls.Config{RootCAs: platformCAPool, MinVersion: tls.VersionTLS13},
}}

jsonReq, _ := json.Marshal(req)
httpReq, _ := http.NewRequest(http.MethodPost, "https://localhost:9445/mcp", bytes.NewReader(jsonReq))
httpReq.Header.Set("Content-Type", "application/json")
httpReq.Header.Set("Authorization", "Bearer "+token)
resp, _ := client.Do(httpReq)

var mcpResp mcpResponse
json.NewDecoder(resp.Body).Decode(&mcpResp)
```

### Error Responses

Common error codes and messages:

| Code | Message | Description |
|------|---------|-------------|
| `-32602` | Invalid params | Missing or invalid parameters (`InvalidArgument`) |
| `-32700` | Parse error | JSON parse error |
| `-32600` | Invalid request | Malformed JSON-RPC request |
| `-32601` | Method not found | Unknown method (`Unimplemented`) |
| `-32603` | Internal error | Server error, or any unlisted class |
| `-32001` | Authentication required | No token (`Unauthenticated`) |
| `-32002` | Invalid token | Token rejected |
| `-32003` | Permission denied | Scope missing (`PermissionDenied`) |
| `-32004` | Service unavailable | No TPM (`Unavailable`) |
| `-32005` | Not found | `NotFound` |
| `-32006` | Already exists | `AlreadyExists` |
| `-32007` | Failed precondition | `FailedPrecondition` |
| `-32008` | Deadline exceeded | `DeadlineExceeded` |

A tool error's code is its class (`mcpwire.CodeForClass`,
`sdk/go/wire/mcpwire/errorcodes.go`); the message is the error text.

### Notes

- Binary data must be base64-encoded in JSON
- PCR indices must be in range 0-23
- Random byte count is limited to 1024 bytes per request
- NV indexes are in `0x01000000`-`0x01FFFFFF`

---

## Unix socket reference

How to reach the TPM service over the local socket. The cross-transport
contract is [api.md](api.md).

Socket Path: `/run/platformd.sock`
Protocol: gRPC over Unix domain socket

### Overview

The Unix socket interface provides local IPC for CLI tools and local services.
It serves the same gRPC services as the TCP interface, over a Unix domain
socket and without TLS. The path is `platformd serve --socket-path` (default
`/run/platformd.sock`).

### Connection

```go
import (
    "google.golang.org/grpc"
    "google.golang.org/grpc/credentials/insecure"
    platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

conn, err := grpc.NewClient(
    "unix:///run/platformd.sock",
    grpc.WithTransportCredentials(insecure.NewCredentials()),
)
if err != nil {
    return err
}
defer conn.Close()

client := platformv1.NewTPMServiceClient(conn)
```

### Available Methods

All methods from the [gRPC API](#grpc-reference) are available via Unix socket:

#### Device Information and Management

| Method | Description |
|--------|-------------|
| `Info` | Get TPM device information |
| `GetCapabilities` | List the algorithms, commands and ECC curves the TPM implements |
| `GetPlatformAttributes` | Describe the TPM device and its provisioned EK, SRK and IAK |
| `Provision` | Provision TPM with owner authorization |
| `Clear` | Clear TPM and reset authorization |

#### Endorsement Key Operations

| Method | Description |
|--------|-------------|
| `GetEK` | Get Endorsement Key |
| `CreateEK` | Create Endorsement Key |
| `DeleteEK` | Delete Endorsement Key |
| `GetEKCertificate` | Get EK certificate |
| `ImportEKCertificate` | Import EK certificate |

#### Storage Root Key Operations

| Method | Description |
|--------|-------------|
| `GetSRK` | Get Storage Root Key |
| `CreateSRK` | Create Storage Root Key |
| `DeleteSRK` | Delete Storage Root Key |

#### Attestation Key Operations

| Method | Description |
|--------|-------------|
| `GetAK` | Get Attestation Key |
| `CreateAK` | Create Attestation Key |
| `DeleteAK` | Refused with `FailedPrecondition`: the AK is the IAK, which is not deleted |

#### Attestation Operations

| Method | Description |
|--------|-------------|
| `Quote` | Generate attestation quote over PCRs |
| `VerifyQuote` | Verify quote signature |
| `Certify` | IAK certifies a persistent key (TPM2_Certify) |
| `GetEventLog` | Get TPM event log |
| `GetPCRs` | Read PCR values |
| `ExtendPCR` | Extend a PCR with data (`tpm:write`) |
| `MakeCredential` | Create a TPM2_MakeCredential challenge |
| `ActivateCredential` | Activate a challenge and recover the wrapped secret |

#### Seal and Unseal Operations

| Method | Description |
|--------|-------------|
| `Seal` | Seal data with optional PCR policy |
| `Unseal` | Unseal TPM-sealed data |

#### NVRAM Operations

| Method | Description |
|--------|-------------|
| `DefineNVRAM` | Define NVRAM index |
| `WriteNVRAM` | Write NVRAM data |
| `ReadNVRAM` | Read NVRAM data |
| `UndefineNVRAM` | Delete NVRAM index |

#### Random Number Generation

| Method | Description |
|--------|-------------|
| `GetRandom` | Get random bytes from TPM |

### Usage Examples

#### Get TPM Info

```go
resp, err := client.Info(ctx, &platformv1.TPMInfoRequest{})
if err != nil {
    return err
}

fmt.Printf("Manufacturer: %s\n", resp.GetManufacturer().GetName())
fmt.Printf("FIPS Mode: %v\n", resp.FipsMode)
```

#### Provision TPM

```go
resp, err := client.Provision(ctx, &platformv1.TPMProvisionRequest{
    OwnerPassword: "secure-password",
})
if err != nil {
    return err
}

fmt.Printf("Status: %v\n", resp.Status.Success)
```

#### Get Endorsement Key

```go
resp, err := client.GetEK(ctx, &platformv1.GetEKRequest{})
if err != nil {
    return err
}

fmt.Printf("Handle: %d\n", resp.Handle)
fmt.Printf("Algorithm: %v\n", resp.Algorithm)
```

#### Quote PCRs

```go
nonce := make([]byte, 32)
rand.Read(nonce)

resp, err := client.Quote(ctx, &platformv1.QuoteRequest{
    PcrIndices: []uint32{0, 1, 2, 3, 7, 8, 9},
    Nonce:      nonce,
})
if err != nil {
    return err
}

fmt.Printf("Quote length: %d bytes\n", len(resp.Quote))
fmt.Printf("Signature length: %d bytes\n", len(resp.Signature))
```

A request that did not arrive over TLS is refused (the quote is bound to the
TLS connection), so over the Unix socket `Quote` fails; quote over gRPC
TCP. See [Attestation](attestation.md#quote-request-example).

#### Read PCRs

```go
resp, err := client.GetPCRs(ctx, &platformv1.GetPCRsRequest{
    Indices: []uint32{0, 1, 2, 3, 7},
    Bank:    platformv1.PCRBank_PCR_BANK_SHA256,
})
if err != nil {
    return err
}

for _, pcr := range resp.PcrValues {
    fmt.Printf("PCR[%d]: %x\n", pcr.Index, pcr.Value)
}
```

#### Seal Data

```go
resp, err := client.Seal(ctx, &platformv1.SealRequest{
    Data:       []byte("my-secret-data"),
    Cn:         "app-secret",
    PcrIndices: []uint32{7, 8, 9},
    PcrBank:    platformv1.PCRBank_PCR_BANK_SHA256,
})
if err != nil {
    return err
}

fmt.Printf("Sealed data length: %d bytes\n", len(resp.SealedData))
```

#### Unseal Data

```go
resp, err := client.Unseal(ctx, &platformv1.UnsealRequest{
    Cn: "app-secret",
})
if err != nil {
    return err
}

fmt.Printf("Unsealed data: %s\n", string(resp.Data))
```

The daemon seals under the SSRK; Unseal reads only `cn` and `password`. See
[Sealing](engineering.md#sealing-and-pcr-policies).

#### Get Random Bytes

```go
resp, err := client.GetRandom(ctx, &platformv1.GetRandomRequest{
    NumBytes: 32,
})
if err != nil {
    return err
}

fmt.Printf("Random bytes: %x\n", resp.RandomBytes)
```

#### NVRAM Operations

```go
// Define NV index
_, err := client.DefineNVRAM(ctx, &platformv1.DefineNVRAMRequest{
    Index:    0x01C00100,
    Size:     256,
    Password: "nv-password",
})
if err != nil {
    return err
}

// Write NVRAM
_, err = client.WriteNVRAM(ctx, &platformv1.WriteNVRAMRequest{
    Index:    0x01C00100,
    Data:     []byte("test data"),
    Password: "nv-password",
})
if err != nil {
    return err
}

// Read NVRAM
resp, err := client.ReadNVRAM(ctx, &platformv1.ReadNVRAMRequest{
    Index:    0x01C00100,
    Password: "nv-password",
    Size:     256,
})
if err != nil {
    return err
}

fmt.Printf("NVRAM data: %s\n", string(resp.Data))

// Delete NVRAM
_, err = client.UndefineNVRAM(ctx, &platformv1.UndefineNVRAMRequest{
    Index: 0x01C00100,
})
if err != nil {
    return err
}
```

### Permissions

The daemon creates the socket with mode `0660` (`SocketMode`,
`pkg/api/daemon/config.go`). It sets no group: the socket keeps the owner and
group of the `platformd` process, so a client must run as that user or in that
group.

```bash
ls -la /run/platformd.sock
```

### Security Considerations

1. **Local Only**: Unix sockets only accept local connections
2. **File Permissions**: Socket access is controlled by the socket's mode
3. **No TLS**: The socket serves plain gRPC; TLS-bound calls such as `Quote`
   are refused
4. **SO_PEERCRED**: The server reads the caller's kernel-verified UID/GID/PID
   and puts them in the request context (`pkg/util/peercred`)
5. **No Network Exposure**: Cannot be accessed remotely

### Performance Benefits

- No TLS handshake overhead
- No TCP/IP stack
- Suitable for high-frequency local operations

### Error Handling

All errors follow standard gRPC status codes.

The socket serves the same `IDevIDService` as gRPC, so `DeleteIDevID` and
`DeleteIAK` are refused with `FailedPrecondition`: the key stays in the TPM
and nothing is changed — no key, no certificate, no state.
`TPMService.DeleteAK` names the same IAK and is refused the same way. `DeleteIDevIDCertificate` and
`DeleteIAKCertificate` delete the certificates.

```go
resp, err := client.Info(ctx, &platformv1.TPMInfoRequest{})
if err != nil {
    if st, ok := status.FromError(err); ok {
        switch st.Code() {
        case codes.Unavailable:
            fmt.Println("TPM service not available")
        case codes.Internal:
            fmt.Println("TPM error:", st.Message())
        default:
            fmt.Println("Error:", st.Message())
        }
    }
    return err
}
```

### Connection Pooling

For applications making many concurrent requests, consider reusing the connection:

```go
// Single connection, reused for all operations
conn, err := grpc.NewClient(
    "unix:///run/platformd.sock",
    grpc.WithTransportCredentials(insecure.NewCredentials()),
)
if err != nil {
    return err
}
defer conn.Close()

client := platformv1.NewTPMServiceClient(conn)

// All calls use the same connection
for i := 0; i < 100; i++ {
    resp, _ := client.Info(ctx, &platformv1.TPMInfoRequest{})
    // ...
}
```

### Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `PLATFORMCTL_CONTEXT` | platformctl context to use; a local context names the socket | the config's current context (`/run/platformd.sock`) |
| `GRPC_GO_LOG_VERBOSITY_LEVEL` | grpc-go log verbosity (0-99) | 0 |
| `GRPC_GO_LOG_SEVERITY_LEVEL` | grpc-go log severity (info, warning, error) | error |

### Debugging

Enable gRPC debug logging:

```bash
export GRPC_GO_LOG_VERBOSITY_LEVEL=99
export GRPC_GO_LOG_SEVERITY_LEVEL=info
platformctl tpm info
```

Check socket availability:

```bash
# Verify socket exists
stat /run/platformd.sock

# Test connection with nc
nc -U /run/platformd.sock

# Test with grpcurl (the daemon registers no reflection service)
grpcurl -plaintext -unix \
  -import-path pkg/api/grpc/proto -proto tpm.proto \
  /run/platformd.sock platform.v1.TPMService.Info
```

---

## 11. Versioning

REST under `/api/v1`; gRPC package `platform.v1`; QUIC `ProtocolVersion` `0x01`.
Nothing in this feature is deprecated.

## 12. Related

- [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [user.md](user.md)
- [`docs/daemon/api.md`](../daemon/api.md) — transports, framing, opcodes, the
  authorization picture
- [`docs/vtpm/api.md`](../vtpm/api.md) — the virtual-TPM transport matrix
- [`docs/attestation/api.md`](../attestation/api.md) — what consumes a quote
