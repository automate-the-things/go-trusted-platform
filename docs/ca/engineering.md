# Certificate Authority (re-export frontage) — Engineering Contract

> **Status: NORMATIVE** · Scope: `pkg/ca/`, `pkg/acme/`, the CA transport layer · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> Design and boundaries: [architecture.md](architecture.md). Transport matrix:
> [api.md](api.md).

---

## 1. This repository does not implement a CA

That is the first thing to know, and the package tree says it plainly.
`pkg/ca/` holds two packages:

```
pkg/ca/
    issuance/          (store names, Sign CSR policy, renewal order)
        errors.go
        issuance.go
        renew.go
        issuancetest/  (test support)
    quicbaas/
        errors.go
        keystore_adapter.go
        kms_adapter.go
```

`pkg/acme/` contains one directory: `storage/quicbaas/`.

The CA and ACME implementation is go-xkms's `TrustedCA`, consumed through
`go-quicbaas/sdk/go`. This repository supplies **adapters, request rules and
transport frontage** and serves the result as the platform's CA surface.

| File | Role |
|---|---|
| `pkg/ca/quicbaas/keystore_adapter.go` | `QuicBaaSKeyStore`: the key store the CA signs through, over the stack's KMS and crypto clients |
| `pkg/ca/quicbaas/kms_adapter.go` | `QuicBaaSKMSAdapter`: the CA's KMS client interface (`trustedca.CAKMSClient`) over the stack's KMS client |
| `pkg/acme/storage/quicbaas/` | ACME storage over the stack |
| `pkg/store/certstore/adapter.go` | Certificate store |
| `pkg/store/object/objstore_adapter.go` | Object store |

`App.LoadCA` and `App.InitCA` build the CA. `CAStoreFactory`
(`pkg/app/ca_factory.go`) gives each CA identity its own key store
(`QuicBaaSKeyStore`), certificate store and object store.

### Sign CSR's checks

Sign CSR certifies a KMS key for code signing. Before `issuance.SignCSR` calls
the CA's `SignCSR`, it:

- parses the CSR and verifies its self-signature (`parseCSR`);
- refuses any subject attribute but the common name and any subject alternative
  name (`checkNamesOnlyTheKey`);
- requires the CSR's key to be the KMS key the common name names
  (`checkKMSKey`).

These are the only checks on a CSR in this repository. The KMS lookup belongs
here because the KMS key names are the platform's.

**Never add certificate logic here.** If something is missing, it is missing in
go-xkms or in the quicbaas SDK, and the fix belongs there.

## 2. Exported surface

There is no CA type exported from this repository. The surface is:

- **gRPC** `CAService` — 13 RPCs (`pkg/api/grpc/proto/ca.proto`). platformd
  serves the implementation in `pkg/api/daemon/ca_grpc_service.go` and
  `ca_grpc_lifecycle.go`.
- **REST** — `pkg/webservice/v1/rest/ca/` on the web service, `CAHandlers` in
  `pkg/api/rest/ca_handlers.go` on the daemon's REST listener, and the ACME
  router `pkg/webservice/v1/router/acme.go`.
- **QUIC** — nine opcodes, `0xA0`–`0xA8`, plus Sign CSR at `0xCD`/`0x07`.
- **MCP** — ten `ca_*` tools.
- **SDK** — `sdk/go/services/ca`.

Sign CSR's policy and its `ca:sign-csr` check live once, in
`pkg/ca/issuance` (`SignCSR`, `AuthorizeSignCSR`); every transport's handler
calls them rather than restating them. gRPC adds the one transport-specific
grant, root on the Unix socket (`grpc.AuthorizeSignCSR`).

## 3. ACME is a protocol server, not a management API

`pkg/webservice/v1/router/acme.go` (`ACMERouter.RegisterRoutes`) mounts the
RFC 8555 endpoints under `/acme`: directory, new-nonce, new-account, account,
new-order, orders, order, finalize, authz, challenge, cert, revoke-cert and
key-change, plus a `ca-bundle` route. [api.md](api.md) §3 lists each one with
its limit.

Two structural facts:

1. **Every protocol route is rate-limited** through a
   `*trustedca.ACMERateLimiter`. new-account, account and key-change share one
   limiter; every other route has its own. An unlimited ACME endpoint is an
   unlimited certificate-issuance endpoint. The limits are constants in
   `RegisterRoutes`; no configuration key changes them.
2. **`ca-bundle` is the one route with no rate limiter** — it publishes the CA
   bundle, which is public information by design.

`trustedca` is the go-xkms ACME package, imported through the quicbaas SDK. The
platform hosts the server and does not implement the protocol.

## 4. Certificate lifecycle

The 13 gRPC RPCs are `GetCAInfo`, `InitCA`, `InstallCACertificates`,
`UninstallCACertificates`, `IssueCertificate`, `SignCSR`, `GetCertificate`,
`ListCertificates`, `RevokeCertificate`, `RenewCertificate`,
`VerifyCertificate`, `GetCRL`, `GetCABundle`.

**REST carries all 13.** `InitCA` is `POST /api/v1/ca/init` (scope
`ca:create`), `InstallCACertificates` is `POST /api/v1/ca/trust/install` and
`UninstallCACertificates` is `POST /api/v1/ca/trust/uninstall` (both scope
`trust:write`); `RenewCertificate` is
`POST /api/v1/ca/certificates/{serial}/renew` and `VerifyCertificate` is
`POST /api/v1/ca/certificates/verify` — see [api.md](api.md). Revocation is
`DELETE /api/v1/ca/certificates/{serial}` on the web service and
`POST /api/v1/ca/certificates/{serial}/revoke` on the daemon's REST listener.

## 5. The request fields REST maps itself

The web service's issue route reads the key algorithm from the gRPC message and
turns it into the CA's key parameters (`CAHandlers.IssueCertificate`,
`protoKeyParameters` in `pkg/webservice/v1/rest/ca/handlers.go`). `is_ca` and
`max_path_len` are fields of the message and reach the CA from there.

## 6. Invariants

1. **CA keys are created in the CA's key store, never handed to a transport.**
   They are KMS keys named
   `ca.<ca common name>.<key common name>.<rsa|ecdsa|ed25519>`
   (`QuicBaaSKeyStore.keyIDFromAttrs`). Where the KMS keeps a software key on
   disk, and how to back it up, is in [configuration.md](configuration.md).
2. **`InitCA` never re-keys.** On an initialised CA it answers "CA already
   initialised" with the CA's information; with `force` it is refused with
   `FailedPrecondition`.
3. **The web service's bundle and bootstrap routes are public.** A client uses
   them to establish trust before it has any; they must remain reachable
   without credentials. The gRPC, QUIC and MCP forms need `ca:read`.
4. **Revocation is durable and one-way.** There is no unrevoke RPC.
5. **ACME rate limiting is a security control**, not a courtesy.
6. **Every transport renews through `issuance.Renew`** (`pkg/ca/issuance/renew.go`):
   revoke without deleting the key, rotate the key under its name, remove the
   old certificate, issue on the rotated key. A revoke with `DeleteKeys` leaves
   the name reserved in the SDK KMS, and the issue then fails with
   `already_exists`.

## 7. Test strategy

| Layer | Location | Covers |
|---|---|---|
| Unit | `pkg/webservice/v1/router/acme_test.go`, `pkg/webservice/v1/rest/ca/*_test.go` | Route registration, handler behaviour |
| Integration | `test/integration/ca/`, `test/integration/acme/` | End-to-end issuance; the acme suite's CLI leg asserts each verb's validation errors and its typed SDK-gap refusal ([cli.md §3](cli.md)), and `ErrCLINoACMEVerb` for operations with no verb |
| Device activation | `pkg/app/idevid_activation_test.go` | An enrolled device fetches its profile and activates over mTLS with its IDevID against the real enrollment hook, policy engine and device router; a second activation is a 404 and the port stays authorized |
| Transport parity | `pkg/api/daemon/ca_transport_parity_test.go` | Issue and get through the SDK on every transport return the gRPC service's certificate and send the CA the same request ([api.md](api.md) §2) |

## 8. Observability

Private key material must never reach a log. The adapters pass key IDs and
signatures between the CA and the KMS, not private keys.

## 9. Related

- [architecture.md](architecture.md) · [api.md](api.md) · [cli.md](cli.md) · [user.md](user.md)
- [`docs/kms/`](../kms/) — the other half of the stack re-export frontage
- [`docs/device/`](../device/) — IDevID enrollment, which consumes issuance
- [`docs/eab/`](../eab/) — ACME External Account Binding credentials
- [`docs/dns/`](../dns/) — DNS-01 challenge records
- [acme.md](acme.md) — the ACME server, its challenges and its client
- [configuration.md](configuration.md) — every CA configuration key
- Certificates, CSRs and CRLs are DER on the wire and PEM in files. DER is the
  canonical variant of ASN.1's Basic Encoding Rules; for background see
  [A Warm Welcome to ASN.1 and DER](https://letsencrypt.org/docs/a-warm-welcome-to-asn1-and-der/).
