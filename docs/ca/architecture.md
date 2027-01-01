# CA Architecture

> **Status: NORMATIVE** · Scope: `pkg/ca/`, `pkg/acme/`, the CA transport layer · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: architecture (this file) · [engineering.md](engineering.md) ·
> [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md) ·
> [Configuration](engineering.md#configuration) · [acme.md](acme.md).

## The problem

Everything on this platform is identified by a certificate: nodes, devices,
workloads, service endpoints, agents. At that volume, issuance has to be
automatic, and the thing that authorises issuance cannot be a human or a shared
secret.

## The shape chosen

**Host the stack's CA; do not build one.** go-xkms owns `TrustedCA` and the
ACME implementation; this repository consumes them through
`go-quicbaas/sdk/go` and serves the result as the platform's certificate
surface.

What is local is a small set of adapters, the request rules and the transport
frontage:

```
pkg/ca/quicbaas/keystore_adapter.go   pkg/ca/quicbaas/kms_adapter.go
pkg/ca/issuance/                      pkg/acme/storage/quicbaas/
pkg/store/certstore/adapter.go        pkg/store/object/objstore_adapter.go
```

`pkg/ca/quicbaas/` is the two key adapters with their errors file.
`pkg/ca/issuance/` holds the key store names, the checks Sign CSR runs before
the CA signs, and the order of a renewal.

Authorization for ACME issuance comes from **challenge types**, and the ones
that matter here are `endorse-01`, `enroll-01` and `device-attest-01`: a device
proves what it is from hardware rather than proving control of a name. This build
does not offer `device-attest-01` yet ([acme.md](acme.md)).

### Alternatives rejected

| Alternative | Why it was rejected |
|---|---|
| **Implement a CA in the platform** | Two CA implementations are two sets of certificate-parsing bugs, two audit surfaces and two things to certify. |
| **Manual issuance for platform identities** | At the scale of "every node, device, workload and agent", a human in the loop means either long-lived certificates or an outage. |
| **Name-based challenges only (`http-01` / `dns-01`)** | Proving control of a name proves nothing about the machine. The TPM-based challenges let a device prove its hardware identity. Name challenges remain available for services. |
| **Unlimited ACME endpoints** | An unrated certificate-issuance endpoint is a denial-of-service surface and an issuance-abuse surface. Every ACME protocol route carries a rate limiter ([api.md](api.md) §3). |
| **Serving the CA bundle only over authenticated transports** | A client with no trust cannot authenticate. The web service serves `/ca/bundle`, `/ca/root`, `/ca/intermediate` and `/ca/bootstrap` without credentials, and `/acme/ca-bundle` without credentials or a rate limiter. |
| **An unrevoke operation** | Revocation is published in a CRL that relying parties may have cached and acted on. Un-publishing it would make the CRL untrustworthy. Issue a new certificate instead. |

## Component boundaries

| Piece | Location | Owner |
|---|---|---|
| **CA implementation, ACME protocol, certificate management** | go-xkms `TrustedCA`, reached through `go-quicbaas/sdk/go` | **not this repo** |
| **Key management for CA keys** | the stack's KMS, reached through `pkg/ca/quicbaas/` | **not this repo** |
| CA key store adapter | `pkg/ca/quicbaas/keystore_adapter.go` | this repo |
| CA KMS client adapter | `pkg/ca/quicbaas/kms_adapter.go` | this repo |
| Sign CSR checks, renewal order | `pkg/ca/issuance/` | this repo |
| CA assembly (load, initialise, stores) | `pkg/app/ca_factory.go`, `App.LoadCA`, `App.InitCA` | this repo |
| ACME storage adapter | `pkg/acme/storage/quicbaas/` | this repo |
| Certificate store adapter | `pkg/store/certstore/adapter.go` | this repo |
| Object store adapter | `pkg/store/object/objstore_adapter.go` | this repo |
| gRPC `CAService` | `pkg/api/daemon/ca_grpc_service.go`, `ca_grpc_lifecycle.go` | this repo |
| REST CA routes, web service | `pkg/webservice/v1/rest/ca/` | this repo |
| REST CA routes, daemon listener | `pkg/api/rest/ca_handlers.go` | this repo |
| **ACME protocol server** | `pkg/webservice/v1/router/acme.go` | this repo hosts it |
| QUIC CA handlers | `pkg/api/quic/ca_handlers.go` | this repo |
| MCP `ca_*` tools | `pkg/api/mcp/ca_tools.go` | this repo |
| **EAB credentials** | `pkg/eab/` — [`docs/eab/`](../eab/) | this repo, separate feature |
| **DNS-01 challenge records** | `pkg/dns/` — [`docs/dns/`](../dns/) | this repo, separate feature |

## Trust boundaries

1. **Requester → CA.** Crossed by an ACME challenge or an authenticated platform
   call. With TPM-based challenges the crossing is attested rather than asserted.
2. **CA → its own keys.** CA private keys live in the stack's KMS. The CA signs
   by key ID; no transport handler holds a private key.
3. **Public trust material.** On the web service, `/ca/bundle`, `/ca/root`,
   `/ca/intermediate`, `/ca/bootstrap`, `/ca/crl` and `/ca/info` are
   unauthenticated: they are how a client with no trust acquires some, and how a
   relying party checks what it already has. They are the whole of
   `CARouter.RegisterPublicRoutes`. Everything that issues, revokes, renews,
   verifies, lists issued certificates, initialises the CA or changes a trust
   store is in the gated `CARouter.RegisterRoutes`.
4. **The system trust store.** `install-ca-certificates` lets this CA
   impersonate anything to that host. Routine on a platform node, a decision
   elsewhere.
5. **Revocation.** One-way and published. Relying parties act on the reason
   code.

## What this feature deliberately does not do

- **It does not implement certificate issuance or the ACME protocol.** Adapters,
  request rules and frontage only. Sign CSR parses the request for the checks it
  runs before the CA signs ([engineering.md](engineering.md) §1).
- **It does not implement the TPM challenge protocol.** `endorse-01`,
  `enroll-01` and `device-attest-01` are the stack's.
- **It does not hold CA private keys.**
- **It has no unrevoke.**
- **It serves no OCSP responder route.** Revocation status is published through
  the CRL.

## Hierarchy

The `certificate-authority.identity` list in the configuration file is the
hierarchy: the root first, then the intermediate it signs. `selected-ca` names
the identity that issues; when more than one identity is configured and
`selected-ca` is 0, the platform uses the first intermediate. Every key, with
its type and default, is in [Configuration](engineering.md#configuration).

```
identity[0]  root CA            self-signed
    |
identity[1]  intermediate CA    signed by the root, issues certificates
    |
issued certificates             platform services, devices, code signing
```

## Keys

Each identity gets its own key store, `QuicBaaSKeyStore`, built by
`CAStoreFactory`. It creates, reads and uses keys through the stack's KMS and
crypto clients and names them:

```
ca.<ca common name>.<key common name>.<rsa|ecdsa|ed25519>
```

To sign, the key store sends the digest and the key ID to the KMS and gets a
signature back. Which KMS backend holds the key, and where a software key is
kept on disk, is in [Configuration](engineering.md#configuration).

## Issuance

1. A transport handler checks the caller's scope and maps the request to the
   CA's request type.
2. The CA generates a key in the requested store, builds the certificate from
   the request and its own identity, and signs it with the issuing identity's
   key.
3. The certificate is written through the certificate store adapter and returned.

Sign CSR replaces step 2's key generation: it certifies a key the KMS already
holds, for code signing only ([api.md](api.md) §2).

Renewal is `issuance.Renew`, on every transport, one at a time for a common
name: refuse a certificate that is revoked (the CA's memory and its stored
records are both asked) or is no longer the one in the store,
rotate the key to new material under its name, remove the old certificate from
the store, issue on the rotated key, and revoke the old certificate last. If
the issue fails, the old certificate goes back into the store unrevoked. If the
revoke fails, the renewal fails. The old certificate then goes back only when it
is known not to be revoked and the CA could revoke the new one; otherwise the
store keeps the new one.

## Revocation

Revoking writes one record per certificate, `revocations/<serial>.json`, with
the fields `serial`, `reason`, `revoked_at` and `deleted_keys`. The CRL is
generated from those records and signed by the CA. It is served on request:
`GET /api/v1/ca/crl` on REST, `GetCRL` on gRPC, `OpCACRL` on QUIC, `ca_crl` on
MCP. Nothing pushes it to an external distribution point; the URLs an issued
certificate carries (`crl-distribution-points`, `ocsp-servers`) are the ones
configured on the identity.

## Persistence

There is no CA database and no SQL schema. Certificates and revocation records
are objects in the platform's object storage, under a prefix for each identity,
and certificates are looked up by serial. CA keys live in the KMS, not in a
table.

## Related documentation

- [User guide](user.md) - issuing, renewing and revoking
- [ACME](acme.md) - ACME server, challenges and client
- [Configuration](engineering.md#configuration) - configuration reference
- [API Reference](api.md) - every operation on every transport
- [TPM Architecture](../tpm/architecture.md) - TPM key storage
- [KMS Architecture](../kms/architecture.md) - key management service
