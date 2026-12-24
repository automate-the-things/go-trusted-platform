# Trusted Registry Architecture

> **Status: NORMATIVE** · Scope: `pkg/registry/` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: architecture (this file) · [engineering.md](engineering.md) ·
> [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

## The problem

A container registry authenticates a *principal*. That is the wrong unit for a
trusted-computing platform, where the question is not "who is asking" but "is
the machine that asks still the machine we enrolled". A stolen registry
credential works from anywhere; a TPM quote does not.

## The shape chosen

The transport authenticates a caller. The registry core also has a check for
TPM attestation evidence, `VerifyClient`: it compares a client's evidence with
the enrolled attestation keys, the required PCR values and a nonce the registry
issued. Images are encrypted in the ocicrypt encrypted-layer format before they
are pushed, with their layer keys in go-xkms, and no registry decrypts them.

The parts the daemon runs, and the parts it does not:

| Part | On `platformd` |
|---|---|
| Image storage, tags, listing, deletion | On. `initRegistryServiceOnConfig` (`pkg/daemon/commands/registry_init.go`) builds the registry at start |
| Manifest signing | On when the daemon has an SDK client |
| Caller authentication | By the transport: scopes and roles on gRPC, REST and MCP, the caller gate on `/v2` ([api.md](api.md) §3 and §5) |
| Attestation gate (`VerifyClient`) | Off. `RequireAttestation` is false in the daemon's registry configuration |
| The registry's own TLS listener | Off. The daemon's listeners carry the registry routes |
| Per-layer encryption by the registry | Off. The daemon wires no encryptor, so a request to encrypt is refused with `ErrEncryptionNotConfigured` and nothing is stored |

A failure to build the registry does not stop the daemon: it runs without the
registry service.

### Alternatives rejected

| Alternative | Why it was rejected |
|---|---|
| **Bearer tokens or basic auth, with attestation as an added factor** | Anything that can be copied off the node defeats the premise. |
| **Whole-image encryption under one key** | A new key would mean encrypting every layer of every image again. With per-layer keys only the small wrapped keys change. |
| **A plain OCI registry behind an authenticating reverse proxy** | The registry itself would still be reachable by anything that could route to it. |
| **Signing only, no encryption** | Signatures prove provenance but leave layer contents readable to anyone who reaches storage. |
| **A bespoke pull protocol instead of OCI distribution `/v2`** | Standard tooling would stop working, and every consumer would need a platform-specific client. |

## Component boundaries

| Piece | Where |
|---|---|
| Registry core and attestation verification | `pkg/registry/registry.go`, `pkg/registry/auth.go` |
| Manifest signing | `pkg/registry/manifest_signer.go`, `pkg/registry/sdk_signer.go` |
| Per-layer encryption envelope | `pkg/registry/encryption.go`, `pkg/registry/encryption_envelope.go` |
| OCI distribution `/v2` routes and their storage backend | `pkg/webservice/v1/rest/registry/ocidist.go`, `pkg/registry/ocidist_backend.go` |
| REST routes `/api/v1/compute/images` | `pkg/webservice/v1/rest/registry/`; the daemon REST server mounts the same handlers (`SetRegistryHandlers`, `pkg/api/daemon/rest_service.go`) |
| gRPC `RegistryService` | `pkg/api/grpc/proto/registry.proto`, `pkg/api/grpc/registry_service.go`, `pkg/registry/grpc_adapter.go` |
| MCP tools | `pkg/api/mcp/registry_tools.go`, `pkg/api/daemon/mcp_registry.go` |
| Signing keys | The KMS, through the quicbaas SDK. The registry never holds a private key |

```mermaid
flowchart LR
    CLI[platformctl / SDK] -->|gRPC, REST, MCP| SVC[RegistryService adapter]
    OCI[OCI tooling] -->|/v2| GATE[Caller gate]
    GATE --> DIST[Distribution backend]
    SVC --> REG[Registry]
    REG --> BLOBS[(Blobs: local files)]
    REG --> META[(Manifests and tags)]
    DIST --> BLOBS
    DIST --> META
    REG -->|sign digest| KMS[SDK KMS]
```

### TrustedRegistry

`TrustedRegistry` (`pkg/registry/registry.go`) is the interface of the core:
`Push`, `Pull`, `Delete`, `List`, `VerifyClient`, `EncryptImage`,
`DecryptImage` and `Close`. `Registry` in the same file implements it. Images
cross the interface as pointers. `Registry` does not carry out `EncryptImage`
and `DecryptImage`: after their checks both return `ErrImageNotFound`.

### Decision: manifests are signed with the SDK KMS key the push names

A push with `sign` set is signed by the registry, after encryption and before
anything is stored. The registry signs through `SigningKMSClient`
(`pkg/registry/manifest_signer.go`), and the daemon wires `SDKSigner`
(`pkg/registry/sdk_signer.go`) on the quicbaas SDK: it looks the key up in the
KMS and has the KMS sign the SHA-256 digest. The key a push names is that KMS
key, so its policies and lifecycle apply and the private key never leaves the
KMS.

The signer never creates a key. A key the KMS does not hold is refused with
`ErrSigningKeyUnavailable`, and a key that is not ECDSA P-256 or P-384 with
`ErrSigningKeyUnsupported`. A push that names no key uses `registry-default`,
which the platform does not create either: until an operator creates it, for
example `platformctl kms key generate registry-default --algorithm ecdsa-p256
--purpose sign`, such a push is refused. A daemon with no SDK client wires no
signer, and a signed push is refused with `ErrSigningNotConfigured`.

The signature, its algorithm and its key ID are stored as manifest annotations
under `org.letstrust.registry.`. Signature annotations sent by the caller are
removed first, so a pushed image cannot bring its own.

Signing with key files on the daemon's disk was rejected: a push that names a
managed KMS key would be signed with other material, outside that key's
policies, and the platform would keep a second key store.

## Trust boundaries

1. **Client → registry.** Crossed by the transport's authentication: scopes and
   roles on the platform API, the caller gate on `/v2`.
2. **Registry → KMS.** Crossed by a SHA-256 digest to sign and the signature
   that comes back. The registry never holds a private key.
3. **Registry → blob storage.** Storage is outside the trust boundary. The
   registry stores the bytes it receives, so an image that was encrypted before
   the push is ciphertext here too.
4. **Session cache.** A client that `VerifyClient` accepts is remembered for
   `CacheSessionDuration`.

## Attestation evidence

With `RequireAttestation` set, `VerifyClient` accepts evidence only when all of
these hold:

1. The attestation key is enrolled: the hex SHA-256 of its public key is in
   `AllowedAIKs`. With none enrolled, every client is refused.
2. The quote's signature verifies with that key and the declared algorithm.
3. The quote carries the nonce of the evidence.
4. The PCR values sent match the PCR digest that was signed.
5. Every PCR in `RequiredPCRs` has the required value.
6. The registry issued the nonce (`IssueNonce`), it is not expired, and it was
   not used before.

A verified client is then remembered for `CacheSessionDuration`. That window is
the exposure if a node is compromised after it attested. The configuration
fields and their defaults are in [engineering.md](engineering.md) §4.

## Storage

The daemon keeps blobs as local files under `registry` in the platform
directory (`FileStorageClient`). Manifests and tags are entities in the QuicBaaS
datastore when the daemon uses that datastore (`WithMetadataDAO`).

Blobs are addressed by digest, `<namespace>/blobs/<algorithm>/<hash>`, so two
images that share a layer store it once. SHA-256, SHA-384 and SHA-512 digests
are accepted. Deleting an image through the platform API removes its manifest
and then every blob no remaining manifest refers to. Deleting a manifest through
`/v2` removes the manifest only.

## What this feature deliberately does not do

- **It does not keep user accounts.** There are no registry accounts or
  passwords. Identity belongs to IAM ([`docs/iam/`](../iam/)).
- **It does not run its own key management.** Signing keys come from the KMS.
- **It does not build images.** It stores, signs and serves them.
- **It does not expose push and pull over MCP.** See [api.md](api.md) §4.

QUIC carries no registry operation. That is a gap, not a decision; see
[api.md](api.md) §2.

## See also

- [Registry engineering](engineering.md): exported surface, errors and
  configuration
- [Container orchestrator](../compute/container-orchestrator.md)
- [Attestation](../attestation/architecture.md)
- [TPM](../tpm/user.md#capabilities-and-default-keys)
- [SDK architecture](../sdk/architecture.md)
