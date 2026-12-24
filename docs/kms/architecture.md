# KMS Architecture

> **Status: NORMATIVE** · Scope: the platform's KMS surface · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: architecture (this file) · [engineering.md](engineering.md) ·
> [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

## The problem

Every layer of this platform needs keys — CA signing keys, per-tenant DEKs,
per-image DEKs, node identities, sealed secrets — and the deployments it targets
differ completely in where those keys are allowed to live: a TPM, a PKCS#11 HSM,
a cloud KMS, or software in a lab.

## The shape chosen

**Re-export the stack's key management; implement none of it.** go-xkms owns
hardware and cloud crypto; go-quicbaas composes it; this repository exposes it as
the platform product's KMS surface.

The evidence is the package tree: **there is no `pkg/kms` in this repository**.
What exists is service and transport code under
`pkg/api/daemon/kms_*`, `pkg/api/grpc/kms_service.go`,
`pkg/webservice/v1/rest/kms/` and `pkg/cli/commands/kms/`.

### Alternatives rejected

| Alternative | Why it was rejected |
|---|---|
| **Implement key management in the platform** | Two key-management implementations means two sets of crypto bugs, two FIPS boundaries and two audit surfaces. The stack owns it, and the absence of `pkg/kms` is the enforcement. |
| **A surface tied to one backend** | Key custody is a deployment decision. The API is the same whatever backend holds the keys, and `BackendStatus` reports the one in use. |
| **Handling key bytes in this layer** | This repository uses the stack's owned key abstractions rather than coding protected memory itself. |
| **Re-encrypting data when a KMS key rotates** | Rotation would become an outage proportional to data volume, so it would not happen. Rotation adds a key version; `Rewrap` moves one ciphertext to the latest version when the caller asks. |
| **Treating AEAD invocation limits as advisory** | AES-GCM nonce reuse is a break, not a degradation. A DEK carries operation and byte limits that the KMS holds with the key. The same limits for key-encryption keys have no surface ([cli.md](cli.md) §10). |
| **Shipping the CLI's secrets subtree half-working** | Every `kms secrets` verb calls the go-quicbaas SDK secrets client (`Security().Secrets()`), the same client the REST surface uses, and stores the value the way REST does, so either surface reads what the other wrote. The one verb the SDK has no call for, `watch`, refuses with the typed `ErrSecretsSDKGap` naming `SecretsClient.Watch`; it does not poll or reach go-xkms. A half-working secrets store would be worse than an absent one, because callers would trust it. The `kms dek` subtree likewise calls the SDK DEK client (`Security().DEK()`), and an option the SDK cannot serve (`dek list --cursor`) refuses with `ErrDEKSDKGap` naming the missing field ([cli.md](cli.md) §7). |

## Component boundaries

| Piece | Location | Owner |
|---|---|---|
| **Key generation, storage, crypto operations, backends** | go-xkms via `go-quicbaas/sdk/go` | **not this repo** |
| **Key backends** | go-xkms, chosen by the quicbaas server's configuration ([Which backend holds the keys](#which-backend-holds-the-keys)) | **not this repo** |
| KMS service and lifecycle | `pkg/api/daemon/kms_service.go`, `kms_service_extended.go`, `kms_service_secrets.go`, `kms_service_versions.go` | this repo |
| Platform-scoped KMS service | `pkg/api/daemon/kms_platform_service.go`, `kms_platform_rest.go` | this repo |
| gRPC `KeyManagementService` | `pkg/api/grpc/kms_service.go`, `kms_types.go` | this repo |
| REST routes | `pkg/webservice/v1/rest/kms/` | this repo |
| QUIC handlers | `pkg/api/daemon/quic_kms.go`, `quic_kms_extended.go` | this repo |
| MCP tools | `pkg/api/daemon/mcp_service_kms_lifecycle.go`, `mcp_service_kms_backend.go` | this repo |
| CLI | `pkg/cli/commands/kms/` — **the stubs are listed in [cli.md](cli.md) §8** | this repo |
| `aesgcm`, `argon2` primitives | `pkg/crypto/` — **not the KMS** | this repo |

Go programs reach the KMS through `sdk/go/services/kms`.

### Which backend holds the keys

- **Embedded data plane** (`quicbaas.transport: embedded`, the default).
  `platformd` configures the KMS with the software backend
  (`ToQuicBaaSConfig`, `pkg/storage/quicbaas/config.go`). No platform setting
  selects another one.
- **Remote quicbaas server.** That server's own configuration decides.

Two neighbours of the KMS are configured separately. The platform's XKMS service
registers a `software` backend, and a `tpm2` backend when the node has a TPM and
a platform key store (`pkg/app/app.go`). The barrier has its own seal
strategies ([docs/barrier/](../barrier/)).

## Trust boundaries

1. **Caller → KMS.** Every gRPC method, and the MCP tool that mirrors it,
   requires a `kms` or `secrets` scope on the caller's platform token
   (`pkg/api/mcp/tool_permissions.go`, [api.md](api.md) §6). The web service's
   REST routes require the `admin` role and system-tenant membership instead.
2. **Platform → backend.** Key-encryption keys stay on the backend side. The
   platform layer holds key IDs, ciphertext and the data keys and secrets a
   caller asks for.
3. **DEK budget.** A data-encryption key that exceeds its safe number of
   invocations is a broken key. A DEK carries its own limits and counters
   (`kms dek set-safety`, `kms dek status`); a key-encryption key has neither
   ([cli.md](cli.md) §10).

## Data flow — a tenant's data-encryption key

1. Tenancy creates a DEK through the SDK's DEK client at the path
   `tenant/<tenantID>` (`pkg/tenant/dek_client.go`).
2. The KMS generates the DEK and keeps it. The tenant record does not carry key
   bytes.
3. Rotation creates a new DEK version through the same client, and can ask the
   store to re-encrypt the tenant's data in the background
   (`AutoStartReencryption`, `pkg/tenant/dek_client.go`). Deletion of the
   tenant's key deletes the DEK.

For ciphertext made directly under a KMS key, **`Rewrap`** decrypts with the old
key version and encrypts with the latest one inside the server, so the caller
never sees the plaintext. Rotation alone creates a new version and changes no
existing ciphertext.

## What this feature deliberately does not do

- **It does not implement key management, crypto primitives, or backends.**
- **It does not store key material.**
- **It does not re-encrypt data when a KMS key rotates.** Only a DEK rotation can
  start a background re-encryption.
- **It does not expose AEAD safety limits for key-encryption keys on any
  transport** ([api.md](api.md) §5).
- **It does not watch secrets.** `kms secrets watch` refuses until the SDK
  secrets client has a `Watch` call ([cli.md](cli.md) §7).

## Structure

```
platformctl kms      REST /api/v1/kms         gRPC / QUIC / MCP
pkg/cli/commands/kms pkg/webservice/v1/       pkg/api/grpc, pkg/api/daemon
      |              rest/kms                          |
      |                   |                            v
      |                   |                 KMSService (pkg/api/daemon)
      +-------------------+----------------------------+
                          v
          go-quicbaas SDK clients: Security().KMS(),
          .Secrets(), .Crypto(), .DEK()
                          |
                          v
          the quicbaas server's KMS and its key backend
          (embedded data plane: software)
```

`platformctl` opens two connections: platformd's own `KeyManagementService`, and
the quicbaas client for the verbs that service has no RPC for ([cli.md](cli.md)
§3).

### `KMSService`

`KMSService` (`pkg/api/daemon/kms_service.go`) holds four gRPC server adapters,
each a wrapper around one SDK client:

| Adapter | gRPC service | Capability |
|---|---|---|
| `KMSServerAdapter` | `quicbaas.kms.v1.KeyManagement` | key lifecycle, policy, metadata, backend status |
| `SecretsServerAdapter` | `quicbaas.kms.v1.SecretsManagement` | secret storage, versions, rotation policy |
| `CryptoServerAdapter` | `quicbaas.kms.v1.Crypto` | encrypt, decrypt, sign, verify, hash, HMAC, random, rewrap |
| `DEKServerAdapter` | `quicbaas.kms.v1.DEKManagement` | data-encryption keys and their safety limits |

`NewKMSService` fails when the application has no KMS client. A batch call takes
at most 100 items (`maxBatchSize`).

### REST route groups

`pkg/webservice/v1/rest/kms/router.go` registers four groups under
`/api/v1/kms`: keys (with algorithms and backend status), crypto operations,
DEKs and secrets. The web service mounts them behind the `admin` role and
system-tenant membership. [api.md](api.md) lists every route.

## CA integration

`QuicBaaSKMSAdapter` (`pkg/ca/quicbaas/kms_adapter.go`) implements
`trustedca.CAKMSClient` over the SDK's KMS client. The daemon does not wire it
into its CA today; it is an adapter for a CA that holds its keys in the KMS:

| Method | Behaviour |
|---|---|
| `GenerateKey(ctx, req)` | Creates a key for the requested algorithm (RSA-2048, RSA-4096, ECDSA P-256, ECDSA P-384 or Ed25519; any other name gives ECDSA P-256) and returns its ID and version |
| `GetKey(ctx, keyID)` | Returns the key's metadata; every SDK failure is reported as `ErrKeyNotFound` |
| `ListKeys(ctx)` | Lists the keys |
| `RotateKey(ctx, keyID)` | Creates a new version and returns it |
| `DeleteKey(ctx, keyID)` | Deletes the key |

An empty argument gives `ErrInvalidInput`, a missing SDK client
`ErrQuicBaaSUnavailable`, and any other failure `ErrOperationFailed`.

## Related

[engineering.md](engineering.md) · [api.md](api.md) · [cli.md](cli.md) ·
[user.md](user.md) · [`docs/ca/`](../ca/) · [`docs/secrets/`](../secrets/)
