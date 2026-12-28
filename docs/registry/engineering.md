# Trusted Registry — Engineering Contract

> **Status: NORMATIVE** · Scope: `pkg/registry/` · Last verified: 2026-08-18
> Conflicts with this document are defects. Fix them here first.
> This is the file an implementing agent works from. Design and boundaries are
> in [architecture.md](architecture.md); the transport matrix is in
> [api.md](api.md).

---

## 1. Exported surface

### The interface

`pkg/registry/registry.go` — `TrustedRegistry`:

```go
type TrustedRegistry interface {
	Push(ctx context.Context, ref string, image *Image, opts PushOptions) error
	Pull(ctx context.Context, ref string, opts PullOptions) (*Image, error)
	Delete(ctx context.Context, ref string) error
	List(ctx context.Context, opts RegistryListOptions) ([]*ImageManifest, error)
	VerifyClient(ctx context.Context, attestation *AttestationEvidence) error
	EncryptImage(ctx context.Context, ref string, keyID string) error
	DecryptImage(ctx context.Context, ref string) (*Image, error)
	Close() error
}
```

`*Registry` (`pkg/registry/registry.go`) is the single implementation. These
methods of it are not part of the interface:

| Method | Purpose |
|---|---|
| `GetSession(clientID string) (*RegistrySessionView, bool)` | Read-only view of a cached attestation session |
| `InvalidateSession(clientID string)` | Drops the cached session of that client |
| `IssueNonce(ctx context.Context) ([]byte, error)` | Hands out the challenge a quote must sign |
| `PullMetadata(ctx context.Context, ref string) (*Image, error)` | Manifest and image config without the layers |
| `PutBlob`, `GetBlob`, `BlobExists` | Blob storage behind the `/v2/` routes (`ocidist_backend.go`) |
| `PutManifest`, `GetManifest`, `DeleteManifest` | Manifest storage behind the `/v2/` routes |
| `ListRepositories`, `ListTags` | Catalog and tag list behind the `/v2/` routes |

`GetSession` returns a **`*RegistrySessionView`**, not the `*RegistrySession`
the session manager holds. The view exists so callers cannot mutate live
session state; do not widen it to return the session itself.

### Constructors and functional options

| Constructor | File | Notes |
|---|---|---|
| `NewRegistry(config RegistryConfig, logger *slog.Logger, opts ...RegistryOption) (*Registry, error)` | `registry.go` | The only supported way to build a registry |
| `NewRegistryAuthHandler(...)` | `auth.go` | Attestation check of an HTTP request (`Authenticate`). **Not wired by the daemon** |
| `NewSessionManager(quicBaaS QuicBaaSClient, sessionDuration time.Duration) *SessionManager` | `auth.go` | Session store of the auth handler; the duration comes from `WithSessionDuration`, not from the configuration |
| `NewImageEncryptor(kms KMSClient, opts ...EncryptorOption) (*ImageEncryptor, error)` | `encryption.go` | Per-layer DEK envelope encryption. **Not wired by the daemon** |
| `NewQuicBaaSStorage(client QuicBaaSStorageClient, opts ...StorageOption) (*QuicBaaSStorage, error)` | `storage.go` | Blobs, manifests and tags over a storage client. With `WithMetadataDAO`, manifests and tags are entities in the QuicBaaS datastore |
| `NewFileStorageClient(root string) (*FileStorageClient, error)` | `file_storage.go` | Storage client on local files. The daemon uses it, under `registry` in the platform directory |
| `NewLocalKMSClient(root string) (*LocalKMSClient, error)` | `local_kms.go` | Single-node KMS for layer encryption only, in tests. **Not wired by the daemon**, which holds no registry key on disk |
| `NewSDKSigner(keys SDKKeyReader, crypto SDKSignClient) (*SDKSigner, error)` | `sdk_signer.go` | Manifest signer on the SDK KMS (`Security().KMS()`, `Security().Crypto()`); never creates a key |
| `NewGRPCAdapter(r *Registry) *GRPCAdapter` | `grpc_adapter.go` | Bridges `*Registry` to the generated `RegistryService` server |

The four option types — `RegistryOption`, `EncryptorOption`, `StorageOption`
and `AuthHandlerOption` — are each a `func(*T)` applied in order by its
constructor.

Some fields of the per-call options are declared and nothing reads them:
`Timeout` and `Annotations` of `PushOptions`, and `IncludeEncrypted`, `SortBy`
and `SortDesc` of `RegistryListOptions`. Bound a call with its context.

### Seams for substitution

These interfaces let the registry be driven without hardware or a live backend.
They are the fault-injection points:

- `Attestor` — verifies a quote and generates a nonce for the auth handler. Test
  doubles return canned PCR values.
- `KMSClient` — key wrap/unwrap. `LocalKMSClient` satisfies it on disk.
- `QuicBaaSStorageClient` — persistence. `FileStorageClient` satisfies it.
- `SigningKMSClient` — manifest signing, given with `WithSigner`. `SDKSigner`
  satisfies it, over the two SDK interfaces `SDKKeyReader` and `SDKSignClient`.
- `PolicyEngine` and `QuicBaaSClient` — policy decision and session store of the
  auth handler.

---

## 2. Invariants

1. **Attestation is the registry core's only authentication method.** It has no
   password, token or bearer credential, and none may be added. `VerifyClient`
   is a call of its own: `Push`, `Pull`, `List` and `Delete` do not make it.
   The daemon sets `require_attestation` to false and its transports
   authenticate the caller ([architecture.md](architecture.md),
   [api.md](api.md) §5).
2. **A cached session never outlives its configured window.** Sessions are keyed
   by client ID and expire after `cache_session_duration`. Expiry is checked on
   read, not by a sweeper, so a clock jump backwards extends a session and a
   clock jump forwards ends it — the platform requires synchronised time
   (see [`docs/ntp/`](../ntp/)).
3. **A quote older than `quote_max_age` is rejected** even if its signature and
   PCRs are valid. The quote signs the registry's nonce, and the registry
   records when it issued it: a nonce is accepted for
   `nonce_validity_duration` capped at `quote_max_age`, so an accepted quote
   is never older than `quote_max_age`. The evidence's own timestamp is
   unsigned and plays no part.

   `VerifyClient` checks, in order, and refuses on the first failure
   (`ErrAIKNotAllowed`, `ErrInvalidQuote` or `ErrPCRMismatch`, no session
   created): the evidence's AIK is enrolled in `allowed_aiks`, by the SHA-256
   fingerprint of its canonical public key; the quote's signature under that AIK with the scheme its
   `signature_algorithm` names (an empty or unknown scheme is refused); the
   quote's `extraData` equals the evidence nonce; every reported PCR is 32
   bytes, the SHA-256 bank's width, and the reported PCRs hash to the digest
   the quote signs; each of `required_pcrs` matches; and only then the nonce
   is consumed, atomically: it must be one `IssueNonce` handed out, unexpired,
   and is accepted once, so a replayed quote is refused and a refused quote
   leaves its challenge outstanding.
4. **Digests are verified on the way in and on the way out.** A blob whose
   computed digest does not match its descriptor produces `ErrDigestMismatch`
   and is never written to storage nor returned to a client.
5. **Encryption is per layer, not per image.** Each layer has its own DEK, stored
   in the layer's envelope (`encryptedLayerEnvelope`) wrapped by a KMS key. The
   registry has no operation that wraps a DEK again under another key.
6. **`Registry` does not carry out `EncryptImage` and `DecryptImage`.** After
   their checks both return `ErrImageNotFound`, also for an image that exists.
   Layers are encrypted only by a push with `Encrypt` set.
7. **Concurrency is bounded by configuration, not by the caller.**
   `max_concurrent_pushes` gates `Push`; `max_concurrent_pulls` gates `Pull` and
   `PullMetadata`. A call over the limit waits for a free slot or the end of its
   context. `List`, `Delete` and the methods behind the `/v2/` routes take no
   slot.
8. **Push options travel as push-metadata annotations, not proto fields.**
   `overwrite`, `encrypt` (`PushAnnotationEncrypt`) and `encrypt-key-id`
   (`PushAnnotationKeyID`) set `PushOptions` in `pushOptionsOf`; only the
   value `"true"` turns a flag on. Without `encrypt-key-id` an encrypted push
   uses the key `registry-default`; if the KMS client has no key of the ID, the
   encryptor asks it to create one. An encrypted push stamps the manifest with
   `ManifestAnnotationEncrypted` and the KMS key ID
   (`ManifestAnnotationKeyID`), which is how Push and Inspect report it.
   `sign` (`PushAnnotationSign`) sets `SignImage` and `signing-key-id`
   (`PushAnnotationSigningKeyID`) names the key, default `registry-default`.
   Push drops any caller-supplied signature annotation, then signs last —
   after encryption, so the signature covers the encryption annotations —
   through the `SigningKMSClient` (`WithSigner`), which in the daemon is
   `SDKSigner` on the SDK KMS. It signs the SHA-256 of
   `manifestSigningPayload`, which is the manifest JSON with its reference,
   minus signature annotations and timestamps. The manifest records
   `org.letstrust.registry.{signed,signing-key-id,signature-algorithm,signature}`
   (ECDSA P-256 or P-384, ASN.1 DER, base64). If no signer is wired (the
   daemon has no SDK client), the push is refused with
   `ErrSigningNotConfigured`. If the SDK KMS has no key of that ID, the push
   is refused with `ErrManifestSigningFailed` wrapping
   `ErrSigningKeyUnavailable`; the key is never created, and that includes
   `registry-default`, which an operator creates. Any other KMS failure is
   `ErrManifestSigningFailed`. In both cases nothing is stored,
   and an unsigned image is never reported as signed. The
   image config is decoded before anything is stored: a config that is not
   JSON is `ErrInvalidManifest`, and Inspect reports its `os`,
   `architecture` and `author`.

---

## 3. Error semantics

`pkg/registry/errors.go` declares typed errors, not `fmt.Errorf` strings. The
ones a caller must handle by type:

| Type | Returned when | Fails closed |
|---|---|---|
| `ErrAttestationRequired` | Evidence absent and attestation is required | yes |
| `ErrAttestationFailed` | The evidence header is not valid or lacks a field (auth handler) | yes |
| `ErrPCRMismatch` | A required PCR does not match `required_pcrs` | yes |
| `ErrInvalidQuote` | The quote, its signature or its PCR values do not verify, or the nonce is unknown, used or expired | yes |
| `ErrAIKNotAllowed` | AIK fingerprint not in `allowed_aiks` | yes |
| `ErrPolicyEvaluationFailed` | The attestation policy could not be evaluated (auth handler) | yes |
| `ErrAccessDenied` | Attestation succeeded, the policy refused (auth handler) | yes |
| `ErrSessionExpired` / `ErrSessionNotFound` | The session is past its end, or not stored (auth handler) | yes |
| `ErrInvalidSession` | The session is empty, has no ID, or belongs to another client (auth handler) | yes |
| `ErrImageNotFound` / `ErrManifestNotFound` / `ErrBlobNotFound` | Reference resolves to nothing | n/a |
| `ErrImageAlreadyExists` | Push would overwrite without `--overwrite` | n/a |
| `ErrStorageError` | The storage client failed, or a stored document could not be encoded or decoded; wraps the cause | yes |
| `ErrStorageNotConfigured` | The registry was built without storage | yes |
| `ErrRegistryClosed` | A call after `Close` | yes |
| `ErrRegistryNotInitialized` | A call on a `Registry` that `NewRegistry` did not build | yes |
| `ErrDigestMismatch` | Computed digest differs from the descriptor | yes |
| `ErrInvalidDigest` / `ErrInvalidImageRef` / `ErrInvalidManifest` | Malformed input | yes |
| `ErrImageEmpty` | Push carried no layers | yes |
| `ErrEncryptionNotConfigured` | `--encrypt` with no encryption backend | yes |
| `ErrSigningNotConfigured` | `--sign` with no signer; gRPC `FailedPrecondition`, never `Internal` | yes |
| `ErrManifestSigningFailed` | The KMS refused to sign; nothing is stored. Wraps `ErrSigningKeyUnavailable` or `ErrSigningKeyUnsupported` when the key is the cause | yes |
| `ErrSigningClientRequired` | `NewSDKSigner` was given a nil client | yes |
| `ErrInvalidSigningRequest` | The signer was given an empty key ID, or a digest that is not 32 bytes | yes |
| `ErrEncryptionFailed` / `ErrDecryptionFailed` | Crypto operation failed | yes |
| `ErrUnsupportedEnvelopeVersion` | A stored layer envelope has a version other than 2 | yes |
| `ErrKeyNotFoundLocal` / `ErrKeyCreationFailed` / `ErrKeyWrapFailed` / `ErrKeyUnwrapFailed` | KMS path failures | yes |
| `ErrInvalidConfig` | Configuration rejected at construction, or `EncryptImage` called with an empty key ID | yes |
| `ErrNilClient` / `ErrNilContext` | Programming errors caught at the boundary | yes |

`ErrImageExists`, `ErrKeyNotFound`, `ErrQuicBaaSConnection` and
`ErrOperationTimeout` are declared and nothing returns them.

**Every attestation and crypto failure fails closed.** There is
no path on which a verification error yields a served image. When you add a
branch to `VerifyClient` or to the encryption envelope, the default arm must
deny.

**Crossing the transport boundary.** The gRPC adapter maps these to status
codes; `/api/v1/compute/images` maps them to the structured error envelope in
`pkg/webservice/v1/response`, and `/v2/` answers in the error format of the OCI
Distribution specification (`writeOCIError`,
`pkg/webservice/v1/rest/registry/ocidist.go`). A registry service that is not wired into the
daemon returns **HTTP 503 with a structured "not configured" envelope** on
every `/api/v1/compute/images` route of the web service — that is deliberate (`requireService` in `computeImagesRoutes`,
`pkg/webservice/v1/router.go`),
so an operator can tell "disabled" from "broken". MCP tools return
`ErrRegistryNotConfigured` for the same case rather than "unknown tool".

---

## 4. Configuration

`RegistryConfig` (`pkg/registry/config.go`). YAML keys are the struct tags;
they are the contract, not the Go field names.

**No configuration file sets these keys on `platformd` today.** The daemon takes
`DefaultRegistryConfig` and sets `tls.enabled`, `storage.encrypted`,
`attestation.require_attestation` and `encryption.encrypt_by_default` to false
(`initRegistryServiceOnConfig`, `pkg/daemon/commands/registry_init.go`). The keys
matter to code that builds a `Registry` itself.

"Checked only" means that `Validate` refuses a bad value, or the start log prints
it, and nothing else reads the key.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `listen_addr` | string | `:5000` | Listener address. Checked only: the registry opens no listener |
| `read_timeout`, `write_timeout` | duration | `30s`, `60s` | HTTP bounds. Checked only; must be positive |
| `idle_timeout` | duration | `120s` | HTTP idle bound. Not read |
| `max_concurrent_pulls`, `max_concurrent_pushes` | int | `100`, `50` | Per-direction concurrency gate; must be positive |
| `tls.enabled` | bool | `true` | TLS on the registry's own listener. When true, `cert_file` and `key_file` are required |
| `tls.cert_file`, `tls.key_file` | path | empty | Server certificate and key. Checked only |
| `tls.ca_file` | path | empty | CA to verify clients. Not read |
| `tls.client_auth` | `tls.ClientAuthType` | `RequireAndVerifyClientCert` | Client-certificate policy. Not read |
| `tls.cipher_suites` | []uint16 | empty | Not read. TLS 1.3 has its own suites |
| `tls.min_version` | removed | | The registry speaks TLS 1.3 only and has no version setting. A file that still names the key is refused with `ErrInvalidConfig` naming `tls.min_version` |
| `attestation.require_attestation` | bool | `true` | When false, `VerifyClient` accepts every client without a check |
| `attestation.required_pcrs` | map[int][]byte | empty | PCR values a client must match |
| `attestation.allowed_aiks` | []string | empty | Enrolled AIKs, each the hex SHA-256 of its canonical PKIX public key, derived from the trusted public key with `openssl pkey -pubin -in aik.pem -outform DER \| sha256sum`; a quote verifies only under an enrolled AIK, so empty refuses every client. An entry that is not 64 hex characters (such as the earlier 32-character prefix) fails registry construction: re-enroll it from the trusted public key. The HTTP auth handler's `WithAllowedAIKs` takes the same form and refuses the same entries |
| `attestation.attestation_policy` | string | empty | Policy for the attestation decision. Not read; the auth handler takes its policy name from `WithPolicyName` |
| `attestation.nonce_validity_duration` | duration | `5m` | How long an issued nonce is accepted; capped at `quote_max_age` |
| `attestation.quote_max_age` | duration | `10m` | Freshness bound on the TPM quote: no nonce is accepted longer than this after it was issued |
| `attestation.cache_session_duration` | duration | `1h` | How long `GetSession` returns a verified client |
| `storage.addr` | string | `localhost:9000` | Backend address. Checked only; the storage is given with `WithStorage` |
| `storage.namespace` | string | `registry` | Namespace. Checked only; `WithStorageNamespace` sets the one in use |
| `storage.encrypted` | bool | `true` | Blob encryption at rest. Checked only: when true, `storage.key_id` is required. It encrypts nothing |
| `storage.key_id` | string | empty | Key for that encryption. Checked only |
| `storage.connection_timeout`, `storage.request_timeout` | duration | `10s`, `30s` | Backend bounds. Checked only; must be positive |
| `storage.max_retries` | int | `3` | Retries. Checked only; not negative |
| `storage.retry_backoff` | duration | `100ms` | First wait between retries. Not read |
| `encryption.quicbaas_addr` | string | `localhost:9000` | Key-management address. Checked only |
| `encryption.key_namespace` | string | `registry-keys` | Key namespace. Checked only; `WithKeyNamespace` sets the one in use |
| `encryption.algorithm` | string | `AES-256-GCM` | `AES-256-GCM` or `AES-128-GCM`. Checked only: layers are always sealed with AES-256-GCM |
| `encryption.encrypt_by_default` | bool | `true` | Printed at start as `encryption_enabled`. Checked only: a push is encrypted only when it asks for it |
| `encryption.key_rotation_interval` | duration | `720h` | Not read: no rotation runs |
| `encryption.dek_cache_size`, `encryption.dek_cache_ttl` | int, duration | `1000`, `1h` | Checked only; must be positive. No DEK is cached |

`LocalKMSClient` is for tests and must not be documented as a production
configuration. `FileStorageClient` holds the daemon's blobs
([architecture.md](architecture.md), Storage).

### FIPS: AES-GCM framing

`encryptContent`/`decryptContent` (`encryption.go`) and
`LocalKMSClient.Encrypt`/`Decrypt` (`local_kms.go`) hold no cipher of their own.
They call `Seal` and `Open` of `pkg/crypto/aesgcm`. Built on the Go Cryptographic
Module v1.26.0, NIST certificate 5581, run in its approved mode. Both write the
same framing:

```
nonce (12) || ciphertext || tag (16)
```

`registry.NonceSize` and `TagSize` are the package's constants. A blob shorter
than nonce + tag is refused with `aesgcm.ErrCiphertextTooShort` (inside
`ErrDecryptionFailed` on the layer path) before any decryption is attempted.
`TestLocalKMS_WireFormatUnchanged` holds the framing to a checked-in vector.

`encryptedLayerEnvelopeVersion` is `2`. `decodeEncryptedLayer` refuses any other
version by name (`TestDecodeEncryptedLayer_RejectsRetiredVersion`).

The daemon wires no `LocalKMSClient` and no encryptor, so it keeps no registry
key on disk; a push or pull that asks the registry to encrypt or decrypt is
refused with `ErrEncryptionNotConfigured`. Layer keys live only in go-xkms, and
images arrive encrypted in the ocicrypt encrypted-layer format.

---

## 5. Persistence

- **Blobs** live in the storage namespace, addressed by digest.
- **Manifests** are `ImageManifest` documents. The manifest of an image the
  registry encrypted has the annotations `ManifestAnnotationEncrypted` and
  `ManifestAnnotationKeyID`, and each of its layer blobs is an
  `encryptedLayerEnvelope`.
- **Compatibility rule:** an unencrypted manifest must remain readable after
  encryption is enabled. `Pull` decrypts only an image whose manifest has the
  annotation.

---

## 6. Test strategy

| Layer | Location | Covers |
|---|---|---|
| Unit | `pkg/registry/*_test.go` | Digest handling, envelope encryption, session expiry, error mapping |
| Integration | `test/integration/registry/` | End-to-end push/pull against a running daemon |
| Transport parity | `TestRegistryMultiProtocol` in `test/integration/registry/` | The same scenarios through the CLI, REST, gRPC, QUIC, MCP and Unix adapters; [api.md](api.md) says what each transport carries |

Fault-injection seams are the interfaces in §1: substitute `Attestor` to
force `ErrInvalidQuote`, `KMSClient` to force `ErrKeyUnwrapFailed`, and the
storage client to force `ErrBlobNotFound` and `ErrStorageError`.

---

## 7. Observability

- The registry takes an `*slog.Logger` at construction. `VerifyClient` logs an
  accepted client with its ID; a refusal is returned as a typed error and the
  caller must log it. **Attestation evidence and quotes are
  not logged** — they are attestation material, and a log is not a trust store.
- Responses of `/api/v1/compute/images` go through `pkg/webservice/v1/response`,
  so status codes and error envelopes are uniform with the rest of the platform.
  The exception is a pull in the `application/x-trusted-platform-image` format,
  which returns the image document itself. The `/v2/` routes use the OCI format.
- `platformctl registry status` shows health, version, uptime and the number of
  images. The daemon reports the storage component only, so `--metrics`,
  `--attestation` and `--encryption` add nothing.

---

## 8. Related

- [architecture.md](architecture.md) — design, boundaries, rejected alternatives
- [api.md](api.md) — the capability × transport matrix
- [cli.md](cli.md) — `platformctl registry`
- [user.md](user.md) — task-oriented usage
- §4 holds the configuration reference
