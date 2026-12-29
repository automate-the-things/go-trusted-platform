# Key Management (re-export frontage) — Engineering Contract

> **Status: NORMATIVE** · Scope: the platform's KMS surface (`pkg/api/daemon/kms_*`, `pkg/webservice/v1/rest/kms/`, `pkg/cli/commands/kms/`) · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> Design and boundaries: [architecture.md](architecture.md). Transport matrix:
> [api.md](api.md).

---

## 1. There is no `pkg/kms` in this repository

`pkg/kms` does not exist. Key management belongs to the
stack — go-xkms for hardware and cloud crypto, exported through
`go-quicbaas/sdk/go` — and this repository re-exports it as the platform
product's KMS surface.

What is local is service and transport code:

| Location | Role |
|---|---|
| `pkg/api/daemon/kms_service.go`, `kms_service_extended.go`, `kms_service_secrets.go`, `kms_service_versions.go` | The service the transports call |
| `pkg/api/daemon/kms_platform_service.go`, `kms_platform_rest.go` | Platform-scoped KMS service and its REST wiring |
| `pkg/api/daemon/quic_kms.go`, `quic_kms_extended.go`, `quic_dek.go`, `quic_secrets.go` | QUIC handlers |
| `pkg/api/mcp/kms_tools.go`, `kms_tools_exec.go`, `dek_tools.go` | MCP tool definitions and dispatch |
| `pkg/api/daemon/mcp_service_kms_lifecycle.go`, `mcp_service_kms_backend.go`, `mcp_dek.go`, `mcp_secrets_prefix.go` | What the MCP tools call |
| `pkg/webservice/v1/rest/kms/` | REST routes of the webservice |
| `pkg/api/rest/kms_handlers.go` | REST routes of the daemon REST server |
| `pkg/api/grpc/kms_service.go`, `kms_types.go` | gRPC service |
| `pkg/cli/commands/kms/` | The CLI |

`pkg/crypto/` holds two primitives used elsewhere in the platform (`aesgcm`,
`argon2`) and is **not** the KMS.

**`aesgcm` is the platform's one AES-GCM implementation.** `Seal` and `Open` use
`cipher.NewGCMWithRandomNonce`, which works under `GODEBUG=fips140=only`, and
exchange a single self-framing blob, `nonce || ciphertext || tag`; there is no
nonce parameter to pair wrongly. `GenerateKey` reads from the entropy source
passed to `NewAESGCM`. `pkg/registry` seals layer content and wraps
data-encryption keys through it, and `pkg/app` uses `GenerateKey` for its random
PINs. Do not construct a GCM cipher anywhere else in the platform; if a caller
needs something `aesgcm` lacks, add it to the package.

`Open` refuses a blob shorter than a nonce plus a tag with the typed
`ErrCiphertextTooShort`. `aesgcm` is a platform-internal primitive, not consumer
API, so it is not re-exported under `sdk/go`.

**Never add key-management logic here.** A missing capability is missing in
go-xkms or in the quicbaas SDK.

## 2. Four CLI verbs are deliberately unimplemented

Four non-test files in `pkg/cli/commands/kms/` carry "not yet implemented",
each backed by its own typed error:

| File | Error | Verb |
|---|---|---|
| `key_export.go` | `ErrKeyExportNotImplemented` | `kms key export` |
| `key_import.go` | `ErrKeyImportNotImplemented` | `kms key import` |
| `key_unwrap.go` | `ErrKeyUnwrapNotImplemented` | `kms key unwrap` |
| `key_test_backend.go` | `ErrBackendTestNotImplemented` | `kms key backend-test` |

The `kms secrets` and `kms dek` subtrees call the go-quicbaas SDK. Where the
SDK has no call for an option, the verb refuses with a typed SDK-gap error
naming what is missing: `ErrSecretsSDKGap` (`secrets watch`) and
`ErrDEKSDKGap` (`dek list --cursor`). See [cli.md](cli.md) §7–§8.

**These are commands that exist, parse flags, and then refuse.** They are typed
errors, not panics or silent no-ops, which is the right shape — but a caller
must not read "the verb exists" as "the capability exists".

## 3. Exported surface

The one Go package exported for KMS callers is the SDK client in
`sdk/go/services/kms`. The surface is:

- **gRPC** — the platform's own `KeyManagementService`, 23 RPCs
  (`pkg/api/grpc/proto/kms.proto`), and the stack's `KeyManagement`, `Crypto`,
  `DEKManagement` and `SecretsManagement` services
  (`pkg/api/daemon/kms_service.go`). A stack RPC that the platform does not
  implement answers `Unimplemented`.
- **REST** — `/api/v1/kms`, on two listeners. The webservice routes
  (`pkg/webservice/v1/rest/kms/router.go`) name a key in the path. The daemon
  REST server mounts its own handlers (`pkg/api/rest/kms_handlers.go`), which
  add key export and the batch operations; see [api.md](api.md) §1 and §6 for
  what guards each.
- **QUIC** — key management `0xC0`–`0xCB`, crypto `0xD0`–`0xDA`, the **KMS
  extended category opcode `0xCD`** (subs `0x01`–`0x07` are key lifecycle calls,
  `0x08`–`0x10` the DEK calls) and the secrets category opcode `0xCE`. `0xCC`
  and `0xCF` belong to the switch and provisioning categories. The `OpDEK*`
  bytes `0xF0`–`0xF5` are reserved and unserved.
- **MCP** — 29 `kms_*` tools, 12 `secret_*` tools and 6 `dek_*` tools.
- **SDK** — `sdk/go/services/kms`.

## 4. Invariants

1. **The platform does not store key material.** It calls the stack. `ExportKey`
   exists on the gRPC service; its CLI counterpart is unimplemented (§2).
2. **Rotation adds a key version and changes no ciphertext.** `Rewrap` decrypts
   one ciphertext with its old version and encrypts it with the latest, inside
   the server.
3. **A DEK is generated by the KMS, not by the caller.** `GenerateDataKey` and
   `GenerateWrappedDataKey` return the key, and the DEK calls create one the KMS
   keeps; a caller that generates its own has left the trust model.
4. **Batch operations are not a different security context.** `BatchEncrypt` and
   `BatchDecrypt` apply the same key policy per item.
5. **Hash and HMAC are distinct.** `Hash` is unkeyed; `HMAC` and `VerifyHMAC`
   are keyed by a KMS key. Using `Hash` where an HMAC is required is a real
   defect, not a style choice.
6. **AEAD safety limits are a correctness control.** They exist because
   AES-GCM has a bound on the number of invocations per key before nonce reuse
   becomes probable. Exceeding it is a break, not a slowdown.

## 5. AEAD safety limits

A **DEK** has limits: `kms dek create` and `kms dek set-safety` set them,
`DEKManagement.SetDEKSafety` and `ClearDEKSafety` carry them, and the DEK status
reports use against them.

A **key-encryption key** has none. `pkg/cli/commands/kms/key_safety.go` declares
`kms key safety set|get|clear|check|report` behind the `key_safety` build tag.
The shipped tag set omits it, and under it the file does not compile (no
`SetKeySafety` / `GetKeySafety` on the SDK client); [cli.md](cli.md) §10. There
is **no REST route, QUIC opcode or MCP tool** either, and the platform does not
implement the `SetKeySafety` and `SafetyReport` RPCs of the stack's
`KeyManagement` service (they answer `Unimplemented`), so nothing can
report whether a fleet's keys are approaching their limit.

## 6. Configuration

The KMS backend is configured in the stack, not here. `BackendStatus` /
`kms_backend_status` reports which backend is live — that is the platform-side
question worth asking, and the answer determines whether keys are in hardware,
in a cloud KMS, or in software.

## 7. Test strategy

| Layer | Location | Covers |
|---|---|---|
| Unit | `pkg/api/daemon/kms_*_test.go`, `pkg/cli/commands/kms/*_test.go` | Service behaviour, lifecycle, CLI flag handling, and the not-implemented errors |
| Integration | `test/integration/kms/`, `test/integration/secrets/` | Against a running daemon and a real backend |

The unimplemented verbs have their own tests (`key_export_test.go`,
`key_import_test.go`, `key_unwrap_test.go`, `key_test_backend_test.go`). They
check the command structure, the flags, the help text and the error messages.
`errors_coverage_test.go` checks the text of the not-implemented errors. No unit
test runs one of these commands and asserts that it returns the error.

## 8. YubiKey slots behind PKCS#11

A YubiKey used through Yubico's YKCS11 PKCS#11 module exposes its PIV slots under
these object IDs:

| YKCS11 ID | PIV slot |
|---|---|
| 1 | 9a (PIV authentication) |
| 2 | 9c (digital signature) |
| 3 | 9d (key management) |
| 4 | 9e (card authentication) |
| 5–24 | 82–95 (retired key management) |
| 25 | f9 (attestation) |

Reference: [YKCS11](https://developers.yubico.com/yubico-piv-tool/YKCS11/). The
factory PINs are in [user.md](user.md#yubikey-factory-defaults).

## 9. Observability

`BackendStatus` is the health signal. There is no AEAD safety report for
key-encryption keys on any surface (§5).

**Never log key material, plaintext passed to `Encrypt`, or the output of
`Decrypt`, `GenerateDataKey` or `Unseal`-style operations.** Use the stack's
owned key abstractions rather than raw byte slices for anything that holds a
key.

## 10. Related

- [architecture.md](architecture.md) · [api.md](api.md) · [cli.md](cli.md) · [user.md](user.md)
- [`docs/ca/`](../ca/) — the other half of the stack re-export frontage; CA keys
  live in this KMS
- [`docs/tenant/`](../tenant/) — per-tenant DEKs
- [`docs/registry/`](../registry/) — image encryption
- [`docs/secrets/`](../secrets/) — the secrets surface
