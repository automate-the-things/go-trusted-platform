# Firmware Trust — API

> **Status: NORMATIVE** · Scope: firmware-trust capabilities on every transport · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).
>
> One row per capability across all six transports. A transport that does not
> carry a capability is written `none`, never omitted.

---

## 1. The six transports

`sdk/go/protocol.go` declares six: `ProtocolEmbedded`, `ProtocolUnix`,
`ProtocolGRPC`, `ProtocolREST`, `ProtocolQUIC`, `ProtocolMCP`. **Unix is gRPC
over a Unix domain socket**, so gRPC and Unix share a column. The transport
model, the frame constants and the canonical QUIC category-opcode table live in
[`docs/daemon/api.md`](../daemon/api.md) and are not repeated here.

**Read this section before the tables.** Firmware trust is overwhelmingly a
*local* capability, and that is a design decision, not an oversight
([architecture.md](architecture.md) §3): a call that writes a Platform Key writes
it into the firmware of the machine executing the call, so exposing it as an RPC
would create a remote-brick primitive with no physical-presence requirement.

Exactly **one** capability in this feature is a service, and it is the one that
genuinely has to cross a host boundary: signing a digest with the control-plane
Secure Boot DB key so the node never holds the private key. That capability is
complete on all six transports. Everything else is an embedded Go call, reached
from the CLI verbs in [cli.md](cli.md).

`none` in a table means that the transport has no operation for the capability.

---

## 2. Remote Secure Boot DB signing — the one capability on all six transports

Owned by config delivery (`pkg/provisioning/configdelivery`) and documented in
full in [`docs/provisioning/`](../provisioning/); reproduced here because it is
the network half of Secure Boot.

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded |
|---|---|---|---|---|---|
| Sign a UKI / kernel-module digest with the CP DB key | `POST /api/v1/provisioning/sign` | `ConfigDeliveryService.SignDigest` | `OpProvisioningCategory` (`0xCF`) + sub `ProvisioningSubSignDigest` (`0x03`) | `provision_sign_digest` | `ServiceRegistry.ConfigDelivery` |
| Issue the single-use nonce the sign request needs | `GET /api/v1/provisioning/config/nonce` | `ConfigDeliveryService.GetNonce` | `0xCF` + `ProvisioningSubGetNonce` (`0x01`) | `provision_get_nonce` | `ServiceRegistry.ConfigDelivery` |

Complete on all six. The remaining config-delivery capabilities
(`FetchConfig`, session poll/fulfil/list/get, sub-opcodes `0x02`, `0x04`–`0x07`,
tools `provision_fetch_config`, `provision_poll_session`,
`provision_fulfill_session`, `provision_list_sessions`,
`provision_get_session`) belong to provisioning, not to this feature.

### Request / response

`configdelivery.SignRequest` → `configdelivery.SignResponse`:

| Field | Direction | Meaning |
|---|---|---|
| `ek_serial` | in | TPM Endorsement Key serial; at least one of this or `mac_address` is required |
| `mac_address` | in | Device MAC; the other half of the identity pair |
| `eab_key_id` | in | External Account Binding key id — **required** |
| `eab_hmac` | in | EAB HMAC over the request — **required** |
| `nonce` | in | Single-use anti-replay nonce — **required** |
| `ek_cert` | in | Base64 DER EK certificate; optional only when the matched profile holds none, is not marked to pin the first EK, and `provisioning.require-ek` is `false` |
| `digest` | in | The pre-computed Authenticode (or module) digest — **required, non-empty** |
| `key_ref` | in | Key selector; empty defaults to `db`. Only `db` is accepted |
| `signature` | out | Detached signature over the digest |
| `cert_pem` | out | PEM DB certificate to embed in the PE and enroll into firmware |

### Authorization

This endpoint runs **before** the node has an IDevID, so it cannot use the
platform's normal `scp`-claim path. It authenticates instead with, in order:

1. a single-use nonce, consumed as soon as the request is known to carry every
   required field and a DB signer is wired;
2. an EAB credential (`eab_key_id` + `eab_hmac`);
3. a device-profile match on `ek_serial` / `mac_address`;
4. EAB binding: the credential must be issued for the matched profile (and its
   tenant, when the profile names one), or the request fails with
   `ErrEABProfileMismatch` (`verifyEABBinding`);
5. cryptographic EK-certificate binding against the matched profile. A profile
   that holds no EK certificate is refused, unless it is marked to pin the first
   EK it sees or `provisioning.require-ek` is `false`.

All five are enforced **before the digest is signed**. There is no `scp`
permission on the REST route, and gRPC `SignDigest` is pre-auth. On MCP
`provision_sign_digest` is classified open (`""`) to match: it needs no
token, and the five checks above, made by the shared
`configdelivery.Service`, are the whole gate. The QUIC sign sub-opcode is
pre-auth the same way.

Post-install the node stops using this endpoint and reaches the KMS directly:
`install uki-rebuild` calls the platform `KeyManagementService.Sign` RPC over its
IDevID-authenticated mTLS client with `PreHashed: true`, and fetches the DB
certificate through `CAService.GetCertificate`.

### Errors

| Condition | Error |
|---|---|
| No DB signer wired into the control plane | `ErrSignerUnavailable` |
| Missing `eab_key_id` / `eab_hmac` / identity / digest | `ErrInvalidRequest{Reason}` |
| Missing nonce | `ErrNonceRequired` |
| Nonce consumed or EAB invalid | EAB/nonce verification error |
| No device profile matched | `ErrRemoteSignNotConfigured{"no device profile matched the request identity"}` |
| EAB credential issued for another profile or tenant | `ErrEABProfileMismatch` |
| EK certificate absent or mismatched | EK-binding error |
| Profile without a readable `secure-boot` section / Secure Boot disabled / `resign-mode` set to anything but `remote` (empty counts as `remote`) / no `db.key-uri` / selector other than `db` | `ErrRemoteSignNotConfigured{Reason}` |
| KMS reports the DB key not found (typed SDK not-found, `sdkerrors.IsNotFound`) | `ErrRemoteSignNotConfigured{Reason}` (wrapped in `ErrSignFailed`) |
| KMS refused the signature, or the digest is not the size of a SHA-256, SHA-384 or SHA-512 digest | `ErrSignFailed{Cause}` |
| The platform CA has no certificate under the profile's `db.cn` | `ErrCertUnavailable{Cause}` |
| Profile service missing | `ErrMissingProfileService` |

Status mapping of a sign request. The status bytes are those of
[`docs/daemon/api.md`](../daemon/api.md) §4.

| Error | REST | gRPC / Unix | QUIC |
|---|---|---|---|
| `ErrInvalidRequest`, `ErrNonceRequired`, `ErrNonceExpired`, `ErrEKCertParseFailed` | 400 | `InvalidArgument` | `0x09` |
| `ErrEABValidationFailed`, `ErrEKCertRequired`, `ErrEKCertMismatch`, `ErrEABProfileMismatch` | 403 | `PermissionDenied` | `0x07` |
| `ErrRemoteSignNotConfigured` | 409 | `FailedPrecondition` | `0x01` |
| `ErrSignerUnavailable` | 503 | `Unavailable` | `0x0A` |
| `ErrMissingProfileService` | 500 | `Unavailable` | `0x0A` |
| anything else | 500 | `Internal` | `0x04` |

Pagination does not apply — the result set is a single signature.

---

## 3. Firmware state and enrollment

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded |
|---|---|---|---|---|---|
| Read firmware Secure Boot state (efivarfs) | none | none | none | none | `uefi.ReadSecureBootStatus()` / `ReadSecureBootStatusFromDir(dir)` |
| Read the db certificates the firmware trusts | none | none | none | none | `uefi.ReadDBCertificates()` / `ReadDBCertificatesFromDir(dir)` |
| Report Setup Mode | none | none | none | none | `uefi.IsSetupMode()` |
| Report Secure Boot enforced | none | none | none | none | `uefi.SecureBootEnabled()` |
| Report efivarfs availability | none | none | none | none | `uefi.EfivarsAvailable()` / `firmware.IsAvailable()` |
| Enroll PK/KEK/db into live firmware | none | none | none | none | `uefi.EnrollKeysToEfivars(...)` / `...Dir(...)` |
| Verify a signed UKI against the db certificate | none | none | none | none | `uefi.VerifySignedUKI(...)` |
| Enroll PK/KEK/db into an OVMF NVRAM file | none | none | none | none | `uefi.NewSecureBootEnroller(...).EnrollKeys(ctx)` |
| Read OVMF enrollment status | none | none | none | none | `(*uefi.SecureBootEnroller).GetEnrollmentStatus()` |
| Read / write an arbitrary EFI variable | none | none | none | none | `firmware.ReadVariable` / `WriteVariable` / `DeleteVariable` / `ListVariables` / `GetVariable` / `SetVariable` |
| Set / read the `TRUSTED_PLATFORM` marker | none | none | none | none | `firmware.SetTrustedPlatform` / `ClearTrustedPlatform` / `GetTrustedPlatform` / `IsTrustedPlatform`; also `(*uefi.SecureBootEnroller).SetPlatformInfo` / `GetPlatformInfo` |

Enrolling keys or writing an EFI variable over a network is the remote-brick
primitive this feature refuses to build. Reading firmware state — Setup Mode,
Secure Boot enforced, the db/dbx contents — has no transport operation either: a
control plane cannot ask a node over any transport whether it enforces Secure
Boot, or against which certificates.

The OVMF rows are about a direct call. A VM created with Secure Boot on gets its
own NVRAM file with keys enrolled as part of VM creation; see
[`docs/vtpm/`](../vtpm/).

Note also that the two `TRUSTED_PLATFORM` writers use **different vendor
GUIDs** ([engineering.md](engineering.md) §2.4), so a reader of one will not see
the other.

---

## 4. Key material

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded |
|---|---|---|---|---|---|
| Generate PK / KEK / DB keypairs and self-signed certificates | none | none | none | none | `secureboot.NewXKMSManager(...).GenerateAll(ctx)` (and the per-role `GeneratePlatformKey` / `GenerateKeyExchangeKey` / `GenerateDatabaseKey`) |
| Report whether Secure Boot keys already exist | none | none | none | none | `(*secureboot.XKMSManager).KeysExist()` |
| Resolve the on-disk key/certificate paths | none | none | none | none | `(*secureboot.XKMSManager).GetKeyPaths()` |
| Obtain a `crypto.Signer` for PK / KEK / DB | none | none | none | none | `(*secureboot.XKMSManager).GetSigner(ctx, keyType)` |
| Construct a KMS-resident DB signer (hash-signing) | see §2 | see §2 | see §2 | see §2 | `secureboot.NewKMSSigner(ctx, kms, ca, keyURI, certURI)`; `secureboot.NewKMSKeySigner(kms, keyURI, public)` when the caller already holds the public key |
| Fetch the certificate that belongs to a KMS key | none | none | none | none | `secureboot.FetchKMSCertificate(ctx, ca, ref)`, over the CA service |
| Generate the stable kernel module-signing key | none | none | none | none | `secureboot.GenerateModuleSigningKey(ctx, cfg)` |
| Load the module-signing key back | none | none | none | none | `secureboot.LoadModuleSigningKey(path)` |

The generic key-management surface (`KeyManagementService.Sign`, key create,
list, rotate) **is** on the transports and is documented in
[`docs/kms/`](../kms/). There is no Secure Boot wrapper over it: "generate this
platform's PK/KEK/DB set" is not an RPC. The one exception is a virtual
machine: creating a vTPM bundle or template with `secure_boot_enabled` makes a
PK/KEK/DB set for that guest; see [`docs/vtpm/`](../vtpm/).

---

## 5. Boot payload construction and signing

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded |
|---|---|---|---|---|---|
| Build a UKI (native Go PE patcher) | none | none | none | none | `uki.NewBuilder(logger).BuildFile(u, path)` / `.Build(u, w)` |
| Build a UKI (objcopy) | none | none | none | none | `uki.NewObjcopyBuilder(logger)` |
| Add a custom PE section | none | none | none | none | `(UKIBuilder).AddSection(name, data)` |
| Select target architecture | none | none | none | none | `(UKIBuilder).SetArchitecture(arch)` |
| Parse a UKI | none | none | none | none | `uki.NewParser(logger).ParseFile(path)` / `.Parse(r)` |
| List UKI sections | none | none | none | none | `(UKIParser).ListSections(r)` |
| Extract one UKI section | none | none | none | none | `(UKIParser).ExtractSection(r, name)` |
| Authenticode-sign a PE/COFF file | none | none | none | none | `authenticode.NewSigner(ctx, opts).SignFile(in, out)` / `.Sign(r, w)` |
| Load a PEM key and certificate for signing | none | none | none | none | `authenticode.LoadSigningPair(...)`; `authenticode.NewFileSigner(...)` and `NewCryptoSigner(...)` build a signer from files or from a `crypto.Signer` |
| Verify an Authenticode signature | none | none | none | none | `authenticode.NewVerifier(ctx, logger)`, which needs no key, or any signer: `(Authenticode).VerifyFile(path)` / `.Verify(r)` |
| Extract the embedded signing certificate | none | none | none | none | `(Authenticode).ExtractCertificateFile(path)` / `.ExtractCertificate(r)` |
| Read the signing time from a signed PE | none | none | none | none | `authenticode.SigningTime(r)` |
| RFC 3161 timestamping | none | none | none | none | `SignerOptions.TimestampURL` — the token is embedded as the SPC RFC 3161 unauthenticated attribute and checked by `Verify`; a TSA that cannot stamp fails signing with `*TimestampError` |

These operations work on local files. An RPC for "build a UKI from
`/boot/vmlinuz`" would have to send a kernel over the wire, so there is none.

---

## 6. Kernel module signing

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded |
|---|---|---|---|---|---|
| Sign a kernel module in place | none | none | none | none | `modulesign.SignModule(koPath, signer, cert)` |
| Build the detached CMS + kernel trailer only | none | none | none | none | `modulesign.BuildModuleSignature(content, signer, cert)` |
| Enumerate modules under `<rootfs>/lib/modules/<kver>` | none | none | none | none | `modulesign.EnumerateModules(rootfs, kver)` |

There is also **no CLI verb** for any of these. `pkg/modulesign` is a library
for out-of-tree modules; only the integration tests call it. In-tree modules are
signed by the kernel build itself via `CONFIG_MODULE_SIG_ALL`.

---

## 7. Versioning and deprecation

REST under `/api/v1`; gRPC package `platform.v1`; QUIC `ProtocolVersion 0x01`.
Nothing in this feature is deprecated. The QUIC provisioning surface is
multiplexed under a single category opcode (`0xCF`) with a sub-opcode in the
first payload byte, because the single-byte opcode space is exhausted — adding a
provisioning operation means adding a sub-opcode, not a top-level opcode.

---

## 8. Related

- [`docs/daemon/api.md`](../daemon/api.md) — transports, frame constants, the
  canonical QUIC opcode table, and the status-byte vocabulary
- [`docs/provisioning/`](../provisioning/) — config delivery, EAB, nonces,
  device profiles, sessions
- [`docs/kms/`](../kms/) — the generic key-management transport surface
- [`docs/ima/api.md`](../ima/api.md) — the runtime-measurement half, which has
  no transport surface at all
- [architecture.md](architecture.md) · [engineering.md](engineering.md) ·
  [cli.md](cli.md) · [user.md](user.md)
