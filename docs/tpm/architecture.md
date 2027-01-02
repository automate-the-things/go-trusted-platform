# Physical TPM 2.0 — Architecture

> **Status: NORMATIVE** · Scope: `pkg/app/` (TPM lifecycle), `pkg/vtpm/target.go`, `pkg/api/daemon/tpm_grpc_service.go`, `pkg/api/quic/tpm_handlers.go`, `pkg/api/tpmnv/`, `pkg/webservice/v1/rest/tpm/`, `pkg/api/mcp/tpm_tools*.go`, `pkg/cli/commands/tpm/`, `sdk/go/services/tpm/` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: architecture (this file) · [engineering.md](engineering.md) ·
> [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

---

## 1. The problem

The platform's whole security argument rests on a device that it does not, and
must not, implement. Node identity, sealed secrets, measured boot and every
attestation quote come out of a TPM 2.0. Someone has to own the TPM 2.0 command
layer — the marshalling, the sessions, the hierarchy authorization, the key
templates — and it is not this repository.

So the question this feature answers is narrow and it is the only question it
answers: **how does the platform drive a TPM it does not own, consistently,
across six transports, without ever letting a caller silently get a weaker root
of trust than the one it asked for.**

## 2. The shape chosen

**This repo is a driver and an exposer, not an implementation.**

- **One handle.** `App.TPM` is a single `TrustedPlatformModule` opened once at
  boot by `App.OpenTPM` and injected into every transport handler by a
  `SetTPM2Service` call. No transport opens its own connection to the device.
- **One decision point.** `vtpm.ResolveTPMTarget` decides hardware character
  device versus swtpm socket versus in-process simulator, and it decides it
  once. Its doc comment says so: *"the ONE decision point for hardware vs swtpm
  vs simulator selection"*.
- **Fail closed on the root of trust.** A configuration that names a hardware
  device never silently degrades to software, and a configuration that names a
  swtpm socket never silently opens a hardware device.
- **One NV implementation.** The NV methods of the upstream
  `TrustedPlatformModule` interface work on key attributes, not on a caller's
  index, so `pkg/api/tpmnv` constructs the NV read, write and undefine commands
  once, over the module's raw transport, for every protocol to share. The
  define command is built in `TPMGRPCService.DefineNVRAM`, which the REST
  handler calls too.
- **The platform PCR is the platform's own.** The platform extends a dedicated
  PCR (`tpm.platform-pcr`, `23` in the shipped single-node template) with a
  golden measurement composed from `tpm.golden-pcrs`, and re-extends it on every
  boot because PCRs are volatile. Platform-owned keys are sealed to *that* PCR,
  not to firmware PCRs directly.

There is **no `pkg/tpm/` package in this repository**. The
feature is a lifecycle, a resolver, six transport adapters, an SDK client and a
CLI — nothing more.

### Alternatives rejected

| Alternative | Why it was rejected |
|---|---|
| **Implement TPM 2.0 commands, key templates and session handling here** | All hardware crypto is owned by go-xkms and consumed through the quicbaas SDK. A second implementation means two key-template dialects and two sets of session bugs against the same device. |
| **Import go-xkms directly instead of `go-quicbaas/sdk/go/xkms`** | The platform imports `go-quicbaas/sdk/go` only. `pkg/api/daemon/tpm_grpc_service.go` records the second reason in a comment: the `xkms` sub-package exists so that xkms's TPM types *"don't collide with QuicBaaS's own type aliases of the same name (UnsealRequest, KeyInfo, PIVSignRequest, …)"*. |
| **Let each transport open its own TPM** | The TPM is a single-tenant device with a resource manager in front of it and hierarchy auth established once at provisioning. Four independent openers means four independent auth states and `TPM_RC_OBJECT_MEMORY` under load. One handle, injected. |
| **Fall back from a missing hardware TPM to swtpm** | The fallback is invisible in every downstream artefact: the quote still verifies, the seal still unseals, and the deployment now has software-rooted attestation while believing it has hardware-rooted attestation. `ErrHardwareTPMUnavailable` and `ErrSwtpmSocketUnavailable` make the mismatch a startup failure instead. |
| **Open the configured path and let the `open(2)` error explain it** | Pointing a hardware path at a socket (or the reverse) is the most common misconfiguration and produces an unreadable error. `ErrNotCharDevice` / `ErrNotUnixSocket` type-check the path *before* opening it. |
| **Re-implement NV define/read/write/undefine per transport** | Four wire implementations of the same four TPM commands, each choosing its own auth hierarchy. `pkg/api/tpmnv` is the single implementation of read, write and undefine, and `TPMGRPCService.DefineNVRAM` of define; the auth hierarchy of a read or write is derived from the index's own public attributes (AUTHREAD / OWNERREAD / PPREAD) in exactly one place. |
| **Seal platform keys directly to firmware PCRs (0, 7, 9…)** | Every firmware or bootloader update would invalidate every sealed object, and the set of PCRs a given key depends on would be scattered across call sites. The platform composes one golden measurement into one platform PCR and seals to that. |
| **Include PCR 10 (IMA) in the golden measurement** | PCR 10 changes on every boot. The shipped config says so in place: *"PCR 10 (IMA) changes on every boot — DO NOT include for LUKS unlock!"* Including it turns every reboot into an unseal failure. |
| **Expose the raw `TrustedPlatformModule` interface through the SDK** | The SDK would then be a second, unversioned copy of go-xkms's surface, and the platform's own SDK would break whenever the upstream interface moved. `sdk/go/services/tpm` exposes the platform's `TPMService` gRPC contract instead. |

## 3. Component boundaries

| Piece | Package / location | Owner |
|---|---|---|
| TPM lifecycle at boot — open, provision, policy restore, recovery | `pkg/app/app.go` (`OpenTPM`, `InitTPM`) | this repo |
| **TPM target resolution** (hardware / swtpm / simulator) | `pkg/vtpm/target.go` (`ResolveTPMTarget`) | this repo |
| Hardware TPM auto-detection | `pkg/tpmdetect` (`TPMDetector`), used by `pkg/initrd` and `pkg/firstboot` (`NewTPMDetector`) | this repo |
| gRPC `TPMService` implementation | `pkg/api/daemon/tpm_grpc_service.go` | this repo |
| QUIC TPM2 category handler (`0x99`) | `pkg/api/quic/tpm_handlers.go` | this repo |
| REST routes under `/api/v1/tpm` | `pkg/webservice/v1/rest/tpm/` | this repo |
| MCP `platform_tpm_*` tools | `pkg/api/mcp/tpm_tools.go`, `tpm_tools_exec.go` | this repo |
| NV command construction (shared by gRPC, QUIC and MCP) | `pkg/api/tpmnv/` | this repo |
| EK and SSRK create and delete, SRK lookup (shared by every transport) | `pkg/api/tpmek/`, `pkg/api/tpmsrk/` | this repo |
| Device identity — IDevID / IAK / LDevID | `pkg/api/daemon/idevid_grpc_service.go`, `idevid_ldevid.go`, `pkg/webservice/v1/rest/idevid/`, `pkg/api/mcp/idevid_tools.go` | this repo |
| SDK client | `sdk/go/services/tpm/`, `sdk/go/services/idevid/` | this repo |
| CLI | `pkg/cli/commands/tpm/` | this repo |
| **TPM 2.0 command layer, key hierarchy, EK/SRK/IAK/IDevID creation, seal, unseal, quote, policy sessions, platform policy digest, factory reset, PPI ForceClear** | `go-quicbaas/sdk/go/xkms`, re-exporting **go-xkms** | **not this repo** |
| **EK / IDevID / IAK certificate issuance** | the CA, through the quicbaas SDK — [`docs/ca/`](../ca/) | **not this repo** |
| **PKCS#11, cloud KMS, WebAuthn/FIDO2/PIV** | go-xkms | **not this repo** |
| Virtual TPM bundles for VMs | `pkg/vtpm/`, `pkg/swtpm/` — [`docs/vtpm/`](../vtpm/) | this repo, separate feature |
| Quote verification against policy, manifests, IMA | `pkg/attestation/`, `pkg/ima/` — [`docs/attestation/`](../attestation/) | this repo, separate feature |

### The SDK edge, precisely

Every TPM operation in this repository crosses exactly one import:

```go
quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
```

The types that cross it and are used here: `TrustedPlatformModule`, `TPMConfig`,
`DefaultTPMConfig`, `TPMParams`, `NewTPM2`, `TPMKeyBackend`,
`TPMCertificateStorer`, `EKConfig`, `SRKConfig`, `Password`,
`ErrTPMNotInitialized`, `NewTPM2BackendWithTPM`, `TPM2BackendExternalConfig`.
A few places build commands for the platform TPM directly, over the transport
handed out by `TrustedPlatformModule`: `pkg/api/tpmnv` (NV commands),
`TPMGRPCService.DefineNVRAM` (NV define with the caller's attributes),
`IDevIDGRPCService.FlushTransientContexts` (list and flush transient handles),
`pkg/tpmowner` (hierarchy state and the owner auth check) and
`pkg/app/tpm_ek_cert_placement.go` (NV limits).

## 4. Data flow

### 4a. Boot — how the platform gets a usable TPM

1. **Config load.** `app.TPMConfig` (`xkms.TPMConfig`, YAML key `tpm:`) is
   populated; `DefaultTPMConfig` supplies the base.
2. **PIN resolution first.** The Security Officer PIN is resolved *before* the
   TPM is touched, and `assertNoUnresolvedKMSURI` refuses to proceed with an
   unresolved `kms://` reference in the SO PIN or the user PIN. An unresolved URI
   would be submitted verbatim as a hierarchy auth value and rejected by the TPM
   as an oversized buffer. `TPMConfig.SSRK.HierarchyAuth` and
   `TPMConfig.EK.HierarchyAuth` are set from the TPM's own record, never from the
   configuration ([engineering.md](engineering.md) §4 item 5).
3. **Target resolution.** `vtpm.ResolveTPMTarget` returns
   `TPMTargetHardware`, `TPMTargetSwtpm` or `TPMTargetSimulator` plus a concrete
   device path. An `auto` sentinel is rewritten to the detected path so
   downstream consumers see something real.
4. **Open.** `xkms.NewTPM2` is given a key backend, a blob store, a certificate
   store, the config, the platform FQDN and a logger. The result is `App.TPM`.
   With `TPMConfig.UseEntropy` set, `App.Random` becomes the TPM. The
   configuration loader does not read a `tpm.entropy` key.
5. **Platform policy restore.** `IsPlatformPCRExtended` is checked on every
   boot; if the platform PCR is clear, `CreatePlatformPolicy` re-extends it with
   the golden measurement. **PCR values are volatile — this must happen every
   boot or every TPM-sealed platform secret is unreachable.**
6. **Provision if needed.** `InitTPM` is idempotent. If the TPM is unprovisioned
   it runs the destructive recovery path (§4c) — on a disk node. A diskless
   node (`platform_boot_model=diskless` on the signed kernel command line)
   decides from the TPM alone (§4d).
7. **Injection.** The single handle is passed to the gRPC service, the QUIC
   TPM2 handler, the MCP tool service and the REST handler set.

Steps 2 and 3 happen before any key material moves. That ordering is the
security property: the platform decides *which* TPM it is talking to and
*whether it is the one that was asked for* before it authorizes anything to it.

### 4b. A request — any transport

```
platformctl / SDK / REST / gRPC / QUIC / MCP client
        │
        ▼
transport handler (pkg/api/daemon, pkg/api/quic, pkg/webservice/v1/rest/tpm, pkg/api/mcp)
        │  all four hold the SAME *TrustedPlatformModule
        ▼
go-quicbaas/sdk/go/xkms  ──►  go-xkms TPM2 implementation
        │
        ▼
resolved target: /dev/tpmrm0 | swtpm .sock | in-process simulator
```

Nothing is persisted by this feature. Sealed objects, NV contents and key
handles live in the TPM. The EK certificate goes to NVRAM only when
`tpm.ek.cert-handle` is set and the certificate fits in one NV write; otherwise
it goes to the platform certificate store (`App.TPMCertStore`). The IAK and
IDevID certificates always go to that store: their configured NV handles are
ignored ([engineering.md](engineering.md) §4 item 9).

### 4c. Recovery — the one destructive path

`InitTPM` will, when the TPM is present but unprovisioned or carrying an unknown
hierarchy auth from a prior install:

1. attempt `FactoryResetWithClear` (TPM2_Clear via the LOCKOUT hierarchy, then
   an EK-preserving evict);
2. on a lockout or bad-auth failure, schedule a UEFI **Physical Presence
   Interface** `ForceClear` and warm-reset the machine so firmware services it;
3. guard against a reboot loop — a second pass proceeds to `ProvisionPlatform`
   rather than rebooting again.

This is the only place the platform can wipe a TPM without an operator typing a
verb, and it only triggers when the TPM is already unusable **and** the ESP
seal probe PROVES no TPM-sealed LUKS unlock exists. The probe is tri-state:
with seal artifacts present, recovery is the non-clearing, non-evicting
seal-preserving repair instead, except after SRK policy drift, which that
repair cannot fix: startup then fails with `ErrTPMSealPolicyDrift`. With an indeterminate probe (unmounted or
unreadable ESP), startup fails typed (`ErrTPMSealStateUnknown`) rather than
guessing in either direction. A TPM adopted with firstboot-created handles
but missing IAK/IDevID certificates is completed non-destructively by
`CompletePlatformIdentity`. Full detail:
[docs/installer/factory-reset.md](../installer/factory-reset.md) §platformd's
seal-preservation gate.

### 4d. Diskless node — the identity lives in the TPM

A diskless node boots a verified read-only root under a tmpfs overlay,
so none of §4c's evidence outlives a boot: no ESP to probe, no PPI-clear
sentinel, no identity certificates. `InitTPM` reads the boot model from
`/proc/cmdline` (`bootsDiskless`; an unreadable or ambiguous command line is
`ErrBootModelUnreadable`, never a guess) and on a diskless node decides from
the TPM alone (`pkg/app/tpm_diskless.go`):

1. **Provisioned means resident.** Each configured handle — EK, SSRK, Platform
   SRK, IAK, IDevID — must hold a `fixedTPM`/`fixedParent` object of its role
   (the EK and both SRKs restricted decryption keys, the IAK a restricted
   signing key, the IDevID an unrestricted signing key) whose reported Name is
   the Name of its public area. All five resident: the TPM is adopted
   untouched — no reset, no `Provision`, no clear — on every boot.
2. **First provisioning only on an empty TPM, once.** All five handles empty
   runs `FactoryResetWithClear` (empty lockout auth) and `ProvisionPlatform`,
   which leaves the five handles resident, so the next boot takes step 1.
   Anything between — some handles empty, or a handle holding an object of
   another role or under a Name that is not its public area's — is
   `ErrTPMIdentityPartial`, naming the empty and the mismatched handles. The
   node fails closed and clears nothing: TPM2_Clear would destroy whatever the
   TPM still holds, an enrolled identity included, so recovering such a TPM is
   an operator decision, never an automatic repair. A TPM whose manufacturer
   persisted the EK at the configured EK handle is therefore refused too; the
   operator clears it (firmware TPM clear) before the node's first boot.

   *Recovering a partial TPM.* Read the handles `ErrTPMIdentityPartial` names.
   If the TPM holds no identity worth keeping (an interrupted first
   provisioning, a vendor-persisted EK), clear it from the firmware and boot:
   the node provisions all five handles on the empty TPM. The IDevID and IAK
   are new keys after a clear, so the control plane's recorded enrollment for
   the device no longer matches the node's leaf; re-enroll the device before
   its first diskless boot delivery, or `BootCertificate` and `BootDelivery`
   refuse it. If the TPM does hold an enrolled identity, do not clear it:
   restore the missing or mismatched objects from the enrollment, or accept
   the loss and re-enroll as above. A
   refused reset is logged and provisioning proceeds; there is no seal probe
   (no LUKS seal exists) and no PPI `ForceClear` escalation (its loop guard is
   a file, which would not outlive the reset).
3. **A read failure is not an empty TPM.** Any `ReadHandle` failure other than
   an empty handle is `ErrTPMHandleUnreadable`, and a configuration missing a
   handle is `ErrTPMHandleUnset` — provisioning begins with TPM2_Clear.
4. **Certificates come back from the control plane, never re-minted.** A
   resident identity whose IAK/IDevID certificates are not on this boot's
   tmpfs does not run `CompletePlatformIdentity` — re-enrollment recreates the
   IDevID under the endorsement hierarchy auth, which a stateless node does not
   hold across boots, and each refused attempt counts toward dictionary-attack
   lockout. It recovers them instead (`recoverDisklessIdentity`,
   `pkg/app/tpm_diskless_boot.go`), after `InitCA` brings up the key store
   that signs with the IDevID and the certificate store the chain lands in:
   1. The control plane is the ACME directory's origin
      (`acme.client.directory`), the identity is the node's EK-derived
      name (step 5 below) — the name the IDevID was enrolled under. The node trusts the OS store plus the image's
      `ca-bundle.pem` (the well-known bundle paths `InitACMEClient` reads).
   2. `POST /api/v1/device/boot/certificate` returns the IDevID chain
      recorded at enrollment, which the node needs before it can present it.
      Having no certificate yet, the node proves itself in the request
      instead. It reads the IDevID public key from its persistent handle and
      signs the identity and the connection's channel value (step 3) with the
      TPM-resident key. The control plane checks that signature against the
      recorded leaf. Every request without that proof gets one identical
      `403`, so the route does not reveal which names are enrolled.
   3. The node presents that chain over TLS 1.3 mTLS, signing with the
      TPM-resident IDevID, and `POST /api/v1/device/boot` answers a 32-byte
      challenge the server takes from the connection itself (the TLS exporter,
      label `EXPORTER-go-trusted-platform-diskless-boot`) with an IAK quote
      over the default PCR selection. A quote is valid on the connection that
      produced it and nowhere else; there is no nonce round-trip to replay.
   4. The control plane refuses unless the presented leaf is the recorded
      IDevID, it chains to the platform CA with the client-auth usage, the
      quote's nonce is the connection's, and the device quote verifier — the
      one `POST /api/v1/platform/devices/{id}/attest` runs — returns a verified verdict for
      that device. Revoked and suspended devices are refused; a quarantined one
      may boot (quarantine is enforced on its port). It then returns that
      device's IDevID chain, IAK certificate, the platform CA bundle and its
      provisioning profile ([docs/device/api.md](../device/api.md) §Diskless
      boot delivery).
   5. The node stores nothing it has not checked against its TPM: the IAK
      certificate must certify the resident IAK. The issuers go to the CA
      certificate store, the leaves to it and to the TPM certificate store,
      which completes the platform identity for the rest of `InitTPM`.

   Any failure — no control plane configured, CP unreachable or untrusted, a
   refusal, material that does not certify the resident keys — stops startup
   with `ErrDisklessIdentityUnavailable`, which names the step that refused
   and carries its cause. There is no fallback to re-enrollment and no
   partially-identified start.
5. **The node is named after its EK, never after the image.** Every node
   built from one media set boots the same squashfs, so the platform config's
   TCG product serial and identity Common Names and `/etc/hostname` are the
   same on all of them. A diskless node therefore derives its identity from
   its TPM (`applyDisklessNodeIdentity`): `ek-` and the first 128 bits, in hex,
   of the SHA-256 of the EK's DER SubjectPublicKeyInfo
   (`entities.EKNodeIdentity`). It does so on every boot — on first
   provisioning right after `TPM.Provision` leaves the EK resident and before
   anything is enrolled — and that name replaces the image's
   `tpm.idevid.serial` (the TCG product serial, the device registry's key),
   the IDevID and IAK Common Names (`<identity>-idevid`, `<identity>-iak`) and
   the ACME enrollment Common Name. The hostname stays the image's and is
   cosmetic. On the control plane the registration refuses an `ek-` serial or
   Common Name that is not the identity of the EK certificate the enrollment's
   credential activation proved (`ErrRegistrationEKIdentityUnbound`,
   `pkg/device/registration.go`), so the record a node recovers from is the
   one bound to its TPM's EK. An EK the node cannot read is
   `ErrDisklessIdentityUnavailable`.

The verdict reports `pcr_baseline_source`. Until a signed baseline is published
for a device, the first delivery captures a trust-on-first-use baseline, so that
boot's quote proves freshness and IAK possession, not that the boot state is the
expected one; the node logs which applied.

## 5. Trust boundaries

1. **Configuration → root of trust.** `tpm.device` and `tpm.simulator` decide
   whether attestation is hardware-rooted. A deployment whose TPM resolves to
   swtpm or to the simulator has **software-rooted attestation** and is not
   equivalent to hardware, regardless of what its quotes verify against.
2. **Platform PCR → sealed data.** Anything sealed under the platform policy is
   reachable only while the platform PCR holds the golden measurement.
   `InitTPM` detects **SRK policy drift** — a stored `AuthPolicy` that no longer
   matches the current `PlatformPolicyDigest` — and re-provisions rather than
   letting every subsequent seal fail obscurely. When a TPM-sealed LUKS unlock
   exists it stops with `ErrTPMSealPolicyDrift` instead (§4c). A diskless node
   does not run this check.
3. **Hierarchy auth.** The SO PIN is the Storage (owner) hierarchy
   authorization, set by firstboot on an installed node and by platformd on a
   TPM it finds unowned; the Endorsement and lockout auth stay empty
   ([engineering.md](engineering.md) §4 item 5). It is resolved through the
   secret-reference resolver, mirrored into `TPMConfig`, and never logged.
4. **Transport → device.** Every transport reaches the *same* TPM with the
   *same* authority. There is no per-caller TPM identity, so transport
   authorization is the only thing standing between a token holder and
   `Clear`. The scopes each transport checks are in [api.md](api.md).
5. **Identity certificate storage.** When `tpm.ek.cert-handle` is not set, or
   the EK certificate exceeds one NV write, the certificate is stored in the
   platform certificate store instead of NVRAM. A
   verifier trusting an EK certificate must know which of the two it read.
   The IAK and IDevID certificates are always in the store, so a verifier must
   not assume an identity certificate is in NVRAM because a handle is
   configured.

## 6. What this feature deliberately does not do

- **It does not implement TPM 2.0.** Every command is executed by go-xkms
  through the quicbaas SDK. A missing capability is fixed upstream, never
  reimplemented here.
- **It does not issue certificates.** It creates keys and CSRs and installs
  certificates handed to it. Issuance is the CA's — [`docs/ca/`](../ca/).
- **It does not verify quotes against policy.** It produces quotes and can check
  a signature; deciding whether the measurements are acceptable is
  [`docs/attestation/`](../attestation/).
- **It does not manage virtual TPMs.** Bundles, templates and swtpm lifecycle
  are [`docs/vtpm/`](../vtpm/). The two features share only
  `vtpm.ResolveTPMTarget`.
- **It does not own PKCS#11, cloud KMS, WebAuthn, FIDO2 or PIV.** Those are
  go-xkms surfaces and are not exposed by this feature at all.
- **It does not authorize.** The platform is a broker-token validator: it
  enforces `scp` claims offline where a catalog entry exists. There is no
  TPM-specific policy engine.
- **It does not expose a `platformctl tpm quote` or `pcr read` verb.** Quoting
  the platform TPM and reading its PCRs are API-only. `platformctl vtpm quote`
  and `vtpm pcr read` act on a vTPM bundle. See [cli.md](cli.md) §8.

---

## Device identity: IDevID, IAK and LDevID

Design notes for IDevID, IAK and LDevID. The contract is [api.md](api.md) §8.

### Overview

This section describes the architecture and implementation of TPM-based Device Identity using IDevID (Initial Device Identifier) and IAK (Initial Attestation Key) certificates per TCG specifications, plus the CA-issued LDevID (Local Device Identifier) per IEEE 802.1AR. Device identity provides an identity bound to the TPM for secure device authentication and attestation.

### Architecture Overview

```
+------------------------------------------------------------------+
|                        Device Identity Flow                        |
+------------------------------------------------------------------+
|                                                                    |
|  +-------------+     +----------------+     +------------------+  |
|  |   Device    |     |   IDevID/IAK   |     |       CA         |  |
|  |   (TPM)     |     |   Service      |     |   (go-xkms CA)   |  |
|  +------+------+     +-------+--------+     +---------+--------+  |
|         |                    |                        |           |
|         |  1. Generate Keys  |                        |           |
|         |<-------------------|                        |           |
|         |                    |                        |           |
|         |  2. Create CSR     |                        |           |
|         |<-------------------|                        |           |
|         |    (TCG Profile)   |                        |           |
|         |                    |                        |           |
|         |                    |  3. Submit CSR         |           |
|         |                    |----------------------->|           |
|         |                    |                        |           |
|         |                    |  4. Verify TPM         |           |
|         |                    |<-----------------------|           |
|         |                    |  (ActivateCredential)  |           |
|         |                    |                        |           |
|         |  5. Decrypt Secret |                        |           |
|         |<-------------------|                        |           |
|         |                    |                        |           |
|         |                    |  6. Return Secret      |           |
|         |                    |----------------------->|           |
|         |                    |                        |           |
|         |                    |  7. Issue Certificate  |           |
|         |                    |<-----------------------|           |
|         |                    |                        |           |
|         |  8. Install Cert   |                        |           |
|         |<-------------------|                        |           |
|         |                    |                        |           |
+------------------------------------------------------------------+
```

> **Note**: The CA above is the go-xkms CA/ACME engine, consumed by
> go-trusted-platform through the go-quicbaas SDK (`Security().ACME()` /
> `Security().Certificate()`).

### Key Types and Hierarchy

#### TPM Key Hierarchy

The TCG device identity model places the keys as follows:

```
Endorsement Hierarchy (EH)
|
+-- EK (Endorsement Key)
|   +-- Restricted, decrypt-only
|   +-- Unique to each TPM
|   +-- Certified by TPM manufacturer
|
+-- IDevID (Initial Device Identifier)
|   +-- Sign-only, non-restricted
|   +-- Used for device authentication
|
+-- IAK (Initial Attestation Key)
    +-- Restricted signing key
    +-- Used for TPM quotes/attestation

Owner Hierarchy (OH)
|
+-- SSRK / Platform SRK
    +-- Parents for sealed objects and application keys
```

The keys are created by the go-xkms TPM backend, reached through the
go-quicbaas SDK re-exports; the platform supplies the configuration.

#### Shipped Key Configuration

From `configs/platform/templates/single-node/default.yaml` (`tpm:`):

| Key | Config | Handle | Algorithm | Signature |
|-----|--------|--------|-----------|-----------|
| IAK | `tpm.iak` | `0x81010002` | RSA-2048 | SHA256-RSA |
| IDevID | `tpm.idevid` | `0x81020000` | RSA-2048 | SHA256-RSA |
| LDevID | request field | `0x81010102` (default) | ECDSA-P256 (default) | - |

The IDevID config also carries the `model` and `serial` used in the device
identity (`control-plane`, `tp-cp-01` in the shipped file). The LDevID default
handle is `defaultLDevIDHandle` in `pkg/api/daemon/idevid_ldevid.go`.

### Key Generation and CSRs

`IDevIDService` (`pkg/api/daemon/idevid_grpc_service.go`) exposes the device
identity operations:

| RPC | CLI |
|-----|-----|
| `GenerateIDevID`, `GenerateIAK` | `platformctl tpm idevid generate`, `platformctl tpm iak generate` |
| `GetIDevIDInfo`, `GetIAKInfo` | `platformctl tpm idevid info`, `platformctl tpm iak info` |
| `CreateIDevIDCSR`, `CreateIAKCSR` | `platformctl tpm idevid csr`, `platformctl tpm iak csr` |
| `InstallIDevIDCertificate`, `InstallIAKCertificate` | `platformctl tpm idevid install`, `platformctl tpm iak install` |
| `GetIDevIDCertificate`, `GetIAKCertificate` | `platformctl tpm idevid certificate`, `platformctl tpm iak certificate` |
| `DeleteIDevID`, `DeleteIAK` | `platformctl tpm idevid delete`, `platformctl tpm iak delete` (refused: the key is not evicted) |
| `GetDeviceAttributes` | `platformctl tpm device attributes` |
| `HasIDevID`, `HasIAK` | - |
| `DeleteIDevIDCertificate`, `DeleteIAKCertificate` | - |
| `CreateLDevID` | `platformctl tpm idevid ldevid create` |
| `FlushTransientContexts` | `platformctl tpm flush` |
| `ActivateCredential` | - |

The generate and CSR RPCs read no request field: the keys come from the
`tpm.idevid` and `tpm.iak` configuration, and the CSR from the device's own keys
and EK certificate. `GenerateIDevID` creates the IAK first. `GenerateIAK` answers
`AlreadyExists` when the daemon already holds an IAK.

The TCG-CSR-IDEVID itself (IAK and IDevID public areas, certify information, EK
certificate) is built in go-xkms; see [Attestation](attestation.md#tcg-csr-idevid-structure).

### Certificate Installation

`InstallIDevIDCertificate` parses the PEM and hands the certificate to the TPM
backend (`ProvisionIDevIDCert`); empty or malformed PEM is `InvalidArgument`.
The shipped `tpm.idevid.cert-handle` (`0x01C90000`) and `tpm.iak.cert-handle`
are not used: both are cleared at startup
(`applyCertHandleNVInterim`, `pkg/app/tpm_cert_nv.go`); see
[Configuration](engineering.md#configuration-reference).

### Integration with the CA

Device identity certificates are issued by the go-xkms CA/ACME engine through
the go-quicbaas SDK (see the note under Architecture Overview). The platform
defines no CA interface of its own for device identity; the TPM binding check
(credential activation) is part of the enroll-01 challenge.

### LDevID (IEEE 802.1AR Local Device Identifier)

#### IDevID vs LDevID

IDevID and LDevID are the two halves of the IEEE 802.1AR device identity model:

| Property | IDevID (birth identity) | LDevID (operational identity) |
|----------|-------------------------|-------------------------------|
| Lifetime | Permanent, created once | Rotatable, many over device life |
| Issued by | Manufacturer / enrollment CA via the TCG-CSR ceremony (endorse-01 / enroll-01) | The **platform CA** the device already trusts |
| Wire format | TCG-CSR (TPM-attested) | Standard PKCS#10 CSR |
| TPM key | IDevID key at `0x81020000` (+ IAK `0x81010002`) | Dedicated LDevID key at `0x81010102`, distinct from the IDevID and IAK |
| Cardinality | Exactly one | Zero-or-more |
| Precondition | EK attestation | An installed, currently valid IDevID certificate |

The IDevID is the device's permanent identity; an LDevID is a
locally significant, CA-issued, rotatable identity layered on top of it (for
example, a per-deployment or per-tenant operational certificate).

#### CreateLDevID Flow

`IDevIDService.CreateLDevID` provisions an LDevID in a single call:

1. **Check the IDevID certificate.** The service refuses issuance
   (`FailedPrecondition`, `ErrIDevIDNotEnrolled`) unless an IDevID certificate
   is installed and inside its validity window. It does not repeat the
   attestation that led to the certificate. A missing platform CA or platform
   key store is `FailedPrecondition` too.
2. **Create the LDevID key.** A dedicated TPM-resident signing key is created as
   a child of the platform key store SRK, using the existing TPM key management
   (`LDevIDAttributesFromConfig` + `CreateECDSA` / `CreateRSA`). It works
   identically on a hardware TPM and swtpm via the `TrustedPlatformModule`
   abstraction. The key is distinct from the IDevID and IAK birth keys.
3. **Build a PKCS#10 CSR.** A standard `x509.CertificateRequest` is signed by the
   TPM-resident LDevID key (the private key never leaves the TPM).
4. **Issue from the platform CA.** The CSR is signed by the same platform CA seam
   used elsewhere (`config.CAService.SignCSR`, reached through the quicbaas SDK),
   honoring the requested profile and validity.

The response carries the PKCS#10 CSR, the issued certificate (PEM), and parsed
certificate metadata (`KeyType = "LDevID"`, TPM handle `0x81010102`).

`CreateLDevIDRequest` fields: `template` (subject / SANs), `algorithm`
(default ECDSA P-256), `handle` (default `0x81010102`), `profile`,
`validity_days`, and `overwrite`.

#### Multi-Protocol Surface

`CreateLDevID` is exposed over **every** platform transport. All of them are thin
wire adapters that delegate to the one shared `IDevIDGRPCService.CreateLDevID`
built by the daemon (TPM key + IDevID certificate check + CSR + platform-CA
issuance live there exactly once — no transport re-implements the LDevID flow):

| Transport | Entry point | Wiring |
|-----------|-------------|--------|
| gRPC / Unix | `platform.v1.IDevIDService/CreateLDevID` | `IDevIDGRPCService` registered on both servers |
| Embedded | dispatch table method | in-process call into `IDevIDGRPCService` |
| REST | `POST /api/v1/idevid/ldevid` | `RESTServer.handleLDevIDCreate` → shared service |
| QUIC | `OpTPM2Category` (0x99), sub-opcode `SubOpTPM2LDevIDCSR` (0x1D) | `handleTPM2Category` intercepts the LDevID sub-opcode → `handleLDevIDCreate` → shared service |
| MCP | tool `idevid_create_ldevid` | `MCPServiceProvider.CreateLDevID` → shared service |
| CLI | `platformctl tpm idevid ldevid create` | Go SDK `idevid.Client.CreateLDevID` over any transport |

Wire contract:

- **REST** bodies are the JSON encodings of the pb `CreateLDevIDRequest` /
  `CreateLDevIDResponse` messages (snake_case fields; `csr_pem` /
  `certificate_pem` are base64 per pb `bytes`), so a REST-transport SDK client
  and the daemon handler are byte-symmetric.
- **QUIC** reuses the physical-TPM category opcode because the single-byte QUIC
  opcode namespace is fully allocated; the LDevID request/response are the pb
  messages encoded by the protocol codec **by their Go field names**, framed as
  `payload = [0x1D] + codec(CreateLDevIDRequest)`.
- **MCP** arguments mirror the pb field names (`template`, `algorithm`,
  `handle`, `profile`, `validity_days`, `overwrite`); the tool returns the pb
  response as JSON. A `handle` or `validity_days` that is negative, has a
  fraction or is above 32 bits is refused with `InvalidArgument`, and the error
  names the argument.

The `gRPC → transport` routing tables live in the SDK adapters
(`sdk/go/transport/{rest,quic,mcp}`), so `idevid.Client.CreateLDevID` works
unchanged across every protocol.

CLI (`platformctl tpm idevid ldevid create`) flags:
`--common-name` / `--organization` / `--organizational-unit` / `--country` /
`--state` / `--locality` (subject template), `--algorithm`, `--handle`,
`--profile`, `--validity-days`, `--overwrite`, and `--out` (writes the issued
certificate PEM to the path and the CSR to `<out>.csr`).

### ACME enroll-01 Challenge Flow

The device runs enroll-01 through `App.EnrollIdentity`
(`pkg/app/enroll_identity.go`); `platformctl tpm enroll` always returns an
error. The daemon registers the `enroll-01` verifier in
`pkg/daemon/commands/serve.go`. The flow, the TCG-CSR-IDEVID structure and
credential activation are described in
[Attestation](attestation.md#idevid-attestation-via-acme-enroll-01).

### Security Considerations

#### Key Protection

1. IDevID and IAK keys are generated inside TPM
2. Private keys never leave the TPM
3. Keys are bound to specific TPM instance via FixedTPM attribute
4. Keys are protected by TPM hierarchy authorization

#### Certificate Validation

1. The CA verifies the TPM binding through credential activation (enroll-01)
2. The installed IDevID certificate is checked for its validity window before
   an LDevID is issued

#### Storage Security

1. Certificates are installed through the TPM backend; the NV cert handles are
   not used (see Certificate Installation)
2. The installed certificate is not a secret; the private key stays in the TPM

### Code Locations

```
pkg/api/daemon/idevid_grpc_service.go   - IDevIDService (IDevID, IAK, CSRs, certificates)
pkg/api/daemon/idevid_ldevid.go         - CreateLDevID
pkg/api/daemon/rest_idevid_ldevid.go    - REST POST /api/v1/idevid/ldevid
pkg/api/daemon/quic_idevid_ldevid.go    - QUIC LDevID sub-opcode
pkg/api/mcp/ldevid_tools.go             - MCP idevid_create_ldevid
pkg/cli/commands/tpm/idevid.go          - platformctl tpm idevid
pkg/cli/commands/tpm/iak.go             - platformctl tpm iak
pkg/cli/commands/tpm/ldevid.go          - platformctl tpm idevid ldevid
pkg/app/enroll_identity.go              - EnrollIdentity (enroll-01 / endorse-01 client)
```

### Standards and references

- RFC 8995 - Bootstrapping Remote Secure Key Infrastructure (BRSKI)

---

## Background reading

Links to background on the TPM, tools and tutorials.

Links to what a TPM is, with tools, tutorials and examples on how to work with it.

[A Practical Guide to TPM 2.0](https://link.springer.com/book/10.1007/978-1-4302-6584-9)

### What is a TPM?

1. https://www.infineon.com/cms/de/product/security-smart-card-solutions/optiga-embedded-security-solutions/optiga-tpm/

2. https://community.infineon.com/t5/Blogs/What-is-a-TPM-What-is-it-used-for/ba-p/396224

3. https://community.infineon.com/t5/Blogs/Securely-store-your-credentials-and-cryptographic-keys-in-TPM2-0/ba-p/408020

4. https://community.infineon.com/t5/Blogs/Storing-and-reporting-system-measurements-with-TPM/ba-p/443590

5. https://community.infineon.com/t5/Blogs/TPM-remote-attestation-How-can-I-trust-you/ba-p/452729

https://en.wikipedia.org/wiki/Trusted_Platform_Module

https://uefi.org/sites/default/files/resources/UEFI_Plugfest_Advanced_TPM_Usage_Fall_2018.pdf

1. https://dev.to/nandhithakamal/tpm-part-1-4emf

2. https://dev.to/nandhithakamal/how-to-tpm-part-2-55ao

3. https://github.com/tpm2dev/tpm.dev.tutorials/blob/master/Intro/README.md

### Tutorials

https://tpm2-software.github.io/tutorials/

https://tpm2-software.github.io/2020/06/12/Remote-Attestation-With-tpm2-tools.html

https://joholl.github.io/tpm2-tools/tutorial/2019/10/09/Tools-Tutorial.html

### Libraries

Developer community for those implementing APIs and infrastructure from the TCG TSS2 specifications.

https://github.com/tpm2-software

Go-TPM is a Go library that communicates directly with a TPM device on Linux or Windows machines.

https://github.com/google/go-tpm

Go-Attestation abstracts remote attestation operations across a variety of platforms and TPMs, enabling remote validation of machine identity and state. This project attempts to provide high level primitives for both client and server logic.

https://github.com/google/go-attestation

Attest the trustworthiness of a device against a human using time-based one-time passwords

https://github.com/tpm2-software/tpm2-totp

### Tools

The source repository for the Trusted Platform Module (TPM2.0) tools.

https://github.com/tpm2-software/tpm2-tools

The go-tpm-tools module is a TPM 2.0 support library designed to complement Go-TPM.

https://github.com/google/go-tpm-tools

Use a TPM to store a TOTP token in order to attest boot state to another device

https://github.com/mjg59/tpmtotp

### Examples

https://github.com/salrashid123/tpm2

https://github.com/salrashid123/signer/blob/master/tpm/tpm.go

https://github.com/salrashid123/go_tpm_https_embed

https://blog.salrashid.dev/articles/2022/golang-jwt-signer/

### Endorsement Keys

* [TCG EK Credential Profile for TPM Family 2.0, version 2.7](https://www.trustedcomputinggroup.org/resources/documents/http-trustedcomputinggroup-org-wp-content-uploads-tcg-ek-credential-profile)

---

## 7. Related

- [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md)
- [`docs/vtpm/`](../vtpm/) — virtual TPMs for VMs
- [`docs/attestation/`](../attestation/) — what consumes a quote
- [`docs/ca/`](../ca/) — certificate issuance
- [`docs/daemon/api.md`](../daemon/api.md) — the six transports, the QUIC
  category-opcode table, and the platform-wide authorization picture
