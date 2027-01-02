# Physical TPM 2.0 — Engineering Contract

> **Status: NORMATIVE** · Scope: `pkg/app/`, `pkg/vtpm/target.go`, `pkg/api/daemon/`, `pkg/api/quic/tpm_handlers.go`, `pkg/api/tpmnv/`, `pkg/webservice/v1/rest/tpm/`, `pkg/api/mcp/`, `pkg/cli/commands/tpm/`, `sdk/go/services/tpm/`, `pkg/tpmowner/`, the TPM ownership step of `pkg/firstboot/` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> Design and boundaries: [architecture.md](architecture.md). Transport matrix:
> [api.md](api.md).

---

## 1. Where the code is

There is **no `pkg/tpm/` package**. The feature is spread across the layers it
serves:

| Location | Holds |
|---|---|
| `pkg/app/app.go` | `App.OpenTPM`, `App.InitTPM`, `App.TPM`, `App.TPMConfig`, `App.TPMCertStore`, `newKeyBackend` |
| `pkg/vtpm/target.go` | `ResolveTPMTarget` and the target error set — shared with the vTPM feature |
| `pkg/tpmdetect` | `TPMDetector`, `DetectTPMType`, `SoftwareTPM` — the `auto` detection path; `pkg/initrd` and `pkg/firstboot` make it with their `NewTPMDetector` |
| `pkg/api/daemon/tpm_grpc_service.go` | `TPMGRPCService` — the gRPC `TPMService` implementation |
| `pkg/api/daemon/idevid_grpc_service.go`, `idevid_ldevid.go`, `idevid_chain.go` | `IDevIDService` — device identity |
| `pkg/api/daemon/quic_service.go` | opcode dispatch; `handleTPM2Category` |
| `pkg/api/quic/tpm_handlers.go` | `TPM2Handler`, TPM2 sentinel errors |
| `sdk/go/wire/quicwire/tpm_opcodes.go` | the `SubOpTPM2*` constants |
| `pkg/api/tpmnv/nv.go` | `Read`, `Write`, `Define`, `Undefine`, `BuildAttributes` |
| `pkg/api/tpmclear/clear.go` | `Clear` — the one TPM2_Clear every transport calls; resets the in-memory hierarchy auth |
| `pkg/api/tpmattrs/`, `tpmcertify/`, `tpmek/`, `tpmpcr/`, `tpmsrk/` | the logic the transports share for capabilities and platform attributes, certify, EK, PCR and SRK operations |
| `pkg/api/tpmlock/` | the lock that lets one TPM command run at a time across gRPC, QUIC and MCP |
| `pkg/webservice/v1/rest/tpm/` | `TPMRouter`, `Handlers` |
| `pkg/api/mcp/tpm_tools.go`, `tpm_tools_exec.go` | the 31 `platform_tpm_*` tools |
| `pkg/cli/commands/tpm/` | the `platformctl tpm` tree |
| `sdk/go/services/tpm/` | `Client`, the domain types, the converters |
| `test/integration/tpm/` | the six-transport parity suite |

**Two REST servers.** The web service serves `pkg/webservice/v1/rest/tpm`
(wired at `pkg/webservice/v1/router.go`, `tpmRoutes`). platformd's own REST
listener serves `restapi.TPMHandlers` (`pkg/api/rest/tpm_handlers.go`), mounted
by `RESTServer.SetTPMHandlers` with the daemon's `TPMGRPCService` as its
`platformv1.TPMServiceServer` and the listener's shared `ScopeGuard` (built by
`newRESTScopeGuard`, `pkg/api/daemon/transport_auth.go`). Each route in
`TPMHandlers.routes` names its scope, and `ScopeGuard.Require` checks it before
the handler runs: a bearer platform token must grant the scope, otherwise a
verified operator client certificate is accepted. Every route delegates to that
service; the handler set has no quote verifier of its own. With a nil service
`SetTPMHandlers` mounts nothing; without a guard every route refuses the
request.

## 2. The SDK edge

```go
quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
```

Types consumed: `TrustedPlatformModule`, `TPMConfig`, `DefaultTPMConfig`,
`TPMParams`, `NewTPM2`, `TPMKeyBackend`, `TPMCertificateStorer`, `EKConfig`,
`SRKConfig`, `Password`, `ErrTPMNotInitialized`, `NewTPM2BackendWithTPM`,
`TPM2BackendExternalConfig`.

`TPMParams` is constructed in `App.OpenTPM` with `Backend`, `BlobStore`,
`CertStore`, `Config`, `DebugSecrets`, `FQDN`, `Logger`.

`TrustedPlatformModule` methods this repo calls, by purpose:

- lifecycle: `Config`, `Install`, `Provision`, `ProvisionOwner`, `Clear`,
  `FactoryResetWithClear`, `ForceClear`, `SetHierarchyAuth`, `Transport`,
  `Close`;
- keys: `CreateEK`, `CreateSRK`, `CreateIAK`, `CreateIDevID`,
  `CreateTCG_CSR_IDEVID`, `EKAttributes`, `SSRKAttributes`, `IAKAttributes`,
  `IDevIDAttributes`, `PlatformSRKAttributes`, `ReadHandle`, `CertifyKey`,
  `MakeCredentialWithExternalEK`, `ActivateCredential`;
- certificates: `EKCertificate`, `ProvisionEKCert`, `IAKCertificate`,
  `ProvisionIAKCert`, `IDevIDCertificate`, `ProvisionIDevIDCert`;
- measurement: `ReadPCRs`, `ExtendPCR`, `EventLog`, `ParsedEventLog`, `Quote`,
  `IsPlatformPCRExtended`, `CreatePlatformPolicy`, `PlatformPolicyDigest`,
  `PlatformPolicyDigestHash`;
- data and information: `Seal`, `Unseal`, `RandomBytes`, `Info`,
  `FixedProperties`, `SupportedAlgorithms`, `SupportedCommands`,
  `SupportedECCCurves`.

**Adding a TPM capability starts upstream.** If `TrustedPlatformModule` lacks
it, it is added to go-xkms and surfaced through `go-quicbaas/sdk/go/xkms`
first. Two things are built here over the module's raw transport instead: the NV
commands (§5) and the capability, ownership and `TPM2_CreatePrimary` checks of
`pkg/tpmowner` and `pkg/app/tpm_ek_cert_placement.go` (§4 items 5 and 9).

## 3. Target resolution — `pkg/vtpm/target.go`

```go
const TPMDeviceAuto = "auto"

type TPMTarget int
const (
        TPMTargetHardware TPMTarget = iota
        TPMTargetSwtpm
        TPMTargetSimulator
)

type ResolvedTPMTarget struct { /* Target, Device */ }

func ResolveTPMTarget(cfg *xkmssdk.TPMConfig, logger *logging.Logger) (*ResolvedTPMTarget, error)
```

Rules, in evaluation order:

| `tpm.simulator` | `tpm.device` | Result |
|---|---|---|
| `true` | ignored | `TPMTargetSimulator` |
| `false` | `""` or `auto` | runtime detection: swtpm socket first, then `/dev/tpmrm0`, then `/dev/tpm0` |
| `false` | `*.sock` | `TPMTargetSwtpm` — the socket **must** exist and **must** be a socket |
| `false` | anything else | `TPMTargetHardware` — the path **must** exist and **must** be a device |

Errors:

| Error | Means |
|---|---|
| `ErrNilTPMConfig` | Called with no TPM configuration — a wiring bug |
| `ErrNoTPMDetected` | `auto` and the detector found nothing (wraps the detector error) |
| `ErrHardwareTPMUnavailable` | Hardware was demanded and is not usable (wraps `os.Stat` or `ErrNotCharDevice`) |
| `ErrSwtpmSocketUnavailable` | swtpm was demanded and the socket is absent or is not a socket (wraps `ErrNotUnixSocket`) |
| `ErrNotCharDevice` | The configured hardware path exists but is not a device node |
| `ErrNotUnixSocket` | The configured socket path exists but is not a socket |

All six implement `Unwrap` where they carry a cause.

**Fail-closed statement.** Explicit configuration never degrades. Hardware
demanded and absent is a startup failure, not a fallback to swtpm; swtpm
demanded and absent is a startup failure, not a fallback to `/dev/tpmrm0`. This
is the single most important invariant in the feature, because a silent
downgrade is invisible in every downstream artefact.

## 4. Boot invariants — `pkg/app/app.go`

1. **`OpenTPM` is idempotent with respect to the handle.** It constructs
   `App.TPM` only when nil. It returns `ErrTPMNotInitialized` when `tpm.ek` is
   not configured, and otherwise runs the platform-PCR check.
2. **`InitTPM` is idempotent.** It calls `OpenTPM` first and only provisions
   when the TPM is not already provisioned.
   - **The Shared SRK exists after every non-diskless start.** Only a full
     `Provision` creates it, and a TPM whose EK is already resident (the
     `swtpm_setup` state, or a node without `tpm.iak` + `tpm.idevid`) never
     runs one. So `InitTPM` probes `tpm.ssrk.handle` (`0x81000001`) and, when
     the TPM answers `TPM_RC_HANDLE`/`TPM_RC_VALUE`, creates the key there from
     the TCG SRK template of `tpm.ssrk`'s algorithm (`ensureSSRK`,
     `pkg/app/tpm_ssrk.go`). The key is created under the owner auth item 5 reads from
     the TPM: empty on a first start, before ownership is taken, and the SO PIN
     after that. Without it, operator seal/unseal, `SRKInfo` and
     vTPM bundle sealing all fail with `TPM_RC_HANDLE`. A key already at the handle is
     left alone. Any other read failure is `SSRKProbeError`, and a failed create is
     `SSRKCreateError`; either one stops the start before ownership is taken.
3. **The platform PCR is re-extended on every boot.** `IsPlatformPCRExtended`
   → `CreatePlatformPolicy`. PCRs are volatile; without this, every
   platform-sealed secret is unreachable after a power cycle. The failure path
   is a `WrappedError` with `"failed to restore platform policy"`.
4. **Unresolved secret references fail closed before the TPM is touched.**
   `assertNoUnresolvedKMSURI` is applied to the SO PIN and the user PIN. A
   `kms://` URI submitted as hierarchy auth would be rejected by the TPM as an
   oversized buffer and could corrupt hierarchy state.
5. **Hierarchy auth comes from the TPM's own record, never from config.**
   `TPMConfig.SSRK.HierarchyAuth` (owner) and `TPMConfig.EK.HierarchyAuth`
   (endorsement) are set from `TPMA_PERMANENT.ownerAuthSet` /
   `.endorsementAuthSet` (TPM 2.0 Part 2 §8.6), read with
   `TPM2_GetCapability(TPM_CAP_TPM_PROPERTIES, TPM_PT_PERMANENT)` (Part 3
   §30.2) right after `OpenTPM` in `InitTPM` and again in
   `InitPlatformKeyStore` (`pkg/app/tpm_ownership.go`, over the shared
   `pkg/tpmowner`). A clear bit means the
   hierarchy's auth is empty; a set bit means it is the SO PIN. There is no
   file or datastore flag: the bits survive reboot and only `TPM2_Clear`
   resets them.
   - **firstboot takes ownership (installed nodes)** — firstboot
     (`provisionInsideInstaller`, `pkg/firstboot/strategy.go`) resolves the
     same `platform.so-pin` platformd presents before it touches the TPM. A
     literal is used as configured. A `kms://<path>?ensure=true&enc=numeric&len=<n>`
     reference is generated (`tpmowner.GenerateNumericSOPIN`) and staged for
     platformd at `/run/platform/firstboot-handoff/so-pin` (directory 0700,
     file 0600, created `O_EXCL`); a firstboot retry in the same boot reuses
     the staged PIN instead of generating another. Any other `kms://` form is
     refused with `tpmowner.SOPINRefError` and the TPM is left unchanged. On a
     TPM a previous install already owned, `tpmowner.Prepare` proves the SO
     PIN (a wrong one fails with `tpmowner.OwnerAuthRejectedError`) and
     returns the owner auth to empty. The EK, SSRK, IAK, IDevID and Platform
     KeyStore SRK are created under the empty owner auth (`Install` is passed
     a nil SO PIN, so endorsement and lockout auth stay empty), and
     `tpmowner.TakeOwnership` then sets the owner auth to the SO PIN with
     `TPM2_HierarchyChangeAuth` (Part 3 §24.8) before firstboot reports
     provisioning complete. No device leaves firstboot with an empty owner
     auth. On its first start platformd stores the staged PIN at the
     reference's kms path (`ConsumeSOPINHandoff`, `pkg/app/sopin_handoff.go`)
     before the secret references are resolved, then shreds the file; a
     literal `platform.so-pin` makes it discard the staged file instead.
     With no SO PIN persisted at that path yet (first provision) the staged
     PIN is stored as is. A staged PIN equal to the persisted one is shredded
     unwritten. A staged PIN that differs (a firstboot retry after reboot
     with `factory-reset-on-firstboot: false` generates a new PIN, which the
     owned TPM's `tpmowner.Prepare` rejects) replaces the persisted one only
     once the TPM confirms it as the owner auth (`tpmowner.VerifyOwnerAuth`;
     the handoff opens the TPM through `OpenTPM`, which `InitTPM` then
     reuses). A rejected PIN, or one staged for a TPM with no owner auth set,
     is shredded and logged as `SOPINHandoffRejectedError`, keeping the
     persisted PIN; a TPM that cannot be asked fails the start with
     `SOPINHandoffError` and keeps both for the next start.
   - **One SO PIN for firstboot and platformd.** Both resolve the same
     `platform.so-pin`. A mismatch surfaces as
     `tpmowner.OwnerAuthRejectedError` naming the owner hierarchy, not as a
     bare `TPM_RC_BAD_AUTH` from a later command. When the owner auth is
     unknown, only `TPM2_Clear` recovers the node
     ([factory-reset.md](../installer/factory-reset.md)).
   - **First start on an unowned TPM (owner bit clear)** — a TPM firstboot
     did not provision, or one that was cleared, has empty owner auth.
     platformd creates the SRK under that empty auth, then
     `TPM2_HierarchyChangeAuth` sets the owner auth to the SO PIN, which sets
     `ownerAuthSet`.
   - **Every later start (owner bit set)** — the SO PIN is presented. It is
     checked first with an owner-authorized `TPM2_CreatePrimary` (Part 3
     §24.1); a wrong SO PIN fails with `tpmowner.OwnerAuthRejectedError`, naming the
     owner hierarchy, before the Platform KeyStore opens. The owner hierarchy
     is not dictionary-attack protected, so the check costs no lockout.
   - The endorsement auth is presented as its bit says and is never changed;
     the lockout auth is never touched.
   - **A served `Clear` resets both in memory.** `TPM2_Clear` (Part 3 §24.6)
     empties the owner, endorsement and lockout auth, so every transport's
     `Clear` goes through `tpmclear.Clear` (`pkg/api/tpmclear`), which empties
     `SSRK.HierarchyAuth` and `EK.HierarchyAuth` once the TPM accepts the
     clear. A refused clear leaves both as they were. Without it the next
     `CreateSRK`, `CreateEK` or `Provision` fails with `TPM_RC_BAD_AUTH` until
     the daemon restarts.
   - **The handoff is on tmpfs.** `/run/platform/firstboot-handoff`
     does not survive a reboot. If the node reboots after firstboot took
     ownership with a generated SO PIN and before platformd's first start
     stored it, the PIN is lost: platformd's kms path is empty and the owner
     auth is unknown. Recovery is `TPM2_Clear` (a firstboot run with
     `factory-reset-on-firstboot: true`, or the PPI clear of item 7).
   - **`--raw-so-pin` against a firstboot-owned TPM.** firstboot
     reads `platform.so-pin` from the platform config file only. A platformd
     started with `--raw-so-pin` presents that value instead, so on a TPM
     firstboot owned it fails with `tpmowner.OwnerAuthRejectedError` unless
     the flag carries the same PIN as the configuration.
6. **SRK policy drift is detected, not ignored.** `InitTPM` compares the stored
   `srkAttrs.TPMAttributes.Public.AuthPolicy.Buffer` against the live
   `PlatformPolicyDigest`; a mismatch triggers re-provisioning, because
   `TPM2_Seal` under a stale policy fails at use time with an unhelpful policy
   error. While a TPM-sealed LUKS unlock exists the start is refused instead
   (`resolveTPMRecovery`), because re-provisioning would destroy the seal.
7. **Recovery escalates and does not loop.** The ESP seal probe decides first.
   A seal present → `sealPreservingTPMRepair` runs `Install` and clears nothing.
   A probe that cannot tell → startup fails with `ErrTPMSealStateUnknown`. No
   seal → `FactoryResetWithClear(nil)`; on `TPM_RC_LOCKOUT` or
   `TPM_RC_BAD_AUTH`, UEFI PPI `ForceClear` plus a warm reset written to
   `/proc/sysrq-trigger`, recorded in `/var/lib/tpm2/ppi-clear-attempted`; on a
   second pass, provisioning proceeds without another reboot.
8. **Both identity common names default to the hostname** — `<hostname>-iak`
   and `<hostname>-idevid` — when not configured; an operator-configured
   `tpm.iak.cn` / `tpm.idevid.cn` is preserved (`applyTPMIdentityCNs`,
   `pkg/app/tpm_identity_cn.go`). An empty hostname leaves the common name
   empty, and the certificate store rejects an empty one.

   A certificate stored under the name `default-device-id` is moved to the IAK
   common name. On every boot that did not just provision,
   `migrateInterimIAKCertificate` (`pkg/app/tpm_iak_migration.go`) runs before
   the identity-completeness check: if nothing is stored under the IAK's common
   name and the certificate under `default-device-id` certifies the resident
   IAK, the entry is copied to the IAK's name. The old entry stays. A public-key
   mismatch is logged and left alone; only a store read or write error is fatal.

9. **TPM identity certificates are persisted to the certificate store, not
   NVRAM.** `tpm.idevid.cert-handle` and `tpm.iak.cert-handle` are ignored:
   `applyCertHandleNVInterim` (`pkg/app/tpm_cert_nv.go`) sets a configured
   handle to zero with a warning, and a zero handle sends both the write and the
   read of that certificate to the platform certificate store. The reason is in
   go-xkms: `writeCertToNVRAM` authorizes `TPM2_NV_DefineSpace` on the owner
   hierarchy with an empty password, while the owner auth is the SO PIN by the
   time the certificates are written, so the TPM would answer
   `TPM_RC_BAD_AUTH`. The store has no `TPM_PT_NV_INDEX_MAX` ceiling
   (`TestCertStoreHasNoNVSizeCeiling`).

   **The issuers of the IDevID certificate are kept next to it.** The
   certificate store holds the device's own certificate only, so the
   certificates between it and its root, and the root when it was supplied, go
   to `identity/idevid-chain.pem` under `platform-dir`: the device certificate
   first, then each issuer in order. A reader compares the first certificate
   with the installed one, and does not use a record of another certificate.
   `EnrollIdentity` keeps the chain the enrollment server sent. A node that
   issues its own identity keeps the certificates of its CA
   (`storeLocalIdentity`), and a diskless boot keeps the ones the control plane
   returns with the identity. An install, over every transport, keeps the
   certificates that follow the device certificate in the request, in any order,
   and refuses a request in which one of them is damaged.
   `StageIDevIDChain` (`pkg/app/enroll_identity.go`) follows names and
   signatures from the device certificate upwards and refuses any certificate
   that is not on that path with `ErrForeignChainCertificate`, before anything is
   stored. The record is staged in a temporary file and renamed into place once
   the device certificate is stored. A certificate that comes without issuers is
   stored and drops the earlier record; `DeleteIDevIDCertificate` removes it. A
   kept certificate is not a trust anchor, and validity periods are not checked
   here.

   **The EK certificate is placed by size.** `provisionEKCertificate`
   (`pkg/app/tpm_ek_cert_placement.go`) reads `TPM_PT_NV_INDEX_MAX` and
   `TPM_PT_NV_BUFFER_MAX` through `TPM2_GetCapability` (TPM 2.0 Part 3 §30.2).
   With `ek.cert-handle` set, a certificate no larger than both goes to NV at
   `0x01C00002` (TCG EK Credential Profile 2.7 §2.2.2.4) through
   `ProvisionEKCert`, which authorizes with the configured hierarchy auth; a
   larger one goes to the TPM certificate store. The write limit counts because
   `ProvisionEKCert` sends the whole certificate in one `TPM2_NV_Write`. An NV
   write error is returned as `EKCertNVWriteError` and never downgraded to the
   store or to a CA import. `EKCertificate()` reads NV first, then the store.
10. **`TPMConfig.UseEntropy` rebinds `App.Random` to the TPM.** Otherwise it is
    `rand.Reader`. The configuration loader does not read `tpm.entropy`, so the
    key in the template has no effect.

## 5. NVRAM — `pkg/api/tpmnv`

The NV methods of `TrustedPlatformModule` work on key attributes, not on a
caller's index. The gRPC service, the QUIC handler and the MCP provider reach NV
through the module's raw go-tpm transport, and the command construction lives in
one package so they cannot diverge.

```go
func Read(tr transport.TPM, index uint32, size, offset uint16, password []byte) ([]byte, error)
func Write(tr transport.TPM, index uint32, data []byte, offset uint16, password []byte) error
func Define(tr transport.TPM, index uint32, size uint16, attrNames []string, nvAuth, ownerAuth []byte) error
func Undefine(tr transport.TPM, index uint32, ownerAuth []byte) error
func BuildAttributes(names []string) tpmgo.TPMANV
```

- `maxNVChunk = 512`. Reads and writes larger than that are chunked, because
  `TPM_PT_NV_BUFFER_MAX` varies from single-digit bytes to 1024 across vendors.
- **The auth hierarchy is derived from the index's own public attributes**, read
  with `NVReadPublic` before every operation: `AUTHREAD` authorizes against the
  index's `AuthValue`, `OWNERREAD` through the owner hierarchy, `PPREAD` through
  the platform hierarchy. This is why NV works identically against hardware and
  swtpm. Writes choose the same way from `AUTHWRITE`, `OWNERWRITE` and
  `PPWRITE`.
- `Password` converts a request password to an auth value; `CheckIndex` and
  `CheckSpan` validate an index and an offset-plus-length before a command is
  sent.

## 6. gRPC service — `TPMGRPCService`

```go
type TPMGRPCService struct {
        platformv1.UnimplementedTPMServiceServer
        tpm    quicbaassdk.TrustedPlatformModule
        logger *logging.Logger
        mu     sync.RWMutex
}

func NewTPMGRPCService(logger *logging.Logger) *TPMGRPCService
func (s *TPMGRPCService) SetTPM2Service(tpm quicbaassdk.TrustedPlatformModule)
```

- The handle is guarded by `sync.RWMutex` and may be set after construction.
  **Every RPC returns `codes.Unavailable` when the handle is nil** — this is the
  fail-closed behaviour for "the daemon started without a TPM".
- Each RPC takes the `pkg/api/tpmlock` lock of the module before it touches the
  TPM. A caller whose context ends while it waits gets `Canceled` or
  `DeadlineExceeded`.
- `Info` is a pass-through: `resp.Properties["info"]` carries go-xkms's verbatim
  multi-line report, and the structured fields (`Manufacturer`, `MaxNvramSize`,
  `FipsMode`, `Capabilities`, NV index list) come from `FixedProperties`. A
  `FixedProperties` failure is soft — logged as a warning, structured fields left
  empty, text fallback still returned. **Dashboards must consume the structured
  fields, not parse the text blob.**
- **`mapTPMError` classifies by substring, not by type.** An error that already
  carries a gRPC status keeps it. For the rest it matches
  `"not found" | "does not exist" | "no such"` → `NotFound`,
  `"already exists" | "duplicate"` → `AlreadyExists`,
  `"invalid" | "required" | "must be" | "cannot be"` → `InvalidArgument`,
  `"permission" | "denied" | "unauthorized" | "forbidden" | "authorization"` →
  `PermissionDenied`, `"TPM" | "tpm" | "handle"` → `FailedPrecondition`,
  else `Internal`. This is fragile: an upstream error-string change silently
  reclassifies a status code. Treat the mapping as advisory, not contractual,
  and do not build client control flow on the distinction between
  `FailedPrecondition` and `Internal`.

## 7. QUIC handler — `TPM2Handler`

Category opcode `OpTPM2Category = 0x99`; the **first payload byte is the
sub-opcode** and the remainder is the operation payload. Dispatch is a
`map[byte]TPM2HandlerFunc` built in `NewTPM2Handler` — map-based, not a switch.

```go
const (
        SubOpTPM2Info          byte = 0x01
        SubOpTPM2Provision     byte = 0x02
        SubOpTPM2Clear         byte = 0x03
        SubOpTPM2GetEK         byte = 0x04
        SubOpTPM2CreateEK      byte = 0x05
        SubOpTPM2DeleteEK      byte = 0x06
        SubOpTPM2GetEKCert     byte = 0x07
        SubOpTPM2ImportEKCert  byte = 0x08
        SubOpTPM2GetSRK        byte = 0x09
        SubOpTPM2CreateSRK     byte = 0x0A
        SubOpTPM2DeleteSRK     byte = 0x0B
        SubOpTPM2GetIAK        byte = 0x0C
        SubOpTPM2CreateIAK     byte = 0x0D
        SubOpTPM2DeleteIAK     byte = 0x0E
        SubOpTPM2Quote         byte = 0x0F
        SubOpTPM2VerifyQuote   byte = 0x10
        SubOpTPM2ReadPCRs      byte = 0x11
        SubOpTPM2ExtendPCR     byte = 0x12
        SubOpTPM2EventLog      byte = 0x13
        SubOpTPM2Random        byte = 0x14
        SubOpTPM2Seal          byte = 0x15
        SubOpTPM2Unseal        byte = 0x16
        SubOpTPM2Capabilities  byte = 0x17
        SubOpTPM2NVRead        byte = 0x18
        SubOpTPM2NVWrite       byte = 0x19
        SubOpTPM2NVDelete      byte = 0x1A
        SubOpTPM2NVList        byte = 0x1B
        SubOpTPM2IDevIDCSR     byte = 0x1C
        SubOpTPM2LDevIDCSR     byte = 0x1D
        SubOpTPM2PlatformAttrs byte = 0x1E
        SubOpTPM2GetIDevID     byte = 0x1F
        SubOpTPM2MakeCred      byte = 0x20
        SubOpTPM2ActivateCred  byte = 0x21
        SubOpTPM2Certify       byte = 0x22
)
```

Fail-closed ordering in `HandleMessage`: nil request → `StatusInvalidRequest`;
**nil TPM → `StatusUnavailable`**; empty payload → `StatusInvalidRequest`;
unknown sub-opcode → `StatusNotImplemented`. The handler then takes the
`pkg/api/tpmlock` lock, shared with gRPC and MCP, and runs the operation.

`SubOpTPM2LDevIDCSR` is **intercepted before the handler map** by
`QUICServiceHandler.handleTPM2Category` and routed to the IDevID service,
because LDevID issuance is CA-backed. That keeps QUIC semantics equal to
gRPC/Unix/embedded.

Sentinel errors: `ErrTPM2ServiceNotAvailable`, `ErrTPM2MissingSubOpcode`,
`ErrTPM2MissingData`, `ErrTPM2MissingCN`, `ErrTPM2MissingCertificate`,
`ErrTPM2MissingCredentialBlob`, `ErrTPM2MissingEncryptedSecret`,
`ErrTPM2InvalidNumBytes` (maximum 1024). A PCR index outside 0–23 on `ExtendPCR`
is `tpmpcr.ErrInvalidIndex`.
Typed errors: `ErrTPM2EncodingFailed`, `ErrTPM2DecodingFailed`,
`ErrTPM2OperationFailed`, `ErrTPM2UnknownSubOpcode`.

Secret-bearing QUIC request fields are tagged `secret:"true"` in the codec
struct tags — for example `TPM2ProvisionRequest.OwnerPassword` and
`TPM2ClearRequest.OwnerPassword`. Preserve that tag on any new field carrying a
password.

## 8. SDK — `sdk/go/services/tpm`

```go
type Client struct{ /* grpc platformv1.TPMServiceClient */ }
func NewClient(conn transport.Adapter) (*Client, error)   // common.ErrNilConnection when nil
func NewClientFromGRPC(grpcClient platformv1.TPMServiceClient) *Client
```

Two parallel method families:

- **Proto family** — `Info`, `Provision`, `Clear`, `CreateEK`, `GetEK`,
  `GetEKCertificate`, `ImportEKCertificate`, `DeleteEK`, `CreateSRK`, `GetSRK`,
  `DeleteSRK`, `CreateAK`, `GetAK`, `DeleteAK`, `Seal`, `Unseal`, `Quote`,
  `VerifyQuote`, `GetEventLog`, `GetPCRs`, `DefineNVRAM`, `WriteNVRAM`,
  `ReadNVRAM`, `UndefineNVRAM`, `GetRandom`, `Certify`. Takes and returns
  `platformv1.*`.
- **Domain family (`*Domain`)** — `InfoDomain`, `ProvisionDomain`,
  `ClearDomain`, `CreateEKDomain`, `GetEKDomain`, `GetEKCertificateDomain`,
  `DeleteEKDomain`, `CreateSRKDomain`, `GetSRKDomain`, `DeleteSRKDomain`,
  `SealDomain`, `UnsealDomain`, `GetEventLogDomain`, `GetPCRsDomain`,
  `DefineNVRAMDomain`, `WriteNVRAMDomain`, `ReadNVRAMDomain`,
  `UndefineNVRAMDomain`, `GetRandomDomain`. Takes and returns SDK-local types.

**The domain family is incomplete.** There is no `QuoteDomain`,
`VerifyQuoteDomain`, `CreateAKDomain`, `GetAKDomain`, `DeleteAKDomain`,
`ImportEKCertificateDomain` or `CertifyDomain`. A caller needing those uses the
proto family.

`Client` has no method for five `TPMService` RPCs: `GetCapabilities`,
`GetPlatformAttributes`, `ExtendPCR`, `MakeCredential` and
`ActivateCredential`. Call them on the generated `platformv1.TPMServiceClient`.

Domain types: `KeyAlgorithm` (`UNSPECIFIED`, `RSA-2048`, `RSA-3072`, `RSA-4096`,
`ECDSA-P256`, `ECDSA-P384`, `ECDSA-P521`), `PCRBank` (`sha1`, `sha256`,
`sha384`, `sha512`, `sm3_256`), `TPMVersion`, `DeviceKeyAlgorithm`, `Status`,
`KeyAttributes`, `Manufacturer`, `Capability`, `NVIndex`, `InfoResponse`,
`ProvisionRequest/Response`, `ClearResponse`, `CreateKeyResponse`,
`KeyInfoResponse`, `DeleteKeyResponse`, `EKCertificateResponse`,
`SealRequest/Response`, `UnsealRequest/Response`, `EventLogResponse`,
`PCRValue`, `NVRAMDefineResponse`, `NVRAMWriteResponse`, `NVRAMReadResponse`,
`NVRAMUndefineResponse`, `QuoteResponse`, `VerifyQuoteResponse`,
`DeviceKeyInfo`, `DeviceKeyCertificateInfo`, `DeviceIdentityCertificate`,
`CSRTemplate`, `DeviceAttributes`.

Converters: `ParseKeyAlgorithm` (returns `(KeyAlgorithm, bool)`), `ParsePCRBank`,
`ParseDeviceKeyAlgorithm`, `KeyAlgorithmToProto`, `KeyAlgorithmFromProto`,
`PCRBankToProto`, `PCRBankFromProto`, `TPMVersionToProto`,
`TPMVersionFromProto`, `DeviceKeyAlgorithmToProto`,
`DeviceKeyAlgorithmFromProto`, `StatusFromProto`, and the `*ToProto` and
`*FromProto` converters of the request and response types.

SDK errors — all carry a `Cause`, all in `sdk/go/services/tpm/errors.go`:
`ErrInfoFailed`, `ErrProvisionFailed`, `ErrClearFailed`, `ErrCreateEKFailed`,
`ErrGetEKFailed`, `ErrGetEKCertFailed`, `ErrImportEKCertFailed`,
`ErrDeleteEKFailed`, `ErrCreateSRKFailed`, `ErrGetSRKFailed`,
`ErrDeleteSRKFailed`, `ErrCreateAKFailed`, `ErrGetAKFailed`, `ErrDeleteAKFailed`,
`ErrSealFailed`, `ErrUnsealFailed`, `ErrQuoteFailed`, `ErrVerifyQuoteFailed`,
`ErrGetEventLogFailed`, `ErrGetPCRsFailed`, `ErrDefineNVRAMFailed`,
`ErrWriteNVRAMFailed`, `ErrReadNVRAMFailed`, `ErrUndefineNVRAMFailed`,
`ErrGetRandomFailed`, `ErrCertifyFailed`. The four NVRAM errors also carry `Index`.

## 9. CLI errors — `pkg/cli/commands/tpm/errors.go`

Device identity: `ErrInvalidAlgorithm`, `ErrIDevIDNotFound`, `ErrIAKNotFound`,
`ErrIDevIDAlreadyExists`, `ErrIAKAlreadyExists`, `ErrGenerateIDevIDFailed`,
`ErrGenerateIAKFailed`, `ErrDeleteIDevIDFailed`, `ErrDeleteIAKFailed`,
`ErrGetIDevIDInfoFailed`, `ErrGetIAKInfoFailed`, `ErrCreateIDevIDCSRFailed`,
`ErrCreateIAKCSRFailed`, `ErrInstallIDevIDCertificateFailed`,
`ErrInstallIAKCertificateFailed`, `ErrGetIDevIDCertificateFailed`,
`ErrGetIAKCertificateFailed`, `ErrIDevIDCertificateNotFound`,
`ErrIAKCertificateNotFound`, `ErrIdentityKeyDeleteRefused`,
`ErrStatusCertificatePEM`.
LDevID (`ldevid_errors.go`): `ErrCreateLDevIDFailed`, `ErrInvalidTPMHandle`.
Device: `ErrFlushFailed`, `ErrGetDeviceAttributesFailed`.
Service: `ErrTPMInfoFailed`, `ErrTPMProvisionFailed`, `ErrTPMClearFailed`,
`ErrDaemonConnectionRequired`.
Keys: `ErrEKCreateFailed`, `ErrEKNotFound`, `ErrEKCertificateNotFound`,
`ErrEKDeleteFailed`, `ErrInvalidKeyAlgorithm`, `ErrSRKCreateFailed`,
`ErrSRKNotFound`, `ErrSRKDeleteFailed`, `ErrCertifyFailed`,
`ErrInvalidCertifyNonce`.
Data: `ErrSealFailed`, `ErrUnsealFailed`, `ErrEventLogFailed`,
`ErrNVRAMDefineFailed`, `ErrNVRAMWriteFailed`, `ErrNVRAMReadFailed`,
`ErrNVRAMDeleteFailed` (the four NVRAM errors carry `Index`).

**`ErrDaemonConnectionRequired{Operation: …}` is the marker for an unimplemented
verb.** Its message is `daemon connection required: operation '<op>' not yet
supported`, and it is returned unconditionally — before any connection is
attempted — by `tpm install`, `tpm destroy`, `tpm policy`, `tpm extend`,
`tpm enroll` and `tpm xkms`. See [cli.md](cli.md) §6.

## 10. Configuration

The type is `xkms.TPMConfig`, bound to the top-level YAML key `tpm:`
(`App.TPMConfig`, tag `yaml:"tpm"`). Defaults come from
`xkms.DefaultTPMConfig`; this repo overrides only what the config file sets.
Precedence follows the platform rule: **flag > environment > config file >
built-in default**.

Keys as shipped in `configs/platform/templates/single-node/default.yaml`:

| Key | Value in the template | Meaning |
|---|---|---|
| `tpm.device` | `/dev/tpmrm0` | Device path, `auto`, or a `*.sock` swtpm socket |
| `tpm.simulator` | `false` | In-process simulator; wins over `device` |
| `tpm.encrypt-sessions` | `false` | Parameter encryption on the CPU↔TPM bus |
| `tpm.entropy` | `false` | **Not read.** `App.Random` stays `rand.Reader` |
| `tpm.hash` | `SHA-256` | Default hash algorithm |
| `tpm.ek.handle` | `0x81010001` | EK persistent handle |
| `tpm.ek.rsa.size` | `2048` | **Not read.** The key that sets the EK RSA size is `tpm.ek.rsa.keysize` |
| `tpm.ssrk.handle` | `0x81000001` | **Shared SRK** persistent handle |
| `tpm.ssrk.platform-policy` | `false` | **Not read.** Only `ek`, `iak`, `idevid` and `platform-srk` have this key |
| `tpm.ssrk.hierarchy-auth` | (ignored; set from `TPMA_PERMANENT`, §4 item 5) | Storage (owner) hierarchy auth |
| `tpm.iak.handle` | `0x81010002` | IAK persistent handle |
| `tpm.iak.signature-algorithm` | `SHA256-RSA` | IAK signing algorithm |
| `tpm.idevid.handle` | `0x81020000` | IDevID persistent handle |
| `tpm.idevid.cert-handle` | `0x01C90000` | NV index for the IDevID certificate. **Ignored** — cleared at bring-up so the certificate store is used instead (§4 item 9). `tpm.iak.cert-handle` is cleared the same way |
| `tpm.idevid.model`, `.serial` | per node | TCG device identity fields |
| `tpm.platform-pcr` | `23` | The PCR the platform extends with its golden measurement |
| `tpm.platform-pcr-bank` | `sha256` | Bank for that PCR |
| `tpm.golden-pcrs` | `[7, 9]` | PCRs composed into the golden measurement |
| `tpm.platform-srk.srk-handle` | `0x81000002` | **PlatformSRK** — a different key from the SSRK |
| `tpm.platform-srk.srk-auth` | `kms://…?ensure=true&len=32&enc=raw` | Secret reference, resolved before the TPM opens |
| `tpm.platform-srk.platform-policy` | `true` | PlatformSRK is bound to the platform PCR policy |

Corresponding Go field names on `xkms.TPMConfig` as used here: `Device`,
`UseSimulator`, `UseEntropy`, `EK`, `SSRK`, `IAK`, `IDevID`, `PlatformSRK`,
`PlatformPCR`, `PlatformPCRBank`, `GoldenPCRs`.

**`golden-pcrs` must not contain PCR 10.** The shipped config says so in place:
PCR 10 is IMA and changes on every boot, so including it makes every post-reboot
unseal fail.

## 11. Test strategy

| Layer | Location | Covers |
|---|---|---|
| Unit | `pkg/cli/commands/tpm/*_test.go` | Every verb through the `TPMBaseCommandInterface` / `BaseCommandInterface` seams with a fake client |
| Unit | `pkg/api/tpmnv/nv_test.go` | NV command construction and attribute parsing |
| Unit | `pkg/api/quic/tpm_handlers_test.go`, `tpm_credential_test.go` | Sub-opcode dispatch, MakeCredential/ActivateCredential |
| Unit | `pkg/webservice/v1/rest/tpm/router_test.go` | Route registration |
| Unit | `pkg/api/daemon/tpm_attrs_simulator_test.go` | Capabilities, platform attributes, PCR extend and MakeCredential/ActivateCredential through the gRPC service and the MCP provider, on an in-memory TPM 2.0 simulator: an extend changes the PCR, a refused one leaves it alone, and a credential made for another key's name does not activate |
| Unit | `sdk/go/services/tpm/converters_info_test.go` | Proto ⇄ domain conversion, with `fakeTPMClient` |
| Integration | `test/integration/tpm/` | **The six-transport parity suite** |

**The parity mechanism is `TPMCommands`.**
`test/integration/tpm/commands.go` (build tag `integration`) declares a
`TPMCommands` interface — `Name`, `Setup`, `Teardown`, `Info`, `Provision`,
`Clear`, `EKCreate`, `EKInfo`, `EKCertificate`, `EKDelete`, `SRKCreate`,
`SRKInfo`, `SRKDelete`, `Seal`, `Unseal`, `EventLog` — implemented six times:
`NewCLIAdapter`, `NewRESTAdapter`, `NewGRPCAdapter`, `NewQUICAdapter`,
`NewMCPAdapter`, `NewUnixAdapter`. `TestTPMMultiProtocol` runs one suite against
all six. Run it with `make integration-test-tpm`.

The six adapters share the daemon's one TPM, so the suite runs in two phases.
`ReadOnly` runs first for every adapter against the TPM the daemon provisioned:
`Info`, `EKInfo` at `0x81010001`, `EKCertificate`, `SRKInfo` at the SSRK handle
`0x81000001`, seal/unseal and the event log. `Lifecycle` then runs per adapter:
`Clear` with the empty lockout auth, `EKCreate` and `SRKCreate`, `Clear` again
before each further SRK create (the daemon creates its configured SSRK at the
one handle), and `Clear` then `Provision`. On the cleared TPM a `Provision`
presenting an owner password is refused with `TPM_RC_BAD_AUTH`, and one with the
empty auth succeeds. The suite never sends a wrong lockout auth: one refusal
puts the lockout hierarchy into lockout and every later `Clear` fails with
`TPM_RC_LOCKOUT`.

**Seams for fault injection:** `SetTPM2Service(nil)` on the gRPC service or the
QUIC handler exercises every unavailable path; `TPMBaseCommandInterface` and
`BaseCommandInterface` in `pkg/cli/commands/tpm` substitute the SDK client;
`ResolveTPMTarget` takes a config value, so every target error is reachable from
a temp directory with a regular file at the configured path.

## 12. Observability

- `App.OpenTPM` logs `"TPM target resolved"` with `target` and `device`. **This
  is the first line to read when attestation looks wrong** — it says whether the
  node is hardware-rooted.
- `App.InitTPM` logs the platform PCR configuration (`golden_pcrs`,
  `platform_pcr`, `platform_pcr_bank`), PCR values before and after
  `CreatePlatformPolicy`, the SRK auth policy read back from the TPM, the
  platform policy digest and the PCR digest hash. That trail is what makes a
  seal/unseal mismatch diagnosable.
- Destructive recovery is logged at Info/Warn with an explicit statement of
  which escalation step ran (`FactoryResetWithClear`, PPI `ForceClear`, reboot).
- **Never log sealed data, unsealed data, PINs or hierarchy auth values.**
  `App.DebugSecretsFlag` gates the go-xkms debug path and must stay off outside
  development.
- There is no TPM-specific metric or audit record emitted by this repository.
  Operations are visible only through logs and through
  `platformctl tpm status`.

## 13. Known limits

1. **`platformctl tpm enroll` shows flags it does not register.** Its help
   examples use `--acme-server`, `--cn`, `--ip` and `--force`; none are bound.
   The verb returns `ErrDaemonConnectionRequired` regardless.
2. **`platformctl tpm destroy`, `install` and `xkms` do the same.** Their help
   shows `--confirm` and `--lockout-password` (`destroy`), `--so-pin`
   (`install`), and `--parent`, `--parent-password`, `--parent-policy`,
   `--password`, `--ca`, `--tls`, `--hmac` and `--policy` (`xkms`); none are
   registered. These three, `policy` and `extend` all return
   `ErrDaemonConnectionRequired`.
3. **AK and IAK are the same key under two names.** gRPC and REST call it `ak`
   (`CreateAK`, `/api/v1/tpm/ak`); QUIC and MCP call it IAK
   (`SubOpTPM2CreateIAK`, `platform_tpm_iak_create`).

The daemon REST listener's TPM routes are a thin protojson front for
`TPMService`. Each `TPMHandlers` route decodes the RPC's request message (body,
then query and path parameters through `decodeProtoParams`, the decoder the
compute routes share in `pkg/api/rest/protorest.go`), calls the RPC on the same
`TPMGRPCService` gRPC serves, and writes the response message; it holds no TPM
logic. A field the message does not have is `400`, never ignored
([api.md](api.md) §1). The LDevID CSR is not a `TPMHandlers` route;
`POST /tpm/activate-credential` is, calling `TPMService.ActivateCredential`
under `tpm:write`.

---

## Configuration reference

The `tpm:` configuration section and its flags.

### Configuration Overview

TPM configuration is specified in the platform configuration file (YAML format). The shipped block is
`configs/platform/templates/single-node/default.yaml` (`tpm:`). There are no global TPM flags or
environment variables; the `platformctl tpm` commands take the per-command flags listed below.

### Configuration File

#### Basic TPM Configuration

The `device` and `simulator` keys express the TPM target explicitly and are
resolved by a single platform-wide resolver (`vtpm.ResolveTPMTarget`):

| Configuration | Target | Failure mode |
|---------------|--------|--------------|
| `device: /dev/tpmrm0` (or `/dev/tpm0`) | Real hardware TPM character device | `ErrHardwareTPMUnavailable` if the device is absent — never silently downgrades to a software TPM |
| `device: /path/to/swtpm.sock` (any path ending in `.sock`) | swtpm software TPM over a Unix socket; any other path is treated as a hardware device | `ErrSwtpmSocketUnavailable` if the socket is absent — never silently opens a hardware device |
| `device: auto` (or empty) | Runtime detection: swtpm socket, then `/dev/tpmrm0`, then `/dev/tpm0` | `ErrNoTPMDetected` when nothing is found |
| `simulator: true` | In-process TPM simulator (development only) | Takes precedence over `device` |

```yaml
tpm:
  # TPM target: /dev/tpmrm0 (hardware), /path/to/swtpm.sock (swtpm), or auto (detect)
  device: /dev/tpmrm0

  # Use the in-process TPM simulator (development only; takes precedence over device)
  simulator: false

  # Encrypt TPM command sessions
  encrypt-sessions: false

  # Default hash algorithm
  hash: SHA-256
```

#### Key Handle Configuration

Each key type is configured in its own nested section:

```yaml
tpm:
  # Endorsement Key (EK) - manufacturer-certified identity key
  ek:
    handle: 0x81010001
    rsa:
      keysize: 2048

  # Shared Storage Root Key (SSRK) - protects storage hierarchy
  ssrk:
    handle: 0x81000001
    rsa:
      keysize: 2048

  # Initial Attestation Key (IAK) - for remote attestation
  iak:
    handle: 0x81010002
    hash: SHA-256
    signature-algorithm: SHA256-RSA
    rsa:
      keysize: 2048

  # Initial Device ID (IDevID) - device identity certificate
  idevid:
    handle: 0x81020000
    cert-handle: 0x01C90000   # ignored - see "Certificate handles"
    model: control-plane
    serial: tp-cp-01
    hash: SHA-256
    signature-algorithm: SHA256-RSA
    rsa:
      keysize: 2048
```

##### Certificate handles

**`ek.cert-handle`** is the NV index the EK certificate is read from. Set it to
the index the TPM manufacturer wrote the certificate to: `0x01C00002` for an
RSA 2048 EK, `0x01C0000A` for an ECC P256 EK (the Low Range of the TCG EK
Credential Profile 2.7 §2.2.2.4). go-xkms reads the configured index first,
then those two, then the platform certificate store; for an RSA EK it then tries
to download the certificate from the manufacturer's service. Left unset (`0`), the EK certificate is looked up only in the
platform certificate store and NV is never read, so a manufacturer certificate
in NV is not found.

When platformd imports an EK certificate with `ek.cert-handle` set, it reads
`TPM_PT_NV_INDEX_MAX` and `TPM_PT_NV_BUFFER_MAX` from the TPM (TPM 2.0 Part 2
§6.13). A certificate no larger than both goes to NV at `0x01C00002`; a larger
one goes to the platform certificate store, which the read falls back to. The
write limit counts because go-xkms writes the certificate in one
`TPM2_NV_Write` (1024 bytes on the reference simulator). A failed NV write is a startup error
(`EKCertNVWriteError`); it is never moved to the store. With `ek.cert-handle`
unset, the certificate goes to the store.

**`iak.cert-handle` and `idevid.cert-handle` are ignored.** Both are
cleared at startup (`applyCertHandleNVInterim`, `pkg/app/tpm_cert_nv.go`), and the IAK and IDevID certificates are kept in the platform
certificate store instead of TPM NVRAM. A warning naming the ignored handle is
logged at boot.

go-xkms authorizes the identity NV write on the owner hierarchy with an empty
password. A TPM whose owner authorization platformd has set refuses that write
with `TPM_RC_BAD_AUTH`, so the handles are cleared before the certificate is
stored (item 9 of [engineering.md](engineering.md) section 4). Setting either
field has no effect:

- A verifier must **not** assume an identity certificate is in NVRAM because a
  handle is configured.
- The certificate store has no `TPM_PT_NV_INDEX_MAX` limit, so a certificate
  too large for an NV index can be stored.

#### PCR Configuration

```yaml
tpm:
  # Platform PCR for measurements
  platform-pcr: 23

  # PCR bank to use
  platform-pcr-bank: sha256

  # PCRs combined into the golden measurement extended into platform-pcr
  golden-pcrs: [7, 9]
```

#### Platform SRK Configuration

```yaml
tpm:
  # Platform storage root key for application keys
  platform-srk:
    srk-handle: 0x81000002
    # SRK authorization, generated and kept in the platform KMS
    srk-auth: "kms://tpm/platform-srk/srk-auth?ensure=true&len=32&enc=raw"
    platform-policy: true       # Bind to platform PCR state
```

### Full Configuration Example

```yaml
# Platform TPM configuration
tpm:
  # Device configuration
  device: /dev/tpmrm0
  simulator: false
  encrypt-sessions: false
  hash: SHA-256

  # Endorsement Key (EK) - manufacturer-certified identity key
  ek:
    handle: 0x81010001
    rsa:
      keysize: 2048

  # Shared Storage Root Key (SSRK) - protects storage hierarchy
  ssrk:
    handle: 0x81000001
    rsa:
      keysize: 2048

  # Initial Attestation Key (IAK) - for remote attestation
  iak:
    handle: 0x81010002
    hash: SHA-256
    signature-algorithm: SHA256-RSA
    rsa:
      keysize: 2048

  # Initial Device ID (IDevID) - device identity certificate
  idevid:
    handle: 0x81020000
    cert-handle: 0x01C90000   # ignored - see "Certificate handles"
    model: control-plane
    serial: tp-cp-01
    hash: SHA-256
    signature-algorithm: SHA256-RSA
    rsa:
      keysize: 2048

  # PCR configuration
  platform-pcr: 23
  platform-pcr-bank: sha256
  golden-pcrs: [7, 9]

  # Platform storage root key for application keys
  platform-srk:
    srk-handle: 0x81000002
    srk-auth: "kms://tpm/platform-srk/srk-auth?ensure=true&len=32&enc=raw"
    platform-policy: true
```

### Key Reference

Every key the `tpm:` section reads (`xkmssdk.TPMConfig`, re-exported from
go-xkms `pkg/tpm2`). A key not in this list is ignored without a warning.

| Key | Type | Notes |
|-----|------|-------|
| `device` | string | See "Basic TPM Configuration" |
| `simulator` | bool | In-process simulator; wins over `device` |
| `encrypt-sessions` | bool | Encrypt TPM command sessions |
| `hash` | string | Default hash algorithm, e.g. `SHA-256` |
| `lockout-auth` | string | Lockout hierarchy authorization |
| `identity-provisioning` | string | go-xkms setting; no shipped template sets it |
| `file-integrity` | list of strings | go-xkms setting; the first-boot, boot-command and VPN-agent TPM openers clear it |
| `golden-pcrs` | list of ints | PCRs combined into the golden measurement that is extended into `platform-pcr` |
| `platform-pcr` | int | PCR extended with platform measurements |
| `platform-pcr-bank` | string | PCR bank of `platform-pcr`, e.g. `sha256` |
| `command-address`, `platform-address`, `device-string` | string | go-xkms transport settings; no shipped template sets them |
| `ek.*`, `ssrk.*`, `iak.*`, `idevid.*` | object | Common keys: `handle`, `cn`, `debug`, `password`, `algorithm`, `rsa.keysize`, `ecc.curve` |
| `ek.cert-handle`, `ek.hierarchy-auth`, `ek.platform-policy` | uint32 / string / bool | EK only |
| `ssrk.hierarchy-auth` | string | Owner hierarchy authorization (SSRK only) |
| `iak.cert-handle`, `iak.hash`, `iak.signature-algorithm`, `iak.platform-policy` | | IAK only; `cert-handle` is ignored (below) |
| `idevid.cert-handle`, `idevid.hash`, `idevid.signature-algorithm`, `idevid.platform-policy`, `idevid.manufacturer`, `idevid.model`, `idevid.serial`, `idevid.version`, `idevid.pad` | | IDevID only; `cert-handle` is ignored (below) |
| `platform-srk.srk-handle`, `platform-srk.srk-auth`, `platform-srk.platform-policy`, `platform-srk.cn` | | Platform SRK |

The RSA key size key is `rsa.keysize`, not `rsa.size`, and `ek` and `ssrk` have
no `hash` or (for `ssrk`) `platform-policy` key. `entropy` is not read either:
setting it does not make the TPM the entropy source.

### PCR Reference

#### PCR Index Assignments

| PCR | Measured By | Contents |
|-----|-------------|----------|
| 0 | Firmware | Core UEFI code |
| 1 | Firmware | UEFI configuration |
| 2 | Firmware | Option ROM code |
| 3 | Firmware | Option ROM configuration |
| 4 | Firmware | MBR/Boot loader |
| 5 | Firmware | GPT/Partition table |
| 6 | Firmware | Resume from S4/S5 |
| 7 | Firmware | Secure Boot state |
| 8 | GRUB | Kernel command line |
| 9 | GRUB/Kernel | Kernel and initrd |
| 10 | IMA | Runtime file measurements |
| 11 | systemd-stub | UKI components |
| 12 | systemd-stub | Kernel parameters |
| 13 | systemd-stub | System extensions |
| 14 | shim | MOK certificates |
| 15 | systemd | Root FS encryption key |

#### Recommended PCR Policies

| Use Case | PCRs | Description |
|----------|------|-------------|
| Boot Integrity | 0, 1, 2, 3, 7 | Firmware and Secure Boot |
| Kernel Integrity | 7, 8, 9 | Secure Boot + Kernel |
| UKI Integrity | 7, 11 | Unified Kernel Image |
| Full Integrity | 0-3, 7-9, 11 | Complete boot chain |

### Handle Allocation

#### Default Handles

| Handle | Key Type | Description |
|--------|----------|-------------|
| 0x81010001 | EK | Endorsement Key (RSA) |
| 0x81010002 | AK/IAK | Attestation Key |
| 0x81000001 | SSRK | Shared Storage Root Key (`tpm.ssrk.handle`) |
| 0x81000002 | Platform SRK | Application key parent (`tpm.platform-srk.srk-handle`) |
| 0x81020000 | IDevID | Device Identity Key |
| 0x81010102 | LDevID | Default handle of a Local Device ID, a child of the Platform SRK |

### Software TPM Configuration

#### swtpm for Development

```yaml
tpm:
  # A socket path selects swtpm; simulator: true would take precedence
  simulator: false
  device: /tmp/swtpm/swtpm.sock   # must end in .sock to select swtpm
```

swtpm itself is started outside the platform; there is no `tpm.swtpm` key.
The platform connects to the swtpm **server** (command) socket.

#### Starting swtpm

```bash
# Create state directory
mkdir -p /tmp/swtpm

# Start swtpm
swtpm socket --tpm2 \
  --tpmstate dir=/tmp/swtpm \
  --server type=unixio,path=/tmp/swtpm/swtpm.sock \
  --ctrl type=unixio,path=/tmp/swtpm/swtpm.sock.ctrl \
  --flags startup-clear,not-need-init
```

#### QEMU Integration

A guest's vTPM uses its own swtpm instance, started with `--ctrl` only:

```bash
# swtpm for the guest (control channel only; QEMU passes the data channel)
swtpm socket --tpmstate dir=/tmp/vm-tpm --ctrl type=unixio,path=/tmp/vm-tpm/swtpm-sock --tpm2

# Start QEMU with vTPM
qemu-system-x86_64 \
  -chardev socket,id=chrtpm,path=/tmp/vm-tpm/swtpm-sock \
  -tpmdev emulator,id=tpm0,chardev=chrtpm \
  -device tpm-tis,tpmdev=tpm0 \
  ...
```

### Troubleshooting

#### Common Issues

| Issue | Cause | Solution |
|-------|-------|----------|
| The TPM is not found | No TPM device | Check /dev/tpmrm0 exists |
| Permission denied on the device | Insufficient permissions | Add user to tss group |
| The TPM is in lockout | Too many authorization failures | Wait for the lockout to end, or clear the TPM (erases all keys) |
| `IAK already exists` | The daemon creates an IAK at start-up | Read it with `platformctl tpm iak info` |

#### Verify TPM Access

```bash
# Check TPM device
ls -la /dev/tpmrm0

# Check TPM group membership
groups $(whoami)

# Add user to tss group
sudo usermod -aG tss $(whoami)
```

#### Clear the TPM

Clearing erases every key and sealed object in the TPM.

```bash
# Clear the TPM (requires the lockout authorization)
platformctl tpm clear --owner-password <lockout-password> --confirm

# Clear through the UEFI Physical Presence Interface (reboots)
platformctl tpm clear --force --confirm
```

### Security Recommendations

#### Production Configuration

```yaml
tpm:
  # Use hardware TPM
  device: /dev/tpmrm0
  simulator: false

  # Encrypt TPM command sessions
  encrypt-sessions: true

  # PCR configuration
  platform-pcr: 23
  platform-pcr-bank: sha256
  golden-pcrs: [7, 9]

  # Platform SRK with platform policy
  platform-srk:
    srk-handle: 0x81000002
    srk-auth: "kms://tpm/platform-srk/srk-auth?ensure=true&len=32&enc=raw"
    platform-policy: true
```

#### Key Storage

- Store EK and SRK as persistent keys
- Use PCR policies for sealed objects

#### Access Control

- Restrict /dev/tpmrm0 access via udev rules
- Use hierarchy passwords

### Provisioning

#### Provisioning Steps

1. **Check TPM Availability**
   ```bash
   platformctl tpm info
   ```

2. **Provision TPM with Platform Keys**
   ```bash
   platformctl tpm provision
   ```

3. **Verify Key Hierarchy**
   ```bash
   platformctl tpm ek info
   platformctl tpm srk info
   ```

### Standards and references

- [TCG TPM 2.0 Provisioning Guidance](https://trustedcomputinggroup.org/wp-content/uploads/TCG-TPM-v2.0-Provisioning-Guidance-Published-v1r1.pdf)
- [TPM 2.0 Keys for Device Identity and Attestation, version 1.1](https://www.trustedcomputinggroup.org/resources/documents/tpm-2-0-keys-for-device-identity-and-attestation)
- [TCG OID Registry, version 1.00](https://www.trustedcomputinggroup.org/resources/documents/tcg-oid-registry)
- [OPC UA Device Onboarding](https://reference.opcfoundation.org/Onboarding/v105/docs/5.1)
- [ACME Device Attestation Draft](https://datatracker.ietf.org/doc/html/draft-acme-device-attest-03)

---

## Sealing and PCR policies

Sealing and unsealing data to platform state.

This section describes the TPM sealing and unsealing capabilities for protecting
sensitive data bound to specific platform states.

### Sealing Overview

TPM sealing encrypts data such that it can only be decrypted when the TPM is in a
specific state, typically defined by PCR values. This binds secrets to boot integrity.

```
┌───────────────────────────────────────────────────────────────────┐
│                      Sealing/Unsealing Flow                       │
├───────────────────────────────────────────────────────────────────┤
│                                                                   │
│  SEAL OPERATION                                                   │
│  ┌────────────────────────────────────────────────────────────┐  │
│  │                                                             │  │
│  │   Secret Data          Current PCR State                    │  │
│  │   ┌─────────┐          ┌────────────────┐                   │  │
│  │   │ "pass"  │          │ PCR[7] = 0x... │                   │  │
│  │   └─────────┘          │ PCR[9] = 0x... │                   │  │
│  │        │               └───────┬────────┘                   │  │
│  │        │                       │                            │  │
│  │        ▼                       ▼                            │  │
│  │   ┌────┴──────────────────────┴────┐                        │  │
│  │   │          TPM Seal              │                        │  │
│  │   │   (Create keyed hash object)   │                        │  │
│  │   └──────────────┬─────────────────┘                        │  │
│  │                  │                                          │  │
│  │                  ▼                                          │  │
│  │   ┌──────────────┴─────────────────┐                        │  │
│  │   │   Sealed Blob (encrypted)      │                        │  │
│  │   │   • Public key                 │                        │  │
│  │   │   • Private key (wrapped)      │                        │  │
│  │   │   • Policy digest              │                        │  │
│  │   └──────────────┬─────────────────┘                        │  │
│  │                  │                                          │  │
│  │                  ▼                                          │  │
│  │        Kept in TPM keystore                                 │  │
│  │                                                             │  │
│  └────────────────────────────────────────────────────────────┘  │
│                                                                   │
│  UNSEAL OPERATION                                                 │
│  ┌────────────────────────────────────────────────────────────┐  │
│  │                                                             │  │
│  │   Sealed Blob          Current PCR State                    │  │
│  │   ┌─────────┐          ┌────────────────┐                   │  │
│  │   │ [enc]   │          │ PCR[7] = 0x... │                   │  │
│  │   └─────────┘          │ PCR[9] = 0x... │                   │  │
│  │        │               └───────┬────────┘                   │  │
│  │        │                       │                            │  │
│  │        ▼                       ▼                            │  │
│  │   ┌────┴───────────────────────┴───┐                        │  │
│  │   │         TPM Unseal             │                        │  │
│  │   │   (Policy session + auth)      │                        │  │
│  │   └───────────────┬────────────────┘                        │  │
│  │                   │                                         │  │
│  │        ┌──────────┴──────────┐                              │  │
│  │        │                     │                              │  │
│  │        ▼                     ▼                              │  │
│  │   PCR Match              PCR Mismatch                       │  │
│  │   ┌─────────┐            ┌─────────────┐                    │  │
│  │   │ "pass"  │            │ AUTH_FAIL   │                    │  │
│  │   └─────────┘            └─────────────┘                    │  │
│  │                                                             │  │
│  └────────────────────────────────────────────────────────────┘  │
│                                                                   │
└───────────────────────────────────────────────────────────────────┘
```

### Seal Operation

#### Command Line

`platformctl tpm seal` (`pkg/cli/commands/tpm/seal.go`) takes the secret in
`--data`; it reads no positional arguments and no stdin. It calls the daemon's
`TPMService.Seal` RPC.

```bash
# Seal with password auth only (no PCR binding: omit --pcrs)
platformctl tpm seal --cn my-secret --data "sensitive-data" --password "$PW"

# Seal to PCRs 7 and 9 of the sha256 bank
platformctl tpm seal --cn my-secret --data "sensitive-data" --pcrs 7,9
```

#### Seal Options

| Option            | Description                                    | Default      |
|-------------------|------------------------------------------------|--------------|
| `--cn`            | Common name of the sealed object (required)    | -            |
| `--data`          | Data to seal                                   | (empty)      |
| `--password`      | Sealed object password                         | (empty)      |
| `--parent`        | Parent key handle                              | 0x81000001   |
| `--parent-password`| Parent key authorization                      | (empty)      |
| `--pcrs`          | PCR indices to bind the sealed object to       | (none)       |
| `--pcr-bank`      | `sha1`, `sha256`, `sha384` or `sha512`         | sha256       |
| `--overwrite`     | Overwrite existing sealed object               | false        |

The daemon always seals under the SSRK (`buildSealOptions`,
`pkg/api/daemon/tpm_grpc_service.go`): it does not read `--parent`,
`--parent-password` or `--overwrite` from the request. Empty data is refused
with `InvalidArgument`.

#### gRPC Seal Request

```go
request := &platformv1.SealRequest{
    Data:       []byte("sensitive-data"),
    Cn:         "my-secret",
    Password:   "optional-key-password",
    PcrIndices: []uint32{7, 9},
    PcrBank:    platformv1.PCRBank_PCR_BANK_SHA256,
}

response, err := client.Seal(ctx, request)
// response.Status     - success and "sealed <key id>"
// response.SealedData - length-prefixed TPM2B_PUBLIC + TPM2B_PRIVATE
// response.PublicKey and response.PrivateKey are not set
```

### Unseal Operation

#### Command Line

```bash
# Unseal (requires the PCR state the object was sealed to)
platformctl tpm unseal --cn my-secret

# Unseal a password-protected object
platformctl tpm unseal --cn my-secret --password "$PW"
```

In the default table output the command prints the unsealed data as is, so it
can be redirected to a file; `-o json` and `-o yaml` wrap it with `success`
and `cn` (`pkg/cli/commands/tpm/unseal.go`).

#### Unseal Options

| Option            | Description                                    | Default      |
|-------------------|------------------------------------------------|--------------|
| `--cn`            | Common name of the sealed object (required)    | -            |
| `--password`      | Sealed object password                         | (empty)      |
| `--parent`        | Parent key handle                              | 0x81000001   |
| `--parent-password`| Parent key authorization                      | (empty)      |
| `--pcrs`          | PCR indices                                    | (none)       |
| `--pcr-bank`      | PCR bank                                       | sha256       |

The daemon looks the object up by CN and reads only `cn` and `password` from
the request; the PCR selection is the one recorded at seal time.

#### gRPC Unseal Request

```go
request := &platformv1.UnsealRequest{
    Cn:       "my-secret",
    Password: "optional-key-password",
}

response, err := client.Unseal(ctx, request)
// response.Data - Unsealed plaintext data (the daemon sets no Status)
```

### PCR Policies

`tpm seal` applies no default PCR policy: without `--pcrs` the object is
protected by its password alone. With `--pcrs` the object gets a PCR policy on
the chosen bank; when a `--password` is also set, the policy requires it too.

There is no `tpm.seal_policy` configuration key. The PCR lists the platform
does configure are:

| Key | Shipped value | Used for |
|-----|---------------|----------|
| `seal-pcrs` | `[0, 7, 9]` | LUKS key sealing by the installer and initrd |
| `tpm.golden-pcrs` | `[7, 9]` | The golden measurement extended into `tpm.platform-pcr` |

(Values from `configs/platform/templates/single-node/default.yaml`.)

### Data Protection Use Cases

#### LUKS Disk Encryption

The LUKS volume key is sealed to `seal-pcrs` by the installer and unsealed by
the initrd; that path does not use `platformctl tpm seal`. See
[LUKS](../luks/user.md) and [Installer](../installer/user.md).

#### Secret Management

```bash
# Seal database credentials
platformctl tpm seal --cn db-credentials --data "postgres://user:pass@localhost/db"

# Seal a generated encryption key
platformctl tpm seal --cn encryption-key --data "$(openssl rand -base64 32)"
```

#### TLS Private Key Protection

```bash
# Seal TLS private key
platformctl tpm seal --cn tls-private-key --data "$(cat server.key)"

# Unseal for use
platformctl tpm unseal --cn tls-private-key > /run/secrets/server.key
```

### Sealed Object Storage

The sealed object (TPM2B_PUBLIC and TPM2B_PRIVATE) is kept by the TPM keystore
under its CN, protected by the SSRK and, when set, the PCR policy. Unseal
finds it by CN alone.

### Compound Authorization

With both `--pcrs` and `--password`, the seal carries the password on the
object and on its PCR policy, so unseal needs the PCR state and the password
(`buildSealOptions`). There is no PCR-or-password recovery branch.

### Error Handling

| Error                    | Cause                          | Resolution             |
|--------------------------|--------------------------------|------------------------|
| TPM_RC_POLICY_FAIL       | PCR values changed             | Re-seal after update   |
| TPM_RC_AUTH_FAIL         | Wrong password                 | Correct password       |
| TPM_RC_HANDLE            | Parent key not found           | Check key provisioning |
| TPM_RC_LOCKOUT           | Too many auth failures         | Wait for lockout reset |

The daemon answers `Unavailable` when it has no TPM and `InvalidArgument` for
empty seal data or an empty unseal CN.

### Re-sealing After an Update

There is no `tpm reseal` command and no recovery-key flag. To move a secret to
a new PCR state, unseal it while the old state still holds, then seal it again
after the update. The daemon ignores `--overwrite`, so seal under a new CN if
the old object is still in the keystore:

```bash
platformctl tpm unseal --cn my-secret > /run/my-secret
# ... update, reboot ...
platformctl tpm seal --cn my-secret-v2 --data "$(cat /run/my-secret)" --pcrs 7,9
rm /run/my-secret
```

### Standards and references

- [Trusted Platform Module 2.0 Library, version 185, Part 3: Commands](https://www.trustedcomputinggroup.org/resources/documents/tpm-library-specification)
- [Disk Encryption with TPM](https://tpm2-software.github.io/2020/04/13/Disk-Encryption.html)
- [LUKS TPM2 Integration](https://github.com/salrashid123/tpm2/blob/master/luks/README.md)

---

## PCR assignments

PCR allocation and measurement sources, by platform.

This section is the reference for TPM Platform Configuration Registers (PCRs), including their allocation, measurement sources, and usage across different platforms.

### PCR Overview

Platform Configuration Registers are special TPM registers that store cryptographic measurements (hashes) of software and configuration data during the boot process. These measurements form a chain of trust that enables remote attestation and data sealing.

Key characteristics:
- PCRs can only be extended, not directly written
- Extension: `PCR[i] = Hash(PCR[i] || measurement)`
- PCRs 0-15 are reset only on platform reset; PCRs 16 and 23 can also be reset at
  runtime
- Multiple hash algorithms (banks) may be supported (SHA-1, SHA-256, SHA-384)

### Linux PCR Assignments

The following table documents PCR usage on Linux systems following the UAPI Group specification:

| PCR | Used By | From Location | Measured Objects | Log | Use Reported By |
|-----|---------|---------------|------------------|-----|-----------------|
| 0 | Firmware | UEFI Boot Component | Core system firmware executable code | UEFI TPM event log | n/a |
| 1 | Firmware | UEFI Boot Component | Core system firmware data/host platform configuration; typically contains serial and model numbers | UEFI TPM event log | n/a |
| 2 | Firmware | UEFI Boot Component | Extended or pluggable executable code; includes option ROMs on pluggable hardware | UEFI TPM event log | n/a |
| 3 | Firmware | UEFI Boot Component | Extended or pluggable firmware data; includes information about pluggable hardware | UEFI TPM event log | n/a |
| 4 | Firmware | UEFI Boot Component | Boot loader and additional drivers; binaries and extensions loaded by the boot loader | UEFI TPM event log | n/a |
| 5 | Firmware | UEFI Boot Component | GPT/Partition table | UEFI TPM event log | n/a |
| 7 | Firmware | UEFI Boot Component | SecureBoot state | UEFI TPM event log | n/a |
| 8 | grub | UEFI Boot Component | Commands and kernel command line | UEFI TPM event log | n/a |
| 9 | grub | UEFI Boot Component | All files read (including kernel image) | UEFI TPM event log | n/a |
| 9 | Linux Kernel | Kernel | All passed initrds (when the new LOAD_FILE2 initrd protocol is used) | UEFI TPM event log | n/a |
| 10 | IMA | Kernel | Protection of the IMA measurement log | IMA event log | n/a |
| 11 | systemd-stub | UEFI Stub | All components of unified kernel images (UKIs) | UEFI TPM event log | in EFI variable StubPcrKernelImage |
| 11 | systemd-pcrphase | Userspace | Boot phase strings, indicating various milestones of the boot process | Journal (for now) | n/a |
| 12 | systemd-stub | UEFI Stub | Kernel command line, system credentials and system configuration images | UEFI TPM event log | in EFI variable StubPcrKernelParameters |
| 13 | systemd-stub | UEFI Stub | All system extension images for the initrd | UEFI TPM event log | in EFI variable StubPcrInitRDSysExts |
| 14 | shim | UEFI Boot Component | "MOK" certificates and hashes | UEFI TPM event log | n/a |
| 15 | systemd-cryptsetup | Userspace | Root file system volume encryption key | Journal (for now) | n/a |
| 15 | systemd-pcrmachine | Userspace | Machine ID (/etc/machine-id) | Journal (for now) | n/a |
| 15 | systemd-pcrfs | Userspace | File system mount point, UUID, label, partition UUID label of root file system and /var/ | Journal (for now) | n/a |

### Microsoft Windows PCR Assignments

PCR usage on Windows systems differs from Linux:

| PCR | Contents |
|-----|----------|
| 0 | Core root-of-trust for measurement, EFI boot and run-time services, EFI drivers embedded in system ROM, ACPI static tables, embedded SMM code, and BIOS code |
| 1 | Platform and motherboard configuration and data. Handoff tables and EFI variables that affect system configuration |
| 2 | Option ROM code |
| 3 | Option ROM data and configuration |
| 4 | Master boot record (MBR) code or code from other boot devices |
| 5 | Master boot record (MBR) partition table. Various EFI variables and the GPT table |
| 6 | State transition and wake events |
| 7 | Computer manufacturer-specific |
| 8 | NTFS boot sector |
| 9 | NTFS boot block |
| 10 | Boot manager |
| 11 | BitLocker access control |

### Secure Boot vs Trusted Boot

Understanding the difference between these complementary security mechanisms:

**Trusted Boot (Measured Boot)**
- Uses cryptographic hashing to measure each step of the boot process
- Measurements are extended into PCRs
- Does not prevent execution of untrusted code
- Enables post-boot verification via remote attestation

**Secure Boot**
- Uses digital signatures to verify firmware and bootloaders
- Prevents execution of unsigned or improperly signed code
- Provides active protection during boot
- Typically configured alongside trusted boot

### PCR Policy Recommendations

#### Boot Integrity Verification

For verifying firmware and secure boot state:

| Use Case | Recommended PCRs | Description |
|----------|------------------|-------------|
| Firmware Only | 0, 1, 2, 3, 7 | Core firmware and Secure Boot |
| Boot Chain | 0-5, 7 | Complete firmware through bootloader |
| Kernel Integrity | 7, 8, 9 | Secure Boot + kernel + initrd |
| UKI Integrity | 7, 11 | Unified Kernel Image |
| Full Integrity | 0-3, 7-9, 11 | Complete boot chain verification |

### Reading PCR Values

#### Command Line

```bash
# Read all PCRs using tpm2-tools
tpm2_pcrread

# Read specific PCRs
tpm2_pcrread sha256:0,1,2,3,7
```

`platformctl tpm` has no PCR read command; read the platform TPM's PCRs
through the `TPMService.GetPCRs` RPC below. `platformctl vtpm pcr read` reads a
vTPM bundle's PCRs.

#### Programmatic Access

```go
// gRPC request to read PCRs
request := &platformv1.GetPCRsRequest{
    Indices: []uint32{0, 1, 2, 3, 7},
    Bank:    platformv1.PCRBank_PCR_BANK_SHA256,
}

response, err := client.GetPCRs(ctx, request)
for _, pcr := range response.PcrValues {
    fmt.Printf("PCR[%d]: %x\n", pcr.Index, pcr.Value)
}
```

### Event Log Verification

PCR values can be verified by replaying the TPM event log:

```
Event Log Location: /sys/kernel/security/tpm0/binary_bios_measurements

Verification Process:
1. Start with PCR initial value (all zeros)
2. For each event in the log:
   - Extract the digest
   - Extend: PCR[i] = Hash(PCR[i] || digest)
3. Compare computed PCR with actual TPM value
4. Values should match if log is complete and authentic
```

### Standards and references

- [Linux TPM PCR Registry (UAPI Group)](https://uapi-group.org/specifications/specs/linux_tpm_pcr_registry/)
- [Understanding UEFI Secure Boot Chain](https://laurie0131.gitbooks.io/understanding-uefi-secure-boot-chain/content/overview.html)
- [Measured Boot with TPM 2.0 in U-Boot](https://bootlin.com/blog/measured-boot-with-a-tpm-2-0-in-u-boot/)

---

## 14. Related

- [architecture.md](architecture.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md)
- [`docs/daemon/api.md`](../daemon/api.md) — transports, QUIC framing, the
  authorization picture
- [`docs/vtpm/engineering.md`](../vtpm/engineering.md) — the other consumer of
  `ResolveTPMTarget`
- [`docs/attestation/engineering.md`](../attestation/engineering.md)
