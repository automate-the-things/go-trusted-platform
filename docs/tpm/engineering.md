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
| `pkg/initrd` | `NewTPMDetector`, `DetectTPMType`, `initrd.SoftwareTPM` — the `auto` detection path |
| `pkg/api/daemon/tpm_grpc_service.go` | `TPMGRPCService` — the gRPC `TPMService` implementation |
| `pkg/api/daemon/idevid_grpc_service.go`, `idevid_ldevid.go` | `IDevIDService` — device identity |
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

   **The EK certificate is placed by size.** `provisionEKCertificate`
   (`pkg/app/tpm_ek_cert_placement.go`) reads `TPM_PT_NV_INDEX_MAX` and
   `TPM_PT_NV_BUFFER_MAX` through `TPM2_GetCapability` (TPM 2.0 Part 3 §30.2).
   With `ek.cert-handle` set, a certificate no larger than both goes to NV at
   `0x01C00002` (TCG EK Credential Profile v2.1 §2.2.1.4) through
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

## 14. Related

- [architecture.md](architecture.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md)
- [`docs/daemon/api.md`](../daemon/api.md) — transports, QUIC framing, the
  authorization picture
- [`docs/vtpm/engineering.md`](../vtpm/engineering.md) — the other consumer of
  `ResolveTPMTarget`
- [`docs/attestation/engineering.md`](../attestation/engineering.md)
