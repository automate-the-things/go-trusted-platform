# Firmware Trust — Engineering Contract

> **Status: NORMATIVE** · Scope: `pkg/uefi/`, `pkg/uefi/firmware/`, `pkg/secureboot/`, `pkg/uki/`, `pkg/authenticode/`, `pkg/modulesign/` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

---

## 1. Package layout

### `pkg/uefi` — UEFI data structures and both enrollment paths

| File | Holds |
|---|---|
| `types.go` | `EFITime`, `FirmwareVolumeHeader`, `FvBlockMapEntry`, `VariableStoreHeader`, `Variable`, `SignatureList`, `SignatureData`; the `Attr*` / `Fvb*` / `VarState*` constants; `SecureBootAttributes`; the sentinel error set |
| `guid.go` | `GUID`, `NewGUID`, `ParseGUID`, `MustParseGUID`, `GUIDFromBytes`, `GUIDSize`, and the well-known GUID table |
| `esl.go` | `EFI_SIGNATURE_LIST` encode/decode |
| `nvram.go` | Firmware-volume and variable-store parsing over an `OVMF_VARS.fd` file |
| `enrollment.go` | `SecureBootEnroller` — the **NVRAM-file** enrollment path, plus `EnrollmentStatus` and the `TRUSTED_PLATFORM` record |
| `efivars_enroll.go` | The **live-firmware** enrollment path, `EfivarsPath`, the Setup-Mode guards, `UKIVerifier` and `VerifySignedUKI`, `ErrEnrollWrite`, `ErrUKIVerify` |
| `efivars_status.go` | `SecureBootStatus`, `SignatureDatabase`, `ReadDBCertificates`, `ErrEfivarRead`, and the efivarfs read side |
| `errors.go` | `MessageError`, `SentinelCauseError`, `WrappedError` |

### `pkg/uefi/firmware` — raw runtime variable access

A **separate package** (`package firmware`) that talks to efivarfs at the
individual-variable level. `pkg/uefi` does the Secure Boot semantics;
`pkg/uefi/firmware` does "read me this variable".

### `pkg/secureboot` — key material

| File | Holds |
|---|---|
| `keychain.go` | `XKMSManager`, `XKMSConfig`, `BackendType`, key generation and export |
| `kms_signer.go` | `NewKMSSigner`, `NewKMSKeySigner`, `FetchKMSCertificate`, `KMSKeyID`, the certificate pin — KMS hash-signing over the platform client |
| `modulekey.go` | `GenerateModuleSigningKey`, `LoadModuleSigningKey`, `ModuleSigningKey` |
| `types.go` | `KeyType`, `KeyPaths`, `ResignMode*`, the sentinel error set |
| `ski.go`, `ski_fips.go` | The subject key identifier, one file per build mode |
| `errors.go` | `MessageError`, `SentinelCauseError`, `WrappedError`, and the typed module-key and KMS errors |

### `pkg/uki` — boot payload construction

`uki.go` (types and interfaces), `arch.go` (stub path and boot file name per
architecture), `sign_kernel.go` (`SignKernel`), `builder.go` (native Go PE patcher),
`builder_objcopy.go` (objcopy path), `parser.go`, `pe.go` (PE patcher and its
typed errors), `errors.go`.

### `pkg/authenticode` — PE/COFF signing

`authenticode.go` (the `Authenticode` interface and `Signer`), `pe.go` (PE
parsing, digest computation, PKCS#7 encode/decode, signature embedding),
`filesigner.go` (`NewCryptoSigner`, `NewFileSigner`, key and certificate
loading), `timestamp.go` (RFC 3161 timestamps), `errors.go`.

### `pkg/modulesign` — kernel module signing

`modulesign.go` (`SignModule`, `BuildModuleSignature`, `EnumerateModules`),
`cms.go` (detached CMS envelope), `compress.go` (gzip/zstd codecs),
`errors.go`.

---

## 2. Exported surface

### 2.1 `pkg/uefi` — GUIDs, ESLs, NVRAM

```go
type GUID struct { Data1 uint32; Data2, Data3 uint16; Data4 [8]byte }

const GUIDSize = 16

func NewGUID() GUID
func ParseGUID(s string) (GUID, error)
func MustParseGUID(s string) GUID
func GUIDFromBytes(b []byte) (GUID, error)
func (g GUID) String() string
func (g GUID) Bytes() []byte
func (g GUID) Equal(other GUID) bool
func (g GUID) IsZero() bool
```

Well-known GUIDs (package vars): `EFIGlobalVariable`, `EFIImageSecurityDatabase`,
`EFIX509Cert`, `EFIX509SHA256`, `EFISHA256`, `EFISHA384`, `EFISHA512`,
`EFIRSA2048`, `EFIPKCS7Cert`, `FFS2GUID`, `FFS3GUID`, `NVRAMVariableStoreGUID`,
`AuthenticatedVariableGUID`, `TrustedPlatformGUID`.

```go
func NewSignatureListFromCert(certDER []byte, ownerGUID GUID) *SignatureList
func NewSignatureListFromHash(hash []byte, hashType, ownerGUID GUID) *SignatureList
func ParseSignatureList(data []byte) (*SignatureList, int, error)
func ParseSignatureLists(data []byte) ([]*SignatureList, error)
func ConcatSignatureLists(lists ...*SignatureList) []byte

func (sl *SignatureList) AddSignature(data SignatureData) error
func (sl *SignatureList) Bytes() []byte
func (sl *SignatureList) SignatureCount() int
func (sl *SignatureList) IsX509() bool
func (sl *SignatureList) IsSHA256() bool
```

```go
func OpenNVRAM(path string) (*NVRAM, error)
func ParseNVRAM(data []byte, path string) (*NVRAM, error)

func (n *NVRAM) GetVariable(name string, guid GUID) (*Variable, error)
func (n *NVRAM) ListVariables() []*Variable
func (n *NVRAM) SetVariable(name string, guid GUID, attrs uint32, data []byte) error
func (n *NVRAM) DeleteVariable(name string, guid GUID) error
func (n *NVRAM) Save() error
func (n *NVRAM) SaveTo(path string) error
func (n *NVRAM) Bytes() ([]byte, error)
func (n *NVRAM) WriteTo(w io.Writer) (int64, error)
func (n *NVRAM) IsAuthenticatedStore() bool
func (n *NVRAM) Path() string
func (n *NVRAM) Size() int
```

### 2.2 `pkg/uefi` — NVRAM-file enrollment (OVMF / virtual)

```go
type SecureBootEnrollerConfig struct {
    NVRAMPath    string  // required
    KeysDir      string  // required; holds PK.crt, KEK.crt, DB.crt
    TemplatePath string  // optional; source for a missing NVRAM file
    OwnerGUID    *GUID   // optional; defaults to a fresh NewGUID()
}

func NewSecureBootEnroller(config *SecureBootEnrollerConfig, logger *logging.Logger) (*SecureBootEnroller, error)

func (e *SecureBootEnroller) EnrollKeys(ctx context.Context) error
func (e *SecureBootEnroller) GetEnrollmentStatus() (*EnrollmentStatus, error)
func (e *SecureBootEnroller) SetPlatformInfo(ctx context.Context, info *PlatformInfo) error
func (e *SecureBootEnroller) GetPlatformInfo() (*PlatformInfo, error)
func (e *SecureBootEnroller) EnrollKeysWithPlatformInfo(ctx context.Context, info *PlatformInfo) error

type EnrollmentStatus struct {
    SecureBootEnabled, SetupMode, HasPK, HasKEK, HasDB, HasDBX, KeysEnrolled bool
}
func (s *EnrollmentStatus) String() string

type PlatformInfo struct { Version, BuildDate, GitCommit string }
```

`pkg/qemu` has its **own** `SecureBootEnroller` for guest VMs
(`pkg/qemu/secureboot.go`) that delegates to this one's primitives and returns
`*uefi.EnrollmentStatus`. Same name, different package, different lifecycle —
do not confuse them.

### 2.3 `pkg/uefi` — live-firmware enrollment (bare metal)

```go
var EfivarsPath = "/sys/firmware/efi/efivars"   // package var, overridable in tests

func EfivarsAvailable() bool
func IsSetupMode() (bool, error)
func SecureBootEnabled() (bool, error)

func NewEFITime(t time.Time) EFITime
func (t EFITime) Bytes() []byte

func EnrollKeysToEfivars(ctx context.Context, pkCert, kekCert, dbCert *x509.Certificate, ts EFITime) error
func EnrollKeysToEfivarsDir(ctx context.Context, dir string, pkCert, kekCert, dbCert *x509.Certificate, ts EFITime) error

type UKIVerifier interface {
    VerifyFile(path string) error
    ExtractCertificateFile(path string) (*x509.Certificate, error)
}

func VerifySignedUKI(verifier UKIVerifier, ukiPath string, dbCert *x509.Certificate, logger *logging.Logger) error

func ReadSecureBootStatus() (*SecureBootStatus, error)
func ReadSecureBootStatusFromDir(dir string) (*SecureBootStatus, error)
func ReadDBCertificates() ([]*x509.Certificate, error)
func ReadDBCertificatesFromDir(dir string) ([]*x509.Certificate, error)

type SecureBootStatus struct {
    EfivarsAvailable, SetupMode, SecureBoot, UserMode bool
    PK, KEK, DB, DBX SignatureDatabase
}

type SignatureDatabase struct {
    Name         string
    Present      bool
    Certificates int
    Hashes       int
    Other        int
    Subjects     []string
}
```

`UKIVerifier` is a two-method interface: every `authenticode.Authenticode`
satisfies it, and accepting it keeps `pkg/uefi` free of any keystore or
SDK dependency.

### 2.4 `pkg/uefi/firmware` — raw runtime variables

```go
const EfiVarsPath = "/sys/firmware/efi/efivars"

func IsAvailable() bool
func ReadVariable(name string, guid uefi.GUID) ([]byte, uint32, error)
func WriteVariable(name string, guid uefi.GUID, attrs uint32, data []byte) error
func DeleteVariable(name string, guid uefi.GUID) error
func ListVariables() ([]VariableInfo, error)
func GetVariable(name string, guid uefi.GUID) (*uefi.Variable, error)
func SetVariable(v *uefi.Variable) error

type VariableInfo struct {
    Name       string
    GUID       uefi.GUID
    Attributes uint32
    Size       int
}

const TrustedPlatformVariableName = "TRUSTED_PLATFORM"
const TrustedPlatformAttributes = uefi.AttrNonVolatile | uefi.AttrBootserviceAccess | uefi.AttrRuntimeAccess
var  TrustedPlatformGUID uefi.GUID

func SetTrustedPlatform() error
func ClearTrustedPlatform() error
func GetTrustedPlatform() (bool, error)
func IsTrustedPlatform() bool
```

`ListVariables` takes the last 36 characters of each `{name}-{guid}` file as
the GUID, so short names such as `Boot0000` are listed; directories and
names without a valid GUID are skipped.

> **There are two different `TRUSTED_PLATFORM` variables.**
> `uefi.TrustedPlatformGUID` is `F47E4B3D-8C21-4A9F-B6E5-1D2C3E4F5A6B`;
> `firmware.TrustedPlatformGUID` is `F47DE8A7-8E5B-4F4A-A73C-6D8F2E1B9C54`.
> `SecureBootEnroller.SetPlatformInfo` writes a pipe-delimited
> `VERSION|BUILD_DATE|GIT_COMMIT` record under the first;
> `firmware.SetTrustedPlatform` writes the literal `true` under the second.
> A reader of one does not find the other.

`uefi.TrustedPlatformGUID` is also the owner GUID stamped into every enrolled
Secure Boot `EFI_SIGNATURE_LIST` (`secureBootKeyOwnerGUID`). The owner GUID is
informational — firmware acceptance depends on the certificate, not on it.

### 2.5 `pkg/secureboot`

```go
type KeyType string
const ( KeyTypePK KeyType = "PK"; KeyTypeKEK KeyType = "KEK"; KeyTypeDB KeyType = "DB" )

const ( ResignModeRemote = "remote"; ResignModeLocal = "local" )

type BackendType string
const (
    BackendFile     BackendType = "file"      // default
    BackendSoftware BackendType = "software"
    BackendPKCS11   BackendType = "pkcs11"
    BackendTPM2     BackendType = "tpm2"
    BackendAWSKMS   BackendType = "awskms"
    BackendAzureKV  BackendType = "azurekv"
    BackendGCPKMS   BackendType = "gcpkms"
    BackendVault    BackendType = "vault"
)
func (b BackendType) String() string
func (b BackendType) IsValid() bool

type XKMSConfig struct {
    KeysDir      string        // required
    Backend      BackendType   // default BackendFile
    CommonName   string
    Country      string
    Organization string
    KeySize      int           // default 2048; minimum 2048
    ValidYears   int           // default 10
    ExportKeys   bool          // forced false when ResignMode == ResignModeRemote
    ResignMode   string
}

func NewXKMSManager(config *XKMSConfig, logger *logging.Logger) (*XKMSManager, error)
func (km *XKMSManager) GenerateAll(ctx context.Context) error
func (km *XKMSManager) GeneratePlatformKey(ctx context.Context) error
func (km *XKMSManager) GenerateKeyExchangeKey(ctx context.Context) error
func (km *XKMSManager) GenerateDatabaseKey(ctx context.Context) error
func (km *XKMSManager) KeysExist() bool
func (km *XKMSManager) GetKeyPaths() KeyPaths
func (km *XKMSManager) GetSigner(ctx context.Context, keyType KeyType) (crypto.Signer, error)
func (km *XKMSManager) Close() error

type KeyPaths struct { PKCert, KEKCert, DBCert, PKKey, KEKKey, DBKey string }
```

```go
type KMSSignClient interface { Sign(ctx, *platformv1.SignRequest, ...grpc.CallOption) (*platformv1.SignResponse, error) }
type CertificateGetter interface { GetCertificate(ctx, *platformv1.GetCertificateRequest, ...grpc.CallOption) (*platformv1.GetCertificateResponse, error) }
type CABundleGetter interface { GetCABundle(ctx, *platformv1.GetCABundleRequest, ...grpc.CallOption) (*platformv1.GetCABundleResponse, error) }

func NewKMSSigner(ctx context.Context, kms KMSSignClient, ca CertificateGetter, keyURI, certURI string) (crypto.Signer, *x509.Certificate, error)
func NewKMSKeySigner(kms KMSSignClient, keyURI string, public crypto.PublicKey) (crypto.Signer, error)
func FetchKMSCertificate(ctx context.Context, ca CertificateGetter, ref string) (*x509.Certificate, error)
func KMSKeyID(ref string) string
```

`platform.Client.KMS()` satisfies the first interface and `.CA()` the other two, so the node
(IDevID mTLS) and an operator's build (its own client) use the same signer. The
certificate is fetched by `cert-uri`, or by the key id when `cert-uri` is empty.
A `cert-uri` of the form `kms://<ref>#sha256=<fingerprint>` pins the
certificate: one whose DER has another SHA-256 fingerprint is refused. The pin
is optional. `NewKMSKeySigner` is for a key that has no certificate yet: the
caller passes the public key. `Sign` sends the digest with `PreHashed` set, and
refuses RSA-PSS (`ErrKMSPSSUnsupported`).

```go
const (
    DefaultModuleKeyBits       = 4096
    MinModuleKeyBits           = 2048
    DefaultModuleKeyValidYears = 10
    DefaultModuleKeyCN         = "Trusted Platform Module Signing Key"
)

type ModuleSigningKeyConfig struct {
    Path         string // required
    KeyBits      int    // default DefaultModuleKeyBits; < MinModuleKeyBits rejected
    CommonName   string // default DefaultModuleKeyCN
    Organization string
    Country      string
    ValidYears   int    // default DefaultModuleKeyValidYears
    Force        bool   // default false
}

type ModuleSigningKey struct {
    Path        string
    Signer      crypto.Signer
    Certificate *x509.Certificate
}

func GenerateModuleSigningKey(ctx context.Context, cfg *ModuleSigningKeyConfig) (*ModuleSigningKey, error)
func LoadModuleSigningKey(path string) (*ModuleSigningKey, error)
```

### 2.6 `pkg/uki`

```go
type UKI struct {
    Kernel     io.Reader   // required
    Initramfs  io.Reader   // required
    Cmdline    string      // required
    OSRelease  string
    Stub       io.Reader   // nil -> the builder's default stub
    Microcode  io.Reader
    Splash     io.Reader
    DeviceTree io.Reader
    SBAT       string
}
func (u *UKI) Validate() error
func (u *UKI) Close() error
func FromFiles(kernelPath, initramfsPath, cmdline string) (*UKI, error)
func OpenKernel(path string) (io.ReadCloser, error)

type Section struct { Name string; Data []byte }

type UKIBuilder interface {
    Build(uki *UKI, output io.Writer) error
    BuildFile(uki *UKI, outputPath string) error
    AddSection(name string, data []byte) error
    SetArchitecture(arch string) error
}

type UKIParser interface {
    Parse(reader io.Reader) (*UKI, error)
    ParseFile(path string) (*UKI, error)
    ExtractSection(reader io.Reader, sectionName string) ([]byte, error)
    ListSections(reader io.Reader) ([]string, error)
}

func NewBuilder(logger *logging.Logger) UKIBuilder
func NewObjcopyBuilder(logger *logging.Logger) UKIBuilder
func NewParser(logger *logging.Logger) UKIParser

const DefaultStubPath = "/usr/lib/systemd/boot/efi/linuxx64.efi.stub"

type Architecture string
const ( ArchX86_64 = "x86_64"; ArchAArch64 = "aarch64"; ArchARM = "arm"; ArchRISCV64 = "riscv64" )

func StubPath(arch Architecture) (string, error)
func BootFileName(arch Architecture) (string, error)
func ParseArchitecture(name string) (Architecture, error) // "" -> x86_64; accepts amd64, arm64
func HostArchitecture() Architecture

type FileSigner interface { SignFile(inputPath, outputPath string) error }
func SignKernel(src, dst string, signer FileSigner) error
```

With no `Stub`, `NewBuilder` reads the systemd-stub of the architecture it runs
on; another architecture needs `Stub` set. The objcopy builder reads no
stub: the kernel is its base PE.

| Architecture | Stub (`StubPath`) | Boot file (`BootFileName`) |
|---|---|---|
| `x86_64` | `/usr/lib/systemd/boot/efi/linuxx64.efi.stub` | `BOOTX64.EFI` |
| `aarch64` | `/usr/lib/systemd/boot/efi/linuxaa64.efi.stub` | `BOOTAA64.EFI` |
| `arm` | `/usr/lib/systemd/boot/efi/linuxarm.efi.stub` | `BOOTARM.EFI` |
| `riscv64` | `/usr/lib/systemd/boot/efi/linuxriscv64.efi.stub` | `BOOTRISCV64.EFI` |

### 2.7 `pkg/authenticode`

```go
type Authenticode interface {
    Sign(input io.Reader, output io.Writer) error
    SignFile(inputPath, outputPath string) error // atomic replace; paths may be equal
    Verify(input io.Reader) error
    VerifyFile(path string) error
    ExtractCertificate(input io.Reader) (*x509.Certificate, error)
    ExtractCertificateFile(path string) (*x509.Certificate, error)
}

type SignerOptions struct {
    KeyStore      xkmssdk.KeyProvider   // required
    KeyAttributes *xkmssdk.KeyAttributes // required
    Certificate   *x509.Certificate      // required
    CertChain     []*x509.Certificate
    TimestampURL  string                 // RFC 3161 TSA; a failed stamp fails signing
    Logger        *logging.Logger        // required
}

func NewSigner(ctx context.Context, opts *SignerOptions) (Authenticode, error)
func NewVerifier(ctx context.Context, logger *logging.Logger) Authenticode // verify and extract only
func (s *Signer) Public() crypto.PublicKey
func SigningTime(input io.Reader) (time.Time, error)
```

**The constructor takes a context first.** `NewSigner` also does an eager
`opts.KeyStore.Signer(ctx, opts.KeyAttributes)` to prove the key is reachable
before any file is touched.

Every caller that holds a key rather than a key store goes through one of two
constructors on top of `NewSigner` — there is no other key-store shim:

```go
func NewCryptoSigner(ctx context.Context, signer crypto.Signer, cert *x509.Certificate, logger *logging.Logger) (Authenticode, error)
func NewFileSigner(ctx context.Context, keyPath, certPath string, logger *logging.Logger) (Authenticode, error)
func LoadSigningPair(keyPath, certPath string) (crypto.Signer, *x509.Certificate, error)
func LoadPrivateKeyPEM(path string) (crypto.PrivateKey, error)  // PKCS#1 or PKCS#8
func LoadCertificate(path string) (*x509.Certificate, error)    // PEM or DER
```

`NewCryptoSigner` takes any `crypto.Signer` — a file key, the installer's
resolved DB key, or a KMS-held key that only sees digests
(`secureboot.NewKMSSigner`) — and refuses a certificate that does not certify
it (`KeyCertMismatchError`). `NewFileSigner` is `LoadSigningPair` +
`NewCryptoSigner`. The installer, the ISO build's staging gate and bootloader
signing, the PXE harness and the secureboot integration suite all use these.

### 2.8 `pkg/modulesign`

```go
func SignModule(koPath string, signer crypto.Signer, cert *x509.Certificate) error
func BuildModuleSignature(moduleContent []byte, signer crypto.Signer, cert *x509.Certificate) ([]byte, error)
func EnumerateModules(rootfs, kver string) ([]string, error)
```

Signed layout: `original_module_bytes || cms_der || module_signature(12B) || magic(28B)`,
where `magic` is `"~Module signature appended~\n"` and the trailer carries
`id_type = PKEY_ID_PKCS7 (2)` and a big-endian `sig_len`. The CMS is **detached**
and carries **no embedded certificates** — the kernel matches the signer by
issuer + serial against its keyring.

---

## 3. Invariants

1. **Live enrollment writes `db` → `KEK` → `PK`, PK last.** `enrollKeysToDir`
   writes in that order; `runEnroll` reports `EnrollOrder: ["db","KEK","PK"]`.
   Writing PK is the step that arms enforcement, so any earlier failure leaves a
   bootable node. The NVRAM-file path sets all three in memory and saves the file
   once, so a failure there leaves the file as it was.
2. **Live enrollment requires Setup Mode.** `EnrollKeysToEfivarsDir` stats the
   directory (`ErrEfivarsUnavailable`) and reads `SetupMode`
   (`ErrNotSetupMode`) before writing anything. A stray call is a no-op, never a
   partial enrollment.
3. **`SetupMode` and `SecureBoot` are never written by enrollment.** They are
   firmware-derived. `GetEnrollmentStatus` mirrors the firmware rule — PK present
   means User Mode with Secure Boot active — and prefers a stored value only when
   one is actually present.
4. **`VerifySignedUKI` compares raw certificate bytes.** Not subject, not public
   key: `bytes.Equal(embedded.Raw, dbCert.Raw)`. Anything else and the firmware's
   `db` would not match what signed the image.
5. **`ResignModeRemote` forces `ExportKeys = false`.** Applied in
   `NewXKMSManager` before validation, so the export path cannot be re-enabled by
   ordering the config fields differently.
6. **`GenerateAll` is idempotent.** It returns early when `KeysExist()` — which
   checks that all three of `PK.crt`, `KEK.crt`, `DB.crt` are present in
   `KeysDir`. Note the consequence: with `ExportKeys: false` no certificate files
   are written, so `KeysExist()` is always false and `GenerateAll` regenerates
   every call. Per-key `generateKey` deletes any existing key of the same CN
   first, so this is a *replace*, not a duplicate.
   With `ExportKeys: true`, an incomplete set whose `KeysDir` already holds
   `PK.key`, `KEK.key` or `DB.key` is refused, so an existing private key is
   never overwritten. A generation that fails removes the files it exported.
7. **`GetSigner` never returns an exported key.** It always resolves through
   `xkmssdk.ServiceKey`, so in remote mode `Sign` round-trips only the digest.
8. **The module-signing key is never silently regenerated.**
   `GenerateModuleSigningKey` stats `cfg.Path` and returns `ErrModuleKeyExists`
   unless `Force` is set. A new key orphans every module signed with the old one.
9. **A UKI needs kernel, initramfs and cmdline.** `UKI.Validate` rejects any of
   the three missing. Everything else is optional.
10. **Section names are at most 8 characters** (PE/COFF limit), enforced by both
    builders' `AddSection`.
11. **UKI section order is fixed:** `.osrel`, `.cmdline`, `.ucode`, `.splash`,
    `.linux`, `.initrd`, `.dtb`, `.sbat`; custom sections follow. Data sections
    carry characteristics `0x40000040`
    (`IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ`) — deliberately **not**
    `IMAGE_SCN_ALIGN_1BYTES`, which is object-file-only and makes some UEFI PE
    loaders reject the image.
12. **The native builder's `BuildFile` fsyncs.** FAT32 on real SATA SSDs loses
    data without it. The objcopy builder does not. Both chmod the output to
    `0755` and remove it when the build fails.
13. **Module signing is atomic.** `atomicWrite` writes a temp file in the same
    directory, chmods to the original mode, and renames over the target; the temp
    file is removed on any failure.
14. **Compressed modules are signed over their decompressed bytes.** The kernel
    decompresses before verifying. `.ko.gz` and `.ko.zst` round-trip through the
    matching codec; `.ko.xz` is refused.
15. **The kernel-update rebuild never generates a DB key.** `resolveRebuildSigner`
    returns a typed error when neither the `file://` nor the remote branch
    resolves, and the caller aborts the swap.
16. **Concurrency:** none of these types are documented or built as
    concurrency-safe. `XKMSManager.initializeService` calls
    `xkmssdk.ServiceReset()` on a **process-global** XKMS service — constructing
    two managers in one process resets the first. Treat one manager per process,
    and do not enroll from two goroutines.

---

## 4. Error semantics

### `pkg/uefi`

| Error | Returned when |
|---|---|
| `ErrInvalidFormat` | Malformed ESL header or entry, a firmware-volume/variable-store header shorter than its fixed size, or a boolean efivar payload under 5 bytes |
| `ErrInvalidSignature` | Firmware-volume header signature is not `_FVH` |
| `ErrVariableNotFound` | `(*NVRAM).GetVariable` / `DeleteVariable` on a missing variable |
| `ErrInsufficientSpace` | Serialising the variable store overflows the firmware volume |
| `ErrNotSetupMode` | **Fail-closed.** Enrollment attempted while the firmware has an active PK |
| `ErrEfivarsUnavailable` | **Fail-closed.** efivarfs not mounted |
| `ErrEfivarRead{Var, Cause}` | An efivar could not be read or parsed; `Var` names it |
| `ErrEnrollWrite{Var, Cause}` | A Secure Boot variable write failed; `Var` is `db`, `KEK` or `PK` |
| `ErrUKIVerify{Cause}` | **Fail-closed.** The signed UKI failed Authenticode verification, or its embedded certificate is not the `db` certificate |
| `ErrInvalidGUID`, `ErrInvalidChecksum`, `ErrReadOnly` | **Declared and never returned** by any non-test code in `pkg/uefi`. Do not write a caller that branches on them |

`pkg/uefi/firmware` has its own sentinel set: `ErrNotAvailable` (efivarfs
absent), `ErrVariableNotFound`, `ErrPermissionDenied`, `ErrInvalidData`,
`ErrImmutable`, plus `ErrNotTrustedPlatform`. They are distinct values from
`pkg/uefi`'s despite two sharing a name — `errors.Is(err, uefi.ErrVariableNotFound)`
will not match `firmware.ErrVariableNotFound`.

`ErrEfivarRead`, `ErrEnrollWrite` and `ErrUKIVerify` all implement `Unwrap`.
`SentinelCauseError.Unwrap` returns `[]error{Sentinel, Cause}` so `errors.Is`
matches both.

**Missing signature-database files are not errors.** `readSignatureDatabaseFile`
returns a non-`Present` summary for `os.IsNotExist`; only malformed content
errors. That is how `secure-boot status` reports `dbx: absent` instead of failing.

### `pkg/secureboot`

Returned: `ErrConfigNil` (nil config), `ErrInvalidConfig` (empty `KeysDir`,
`KeyBits`/`KeySize` below the floor, unknown backend, empty module-key `Path`),
`ErrKeyGenFailed`, `ErrWriteFailed` (module-key bundle write).

Declared and **never returned** by non-test code: `ErrKeysNotFound`,
`ErrInvalidKeyType`. Note that `pkg/qemu` declares its own, distinct
`ErrKeysNotFound`, which *is* returned — do not cross-match them.

Typed: `ErrModuleKeyExists{Path}`, `ErrModuleKeyNotFound{Path, Err}`,
`ErrModuleKeyMalformed{Path, Reason}`, and for the KMS signer
`KMSKeyRefError{KeyURI}`, `KMSCertificateError{Ref, Err}`,
`KMSPublicKeyError{KeyID}`, `KMSSignError{KeyID, Err}`,
`UnsupportedHashError{Hash}`, `CertPinError{Ref, Want, Got}`,
`CertPinFormatError{CertURI}`, and the sentinel `ErrKMSPSSUnsupported`.

**`NewKMSSigner` fails closed**: a key URI that names no KMS key, a certificate
the CA cannot return or parse, a certificate that does not match its pin, an
RSA-PSS request, an empty signature and a hash the KMS cannot carry
are each a typed error — never a fall-back to a local key.

### `pkg/modulesign`

`ErrNilSigner`, `ErrNilCertificate`, `ErrUnsupportedCompressionCodec{Path, Codec, Dependency}`,
`ErrUnsupportedKeyType{KeyType}`, `ErrModuleRead{Path, Err}`,
`ErrModuleWrite{Path, Err}`, `ErrDecompress{Path, Codec, Err}`,
`ErrCompress{Path, Codec, Err}`, `ErrSign{Err}`, `ErrASN1Marshal{Stage, Err}`,
`ErrEnumerate{Path, Err}`. All the wrapping ones implement `Unwrap`.

### `pkg/uki`

`ErrInvalidPE`, `ErrNoHeaderSpace`, `ErrSectionNameTooLong`,
`UnsupportedArchitectureError{Arch}`, plus
`MessageError`, `WrappedError`, and `CommandOutputError` (an external-command
failure with captured output or a remediation hint — for example
"install systemd-efistub package" when the stub is missing).

### `pkg/authenticode`

`TimestampError{URL, Reason, Err}` — the TSA could not stamp the signature
(unreachable, refused, or its token did not verify); `Sign` writes nothing.
`KeyFileError` (with its `KeyFileStage`) and `CertFileError` — a key or
certificate file could not be loaded; `KeyCertMismatchError` — the certificate
does not certify the key; `ErrSignerCertificateNotFound{SerialNumber}` — the
signature names a certificate it does not carry.
Everything else is `MessageError` / `WrappedError`. Verification failures
surface as `"Authenticode digest mismatch"`, `"PE file is not signed"`, or a
wrapped `"cryptographic signature verification failed"` or
`"timestamp verification failed"`.

### CLI errors

`pkg/cli/commands/secureboot`: `ErrCertificateLoad{Role, Path, Cause}`,
`ErrUKINotFound{Path}`, `ErrEnforceIncomplete{Reason}`,
`ErrNotPEMCertificate{Path}`.

`pkg/cli/commands/authenticode`: `ErrDaemonConnectionRequired{Operation}`,
`ErrReadKeyFailed{Path, Reason}`, `ErrDecodeKeyFailed{Path}`,
`ErrParseKeyFailed{Reason}`, `ErrReadCertificateFailed{Path, Reason}`,
`ErrParseCertificateFailed{Reason}`, `ErrCreateSignerFailed{Reason}`,
`ErrSignFileFailed{Input, Reason}`, `ErrVerifyFileFailed{Input, Reason}`.

`pkg/provisioning/configdelivery` (the remote-signing path):
`ErrInvalidRequest{Reason}`, `ErrNonceRequired`, `ErrMissingProfileService`,
`ErrRemoteSignNotConfigured{Reason}`, `ErrSignerUnavailable`,
`ErrSignFailed{Cause}`, `ErrCertUnavailable{Cause}`.

### Paths that fail closed

- Live enrollment without efivarfs or without Setup Mode.
- Enforcement when the signed UKI does not verify against the `db` certificate.
- `enforce --commit` that completes without leaving a PK in firmware →
  `ErrEnforceIncomplete`.
- Kernel-update UKI rebuild with an unresolvable DB signer.
- `NewKMSSigner` with an empty key URI, an unavailable or malformed certificate,
  a failing or empty KMS signature, or an unsupported hash.
- `remoteDBKeyRefs` on the control plane: Secure Boot disabled, resign-mode not
  `remote`, empty DB key URI, or a key selector other than `db`.
- `GenerateModuleSigningKey` over an existing key without `--force`.

### Paths that warn and continue

Install-time only, and deliberate: an unsigned UKI still boots a machine that
is not enforcing, so a signing-material failure must not strand an otherwise
good install. `signUKI` and `enforceSecureBoot` warn-and-skip on unresolvable DB
material, missing efivarfs, firmware not in Setup Mode, and a failed verify gate.
Only an unexpected failure *after every guard* returns an error, and even that
is logged without aborting the install.

---

## 5. Configuration

### Installer config — `secure-boot:`

`installer.SecureBootConfig`, validated by `(*SecureBootConfig).Validate()`.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `secure-boot.enabled` | bool | `false` | Gates both UKI signing and enrollment |
| `secure-boot.enforce` | bool | `false` | Attempt the enforcement transition at install |
| `secure-boot.resign-mode` | string | `remote` | `remote` or `local`; empty defaults to `remote` |
| `secure-boot.pk` | key ref | — | Required when `enforce` is set |
| `secure-boot.kek` | key ref | — | Required when `enforce` is set |
| `secure-boot.db` | key ref | — | `db.key-uri` is **always required** when enabled |

Each key ref (`installer.SecureBootKeyRef`) inlines `common.KeyConfig` — which
supplies `cn` and `store` — plus:

| Field | Meaning |
|---|---|
| `key-uri` | `kms://<path>` or `file://<path>`. Any other scheme is rejected |
| `cert-uri` | Companion certificate reference, same scheme rule. A `kms://` reference may end in `#sha256=<fingerprint>`, which pins the certificate |

Validation rules, in order: `resign-mode` must be `remote` or `local`;
`db.key-uri` must be non-empty; when `enforce` is set, `pk.key-uri` and
`kek.key-uri` must also be non-empty; every non-empty URI must start with
`kms://` or `file://` (case-insensitive). Failures are
`ErrSecureBootConfig{Field, Reason}` naming the exact key.

**Backend selection is `store`, not the URI scheme.** The scheme only says
*where the reference resolves*; `store` (`tpm2`, `software`, …) is what the KMS
routes on.

### `XKMSConfig` defaults

`Backend` → `BackendFile`; `KeySize` → 2048 (minimum 2048, else
`ErrInvalidConfig`); `ValidYears` → 10; backend name `"secureboot"`; key CN
`"secureboot-<PK|KEK|DB>"`; certificate subject
`"<CommonName> - <Platform Key|Key Exchange Key|Database Key>"`. Only
`BackendFile` and `BackendSoftware` are constructible from config today — the
hardware and cloud backends return
`"backend <name> requires a pre-configured KeyStore instance"`.

### Environment variables

**None.** No `pkg/uefi`, `pkg/secureboot`, `pkg/uki`, `pkg/authenticode` or
`pkg/modulesign` behaviour is driven by an environment variable. The only env
vars in this area belong to the hardware integration tier (§7):
`TP_HW_TPM`, `TP_HW_TPM_DEVICE`, `TP_HW_EFIVARS`, and the FIPS-kernel fixture
variables `FIPS_KERNEL_IMAGE`, `FIPS_MODULES_TAR`, `FIPS_MODULE_SIGNING_KEY`.

### Filesystem defaults

| Constant | Value |
|---|---|
| `securebootcmd.DefaultKeysDir` | `/etc/trusted-platform/secure-boot` |
| `securebootcmd.DefaultUKIPath` | `/boot/efi/EFI/BOOT/BOOTX64.EFI` |
| `installer.DefaultESPUKIPath` | `/boot/efi/EFI/BOOT/BOOTX64.EFI` |
| `installer.DefaultModulesDir` | `/lib/modules` |
| `installer.DefaultBootDir` | `/boot` |
| `installer.DefaultKernelCmdlinePath` | `/etc/kernel/cmdline` |
| `uki.DefaultStubPath` | `/usr/lib/systemd/boot/efi/linuxx64.efi.stub` (the x86_64 stub; §2.6 lists the others) |
| `uefi.EfivarsPath` / `firmware.EfiVarsPath` | `/sys/firmware/efi/efivars` |
| `iso.SecureBootKeysISODirName` | `secure-boot-keys` |
| `iso.SecureBootKeysMediaDir` | `/media/cdrom/secure-boot-keys` |
| module-signing key default | `$HOME/.trusted-platform/secure-boot/module-signing-key.pem` |

`installer.ESPUKIPathFor` gives the ESP path for an architecture, with the boot
file name of §2.6; `DefaultESPUKIPath` is the x86_64 one.

Install-media probe order for pre-baked keys: `/media/cdrom`, `/media/usb`,
`/mnt/cdrom`. OVMF template probe order:
`/usr/share/OVMF/OVMF_VARS_4M.fd`, `/usr/share/OVMF/OVMF_VARS.fd`,
`/usr/share/edk2/ovmf/OVMF_VARS.fd`, `/usr/share/qemu/OVMF_VARS.fd`.

### File modes

`DB.key` / `PK.key` / `KEK.key` → `0600`. Certificates → `0644`. Module-signing
PEM bundle → `0600`, its parent directory `0700`. Built UKI → `0755`.

---

## 6. Persistence and compatibility

- **The OVMF variable store format is a property of the store, not of a
  variable.** `OVMF_VARS*.fd` uses the authenticated store
  (`gEfiAuthenticatedVariableGuid`), in which *every* variable carries the
  60-byte authenticated header — including variables with no
  `TIME_BASED_AUTHENTICATED_WRITE_ACCESS` attribute. `NVRAM.IsAuthenticatedStore`
  decides, and `serializeVariable` follows it. Emitting a 32-byte header into an
  authenticated store produces a file the EDK2 variable driver faults on.
- **efivarfs payload shape.** A variable file is
  `<uint32 attributes LE> || <data>`; efivarfs strips the attribute word and
  forwards the rest to `SetVariable`. For a time-based authenticated write the
  data is `EFI_VARIABLE_AUTHENTICATION_2 || EFI_SIGNATURE_LIST`, and in Setup
  Mode the descriptor's PKCS#7 `CertData` is **empty** — the firmware does not
  require the write to chain to an existing PK.
- **`ReadSecureBootStatusFromDir` tolerates both shapes.** A real efivarfs read
  returns bare ESL data; a fixture directory written by
  `EnrollKeysToEfivarsDir` still carries the auth descriptor.
  `skipAuthDescriptor` detects it structurally (EFI_TIME + WIN_CERTIFICATE with
  revision `0x0200`, type `0x0EF1`, and the PKCS#7 GUID) and skips it.
- **Existing efivarfs variables are immutable.** `writeAuthenticatedVarFile`
  clears `FS_IMMUTABLE_FL` via `FS_IOC_GETFLAGS`/`FS_IOC_SETFLAGS` and retries
  the write exactly once.
- **Unparseable certificates are reported, not dropped.**
  `readSignatureDatabaseFile` records `<unparseable X.509 certificate>` in
  `Subjects` — the firmware will honour an entry Go cannot parse, so hiding it
  would misreport the trust state.
- **The module-signing PEM bundle** is a PKCS#8 private key block followed by a
  certificate block, matching the kernel's own `certs/signing_key.pem`.
  `LoadModuleSigningKey` additionally accepts a PKCS#1 `RSA PRIVATE KEY` block
  for compatibility.
- **UKI rollback.** The kernel-update rebuild keeps the previous image as
  `<uki>.prev` and swaps by a single same-filesystem rename.

---

## 7. Test strategy

| Layer | Location | In `make test`? | Covers |
|---|---|---|---|
| Unit | `pkg/uefi/*_test.go` | **yes** | GUID round-trip, ESL encode/parse, NVRAM parse/serialise, enrollment into the store, efivars enrollment order and payload bytes, status parsing |
| Unit | `pkg/secureboot/*_test.go` | **yes** | Key generation, key paths, re-sign mode, KMS signer (fake KMS and CA clients), module-key generate/load/malformed |
| Unit | `pkg/authenticode/*_test.go` | **yes** | Sign/verify round-trip, certificate extraction, constructor validation, key and certificate files, in-place signing, timestamps |
| Unit | `pkg/modulesign/*_test.go` | **yes** | CMS envelope, trailer, compression codecs, guards, error paths |
| Unit | `pkg/uefi/firmware/*_test.go` | **no** — excluded | Raw variable read/write/delete/list and the `TRUSTED_PLATFORM` marker against a temp-dir efivarfs root with a fake `chattr`; never `/sys` or the host `chattr` |
| Unit | `pkg/uki/*_test.go` | **no** — excluded | PE patching, section ordering, parser, helpers |
| Unit | `pkg/cli/commands/secureboot/*_test.go` | **yes** | Verb wiring, flags, the guard pipeline with an injected `uefi.UKIVerifier` |
| Integration | `test/integration/secureboot/` | separate target | The whole chain against real external verifiers and real firmware |
| Integration (hardware) | `test/integration/secureboot/hardware/` | separate target | Opt-in, run **on the target node** |

**Two of this feature's packages are excluded from the default sweep.**
`TEST_EXCLUDE` in the `Makefile` names `pkg/uefi/firmware$` and `pkg/uki$`. Run
their tests directly, for example `go test ./pkg/uki/...`; a green `make test`
says nothing about them. Note that `pkg/uefi` itself is **not** excluded; only its `firmware`
subpackage is.

Integration entry points: `make integration-test-secureboot` and
`make integration-test-secureboot-hw`.

What the integration tier proves:

| Test | Proves |
|---|---|
| `TestOVMFSecureBootEnforcement` | Platform-generated PK/KEK/DB enrolled into a real OVMF store; a DB-signed EFI payload **boots**; unsigned and wrongly-signed payloads are refused by the firmware with `Access Denied` |
| `TestModuleSignOpenSSLInterop` | The detached CMS is valid to OpenSSL — an independent implementation — over the exact module bytes, with the correct trailer and magic |
| `TestFIPSKernelModuleSignatureEnforcement` | A real FIPS kernel rejects an unsigned module at `insmod` with `ENOKEY`, loads the build-signed module, and loads the same module re-signed by `pkg/modulesign` |

`pkg/modulesign`'s unit suite covers in memory what needs no external
verifier: the signer lookup by issuer and serial, and which check rejects a
tampered module or a corrupted signature.

**Seams for fault injection.** `uefi.EfivarsPath` is a package var;
`EnrollKeysToEfivarsDir` and `ReadSecureBootStatusFromDir` take an explicit
directory; `runEnroll`/`runEnforce` accept an injected `uefi.UKIVerifier`;
`secureboot.KMSSignClient` / `CertificateGetter` and
`installer.RemoteSignerResolver` are small interfaces; `installer.WithUKIBuilder`, `WithESPUKIPath`, `WithModulesDir`,
`WithBootDir` retarget the rebuild at a temp tree.

**Gating is skip-free.** With a hardware tier variable set but the precondition
missing, the test **fails** with a typed error rather than `t.Skip()`. The
hardware tier never writes an EFI variable — committing PK from CI could strand
the node; the write path is validated by an operator through the CLI dry-run and
commit workflow.

**The FIPS-kernel test consumes prebuilt artefacts** (the kernel takes hours to
build) and fails with a typed setup error when they are absent, which is why the
`secureboot` target is excluded from the `all` integration sweep.

---

## 8. Observability

Log prefixes are the fastest way to find the relevant lines:

| Prefix | Emitted by |
|---|---|
| `[SECUREBOOT]` | `pkg/uefi/efivars_enroll.go`, `pkg/installer` signing and enforcement |
| `[AUTHENTICODE]` | `pkg/authenticode` sign/verify/extract |
| `[UKI]` | `pkg/uki` builders |
| `[BUILD-UKI]` | `platformctl install uki` |
| `[ALPINE]` | Installer OS provisioning, including IMA setup |

Key events worth alerting on: `"Secure Boot keys enrolled"` with
`secure_boot_enabled` and `setup_mode`; `"signed UKI verified against db
certificate"`; and every `[SECUREBOOT]` warning, because each one means
enforcement was silently skipped.

`configdelivery` emits `"configdelivery: remote uki digest signed"` with
`profile_id`, `ek_serial`, `mac_address` and `key_uri` on success, and
`"configdelivery: sign ek binding verification failed"` on a rejected EK binding.

**Never log:** private key bytes, the contents of `DB.key` or the module-signing
bundle, or the raw digest/signature pair in a context that could be replayed.
The code logs sizes and subjects, not material — keep it that way.

No metric names are defined for this feature.

---

## Authenticode signing

The Authenticode signer in `pkg/authenticode`.

### Overview

The Authenticode package (`pkg/authenticode`) provides native Go implementation of Microsoft Authenticode signing for PE/COFF (Portable Executable) files. This is primarily used for signing EFI binaries to enable UEFI Secure Boot verification.

#### What is Authenticode?

Authenticode is Microsoft's code signing technology that embeds PKCS#7/CMS digital signatures directly into PE/COFF executables. For UEFI Secure Boot, the firmware verifies these signatures against enrolled keys before executing bootloaders, drivers, and other EFI applications.

#### PE/COFF Signing

PE/COFF (Portable Executable / Common Object File Format) is the executable format used by:

- Windows executables (.exe, .dll)
- UEFI applications (.efi)
- Unified Kernel Images (UKIs)
- UEFI drivers and bootloaders

The signing process:

1. Compute Authenticode digest (hash excluding signature area and checksum)
2. Build SPC_INDIRECT_DATA_CONTENT structure with PE digest
3. Create PKCS#7 SignedData with authenticated attributes
4. Sign the authenticated attributes digest
5. Embed WIN_CERTIFICATE structure in PE security directory

### Features

| Feature | Description |
|---------|-------------|
| Native Go Implementation | No external tool dependencies (sbsigntool, osslsigncode) |
| Hardware Key Support | TPM 2.0, PKCS#11 (HSM), and software keystores |
| RSA and ECDSA | Supports both signature algorithms |
| PKCS#7 SignedData | `sbverify` accepts the signatures (`test/integration/secureboot/ovmf_test.go`) |
| Certificate Chain | Embeds full certificate chain in signature |
| PE32/PE32+ Support | Both 32-bit and 64-bit PE formats |
| Signature Verification | Verify existing Authenticode signatures |
| Certificate Extraction | Extract signing certificate from signed binaries |
| RFC3161 Timestamps | Optional TSA countersignature, embedded and verified; a failed stamp fails signing |

### Architecture

```
+------------------+     +-------------------+     +------------------+
|   Application    |     |   Authenticode    |     |    Keystore      |
|   (platformd)    |---->|      Signer       |---->|   (Backend)      |
+------------------+     +-------------------+     +------------------+
                                |                         |
                                v                         v
                         +-------------+           +--------------+
                         |  PE Parser  |           |   TPM 2.0    |
                         +-------------+           +--------------+
                                |                         |
                                v                         v
                         +-------------+           +--------------+
                         | PKCS#7/ASN1 |           |  PKCS#11     |
                         |   Builder   |           |   (HSM)      |
                         +-------------+           +--------------+
                                |                         |
                                v                         v
                         +-------------+           +--------------+
                         |  Signed PE  |           |   PKCS#8     |
                         |   Output    |           |  (Software)  |
                         +-------------+           +--------------+
```

#### Signing Flow

```
Input PE File
     |
     v
+--------------------+
| 1. Parse PE/COFF   |  <- Extract headers, locate security directory
+--------------------+
     |
     v
+--------------------+
| 2. Compute         |  <- SHA-256 hash excluding checksum and
|    Authenticode    |     security directory sections
|    Digest          |
+--------------------+
     |
     v
+--------------------+
| 3. Build SPC       |  <- Create SpcIndirectDataContent with
|    Content         |     PE digest and algorithm OID
+--------------------+
     |
     v
+--------------------+
| 4. Build Auth      |  <- contentType, signingTime, messageDigest
|    Attributes      |
+--------------------+
     |
     v
+--------------------+
| 5. Sign with       |  <- TPM, HSM, or software key via keystore
|    Keystore        |
+--------------------+
     |
     v
+--------------------+
| 6. Build PKCS#7    |  <- SignedData with certs, signature, content
|    Structure       |
+--------------------+
     |
     v
+--------------------+
| 7. Embed in PE     |  <- WIN_CERTIFICATE in security directory
+--------------------+
     |
     v
Signed PE File
```

### API Reference

#### Interface

```go
// Authenticode provides PE/COFF (Windows Authenticode) signing functionality
type Authenticode interface {
    // Sign signs a PE/COFF file with Authenticode signature
    Sign(input io.Reader, output io.Writer) error

    // SignFile signs a PE/COFF file and writes the signed output. The output
    // is replaced atomically, so outputPath may equal inputPath.
    SignFile(inputPath, outputPath string) error

    // Verify verifies an Authenticode signature on a PE/COFF file
    Verify(input io.Reader) error

    // VerifyFile verifies an Authenticode signature on a file
    VerifyFile(path string) error

    // ExtractCertificate extracts the signing certificate from a signed PE/COFF file
    ExtractCertificate(input io.Reader) (*x509.Certificate, error)

    // ExtractCertificateFile extracts the signing certificate from a signed file
    ExtractCertificateFile(path string) (*x509.Certificate, error)
}
```

#### SignerOptions

```go
type SignerOptions struct {
    // KeyStore is the keystore backend (TPM, PKCS#11, or PKCS8)
    KeyStore xkmssdk.KeyProvider

    // KeyAttributes identifies which key to use for signing
    KeyAttributes *xkmssdk.KeyAttributes

    // Certificate is the code signing certificate
    Certificate *x509.Certificate

    // CertChain is the certificate chain (optional)
    CertChain []*x509.Certificate

    // TimestampURL is the RFC3161 timestamp server URL (optional)
    TimestampURL string

    // Logger for diagnostic output
    Logger *logging.Logger
}
```

`xkmssdk` is `github.com/jeremyhahn/go-quicbaas/sdk/go/xkms`.

A non-empty `TimestampURL` makes `Sign` request an RFC 3161 countersignature
over the signature from that time-stamp authority. The token must verify and
carry the request's nonce; it is embedded as an unauthenticated attribute, and
`Verify` checks every embedded timestamp. A TSA that cannot stamp returns a
`*TimestampError` and fails the signing.

#### Constructor

```go
func NewSigner(ctx context.Context, opts *SignerOptions) (Authenticode, error)
func NewFileSigner(ctx context.Context, keyPath, certPath string, logger *logging.Logger) (Authenticode, error)
func NewCryptoSigner(ctx context.Context, signer crypto.Signer, cert *x509.Certificate, logger *logging.Logger) (Authenticode, error)
func NewVerifier(ctx context.Context, logger *logging.Logger) Authenticode
```

`NewFileSigner` signs with a PEM key and certificate; `NewCryptoSigner` with
any `crypto.Signer`; `NewVerifier` returns a value that only verifies and
extracts. `NewSigner` returns an error if:
- KeyStore is nil
- KeyAttributes is nil
- Certificate is nil
- Logger is nil
- Key does not exist in keystore

#### Utility Functions

```go
// SigningTime extracts the signing time from a signed PE file
func SigningTime(input io.Reader) (time.Time, error)
```

### Usage Examples

#### Signing with a PEM Key File

```go
import (
    "github.com/jeremyhahn/go-trusted-platform/pkg/authenticode"
)

signer, err := authenticode.NewFileSigner(ctx, "DB.key", "DB.crt", logger)
if err != nil {
    log.Fatal(err)
}

// Sign an EFI binary
err = signer.SignFile("bootx64.efi", "bootx64-signed.efi")
if err != nil {
    log.Fatal(err)
}
```

#### Signing with a Keystore Key

```go
import (
    xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
    "github.com/jeremyhahn/go-trusted-platform/pkg/authenticode"
)

// keyStore is any xkmssdk.KeyProvider: a TPM 2.0, PKCS#11 or software
// backend built through the go-quicbaas SDK re-exports.
signer, err := authenticode.NewSigner(ctx, &authenticode.SignerOptions{
    KeyStore:      keyStore,
    KeyAttributes: &xkmssdk.KeyAttributes{CN: "secure-boot-db"},
    Certificate:   dbCert,
    CertChain:     []*x509.Certificate{intermediateCert, rootCert},
    Logger:        logger,
})
if err != nil {
    log.Fatal(err)
}

err = signer.SignFile("grubx64.efi", "grubx64-signed.efi")
```

#### Verifying Signatures

```go
// Verify a signed EFI binary
err := signer.VerifyFile("bootx64-signed.efi")
if err != nil {
    log.Printf("Signature verification failed: %v", err)
} else {
    log.Println("Signature verified successfully")
}

// Using io.Reader
file, _ := os.Open("signed.efi")
defer file.Close()

err = signer.Verify(file)
```

#### Extracting Certificates

```go
// Extract signing certificate from signed binary
cert, err := signer.ExtractCertificateFile("bootx64-signed.efi")
if err != nil {
    log.Fatal(err)
}

log.Printf("Signed by: %s", cert.Subject.CommonName)
log.Printf("Issuer: %s", cert.Issuer.CommonName)
log.Printf("Valid until: %s", cert.NotAfter)

// Get signing time
file, _ := os.Open("signed.efi")
sigTime, err := authenticode.SigningTime(file)
if err == nil {
    log.Printf("Signed at: %s", sigTime)
}
```

#### CLI Usage

```bash
# Sign an EFI binary
platformctl authenticode sign \
    --key /path/to/DB.key \
    --cert /path/to/DB.crt \
    --input bootx64.efi \
    --out bootx64-signed.efi

# Verify a signature (--cert is optional)
platformctl authenticode verify \
    --cert /path/to/DB.crt \
    --input bootx64-signed.efi
```

The CLI signs with a PEM key file only (`pkg/cli/commands/authenticode`); it
has no keystore or TPM option.

### Integration with TPM/HSM Key Stores

`NewSigner` signs through any `xkmssdk.KeyProvider`, the go-xkms keystore
surface re-exported by the go-quicbaas SDK, so a hardware-backed key never
leaves the hardware.

#### Supported Backends

| Backend | Type | Use Case |
|---------|------|----------|
| TPM 2.0 | Hardware | Server/workstation secure boot signing |
| PKCS#11 | Hardware | HSM-based enterprise signing |
| PKCS#8 | Software | Development and testing |

#### Key Management Flow

```
+-------------------+
| Generate Key Pair |  <- In TPM/HSM or import to software store
+-------------------+
         |
         v
+-------------------+
| Issue Certificate |  <- Platform CA issues code signing cert
+-------------------+
         |
         v
+-------------------+
| Configure Signer  |  <- KeyStore + KeyAttributes + Certificate
+-------------------+
         |
         v
+-------------------+
| Sign EFI Binaries |  <- Signing ops use hardware key
+-------------------+
```

#### Security Considerations

1. **TPM Keys**: Signing key never leaves TPM; only signature is returned
2. **HSM Keys**: Enterprise-grade hardware security for high-value keys
3. **Key Attestation**: TPM can provide attestation of key properties
4. **Audit Logging**: All signing operations can be logged for compliance

### Verification Compatibility

Signed binaries are compatible with standard verification tools:

```bash
# Verify with sbverify (sbsigntool)
sbverify --cert DB.crt bootx64-signed.efi

# UEFI firmware verification
# Happens automatically during Secure Boot
```

### Error Handling

Most errors are `*MessageError` and `*WrappedError` (`pkg/authenticode/errors.go`)
with the messages below; `NewSigner` returns the keystore ones. Timestamping
returns `*TimestampError`. Loading a key and certificate from files returns
`*KeyFileError`, `*CertFileError` or `*KeyCertMismatchError`:

```go
err := signer.SignFile(input, output)
if err != nil {
    switch {
    case strings.Contains(err.Error(), "keystore is required"):
        // Missing keystore configuration
    case strings.Contains(err.Error(), "failed to get signer"):
        // Key not found or access denied
    case strings.Contains(err.Error(), "failed to parse PE"):
        // Invalid PE file format
    case strings.Contains(err.Error(), "signature verification failed"):
        // Signature mismatch or corruption
    default:
        // Other error
    }
}
```

---

## Unified Kernel Images

The UKI builder and parser in `pkg/uki`.

### Overview

A Unified Kernel Image (UKI) is a single EFI PE/COFF executable that bundles all components needed to boot a Linux system:

- Linux kernel (vmlinuz)
- Initial ramdisk (initramfs)
- Kernel command line
- OS release information
- Optional CPU microcode, splash screen, and device tree

UKIs simplify secure boot by consolidating all boot components into a single signed file. This eliminates the need for separate signature verification of kernel, initramfs, and command line, reducing the attack surface and simplifying key management.

#### Benefits

| Benefit | Description |
|---------|-------------|
| **Single Signature** | One Authenticode signature protects all boot components |
| **Tamper Protection** | Command line is embedded and cannot be modified at boot |
| **Simplified Boot Chain** | Firmware loads one file instead of multiple components |
| **Distribution** | Single file to deploy, sign, and manage |

### Features

| Feature | Description |
|---------|-------------|
| Native PE/COFF manipulation | Pure Go section patcher (`NewBuilder`); `NewObjcopyBuilder` is an alternative that drives `objcopy` |
| Multi-architecture support | x86_64, aarch64, arm, riscv64 |
| Section management | Add standard and custom PE sections |
| EFI stub integration | The native builder uses systemd-stub as the base PE and puts the kernel in `.linux` |
| SBAT support | Secure Boot Advanced Targeting metadata |
| Parser included | Extract and inspect UKI components |
| Authenticode compatible | Sign with `pkg/authenticode` for Secure Boot |

### UKI Structure

A UKI is a PE/COFF executable containing multiple sections:

```
+---------------------------+
|      DOS Header (MZ)      |
+---------------------------+
|        PE Signature       |
+---------------------------+
|       COFF Header         |
+---------------------------+
|     Optional Header       |
+---------------------------+
|    Section Headers        |
+---------------------------+
|                           |
|   .osrel    (OS release)  |  Optional
|                           |
+---------------------------+
|                           |
|  .cmdline   (kernel args) |  Required
|                           |
+---------------------------+
|                           |
|   .ucode    (microcode)   |  Optional
|                           |
+---------------------------+
|                           |
|   .splash   (boot image)  |  Optional
|                           |
+---------------------------+
|                           |
|   .linux    (kernel)      |  Required           
|                           |
+---------------------------+
|                           |
|   .initrd   (initramfs)   |  Required
|                           |
+---------------------------+
|                           |
|    .dtb     (device tree) |  Optional (ARM)
|                           |
+---------------------------+
|                           |
|    .sbat    (SBAT data)   |  Optional
|                           |
+---------------------------+
```

#### Section Reference

| Section | Required | Description |
|---------|----------|-------------|
| `.linux` | Yes | Linux kernel image (vmlinuz) |
| `.initrd` | Yes | Initial ramdisk (initramfs/initrd) |
| `.cmdline` | Yes | Kernel command line arguments |
| `.osrel` | No | OS release information (from /etc/os-release) |
| `.ucode` | No | CPU microcode (intel-ucode.img or amd-ucode.img) |
| `.splash` | No | Boot splash screen image |
| `.dtb` | No | Device tree blob (ARM/RISC-V systems) |
| `.sbat` | No | UEFI Secure Boot Advanced Targeting metadata |

### Building UKIs

#### Using the Builder API

```go
import (
    "log/slog"
    "os"

    "github.com/jeremyhahn/go-trusted-platform/pkg/uki"
    "github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// Create logger
logger := logging.NewLogger(slog.LevelInfo, os.Stdout)

// Create UKI builder
builder := uki.NewBuilder(logger)

// Create UKI from file paths
ukiConfig, err := uki.FromFiles(
    "/boot/vmlinuz-linux",
    "/boot/initramfs-linux.img",
    "root=/dev/sda2 ro quiet",
)
if err != nil {
    return err
}
defer ukiConfig.Close()

// Optional: Add OS release info
ukiConfig.OSRelease = `NAME="Trusted Platform"
VERSION="1.0"
ID=trusted-platform`

// Build UKI to file
err = builder.BuildFile(ukiConfig, "/boot/efi/EFI/Linux/linux.efi")
```

#### Using io.Reader Interface

```go
// Create UKI with io.Reader interfaces for more flexibility
ukiConfig := &uki.UKI{
    Kernel:    kernelReader,
    Initramfs: initrdReader,
    Cmdline:   "root=UUID=xxx ro quiet splash",
    OSRelease: osReleaseContent,
}

// Validate configuration
if err := ukiConfig.Validate(); err != nil {
    return fmt.Errorf("invalid UKI config: %w", err)
}

// Build to io.Writer
err = builder.Build(ukiConfig, outputWriter)
```

#### Adding Optional Components

```go
// Add CPU microcode
microcodeFile, _ := os.Open("/boot/intel-ucode.img")
defer microcodeFile.Close()
ukiConfig.Microcode = microcodeFile

// Add splash screen
splashFile, _ := os.Open("/usr/share/plymouth/splash.bmp")
defer splashFile.Close()
ukiConfig.Splash = splashFile

// Add SBAT metadata
ukiConfig.SBAT = `sbat,1,SBAT Version,sbat,1,https://example.com/sbat
trusted-platform,1,Trusted Platform,linux.efi,1,https://example.com`

// Add device tree (ARM systems)
dtbFile, _ := os.Open("/boot/dtbs/broadcom/bcm2711-rpi-4-b.dtb")
defer dtbFile.Close()
ukiConfig.DeviceTree = dtbFile
```

#### Adding Custom Sections

```go
// Add custom sections before building
err = builder.AddSection(".vendor", []byte("Custom vendor data"))
if err != nil {
    return err
}

// Section names are limited to 8 characters (PE/COFF limitation)
err = builder.AddSection(".config", configData)
```

### Parsing Existing UKIs

#### Parse UKI File

```go
// Create parser
parser := uki.NewParser(logger)

// Parse UKI from file
ukiConfig, err := parser.ParseFile("/boot/efi/EFI/Linux/linux.efi")
if err != nil {
    return err
}

// Access extracted components
fmt.Printf("Cmdline: %s\n", ukiConfig.Cmdline)
fmt.Printf("OS Release: %s\n", ukiConfig.OSRelease)

// Read kernel data
kernelData, _ := io.ReadAll(ukiConfig.Kernel)
fmt.Printf("Kernel size: %d bytes\n", len(kernelData))
```

#### List Sections

```go
// List all sections in a UKI
file, _ := os.Open("/boot/efi/EFI/Linux/linux.efi")
defer file.Close()

sections, err := parser.ListSections(file)
if err != nil {
    return err
}

for _, name := range sections {
    fmt.Printf("Section: %s\n", name)
}
```

#### Extract Specific Section

```go
// Extract a specific section by name
file, _ := os.Open("/boot/efi/EFI/Linux/linux.efi")
defer file.Close()

cmdlineData, err := parser.ExtractSection(file, ".cmdline")
if err != nil {
    return err
}

fmt.Printf("Cmdline: %s\n", string(cmdlineData))
```

### Multi-Architecture Support

The UKI package supports multiple CPU architectures:

| Architecture | Constant | EFI Stub Location |
|--------------|----------|-------------------|
| x86_64 | `uki.ArchX86_64` | `/usr/lib/systemd/boot/efi/linuxx64.efi.stub` |
| AArch64 | `uki.ArchAArch64` | `/usr/lib/systemd/boot/efi/linuxaa64.efi.stub` |
| ARM | `uki.ArchARM` | `/usr/lib/systemd/boot/efi/linuxarm.efi.stub` |
| RISC-V 64 | `uki.ArchRISCV64` | `/usr/lib/systemd/boot/efi/linuxriscv64.efi.stub` |

#### Setting Architecture

```go
builder := uki.NewBuilder(logger)

// Set target architecture (defaults to the host architecture)
err := builder.SetArchitecture("aarch64")
if err != nil {
    return fmt.Errorf("unsupported architecture: %w", err)
}
```

`NewBuilder` picks the stub for the host architecture (`HostArchitecture`,
`StubPath`). `SetArchitecture` checks the name and records it, but the stub
path is not changed; to build for another architecture, pass that
architecture's stub in `UKI.Stub` (its path is `uki.StubPath(arch)`).

#### Using Custom EFI Stub

```go
// Override the default stub
stubFile, _ := os.Open("/path/to/custom.efi.stub")
defer stubFile.Close()

ukiConfig := &uki.UKI{
    Kernel:    kernelReader,
    Initramfs: initrdReader,
    Cmdline:   "root=/dev/sda2 ro",
    Stub:      stubFile, // Custom stub
}
```

Note: When `Stub` is nil, the builder reads the systemd-stub from the builder's
stub path (see the table above); a missing file fails with a hint to install
`systemd-efistub`. The stub is the base PE and the kernel is placed in `.linux`.
The objcopy builder uses the kernel as the base PE and ignores `Stub`.

### Integration with Authenticode Signing

UKIs must be signed with Authenticode for Secure Boot. Use the `pkg/authenticode` package:

```go
import (
    "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
    "github.com/jeremyhahn/go-trusted-platform/pkg/authenticode"
)

// Build unsigned UKI
err = builder.BuildFile(ukiConfig, "/tmp/linux-unsigned.efi")
if err != nil {
    return err
}

// Create Authenticode signer
signer, err := authenticode.NewSigner(ctx, &authenticode.SignerOptions{
    KeyStore:      keyBackend,
    KeyAttributes: &xkms.KeyAttributes{CN: "secure-boot-db"},
    Certificate:   dbCert,
    Logger:        logger,
})
if err != nil {
    return err
}

// Sign the UKI
err = signer.SignFile("/tmp/linux-unsigned.efi", "/boot/efi/EFI/Linux/linux.efi")
if err != nil {
    return err
}

// Verify signature
err = signer.VerifyFile("/boot/efi/EFI/Linux/linux.efi")
```

#### Complete Build and Sign Workflow

```go
func BuildSignedUKI(ctx context.Context, kernelPath, initrdPath, cmdline, outputPath string) error {
    logger := logging.NewLogger(slog.LevelInfo, os.Stdout)

    // 1. Create UKI
    ukiConfig, err := uki.FromFiles(kernelPath, initrdPath, cmdline)
    if err != nil {
        return err
    }
    defer ukiConfig.Close()

    // 2. Build unsigned UKI
    builder := uki.NewBuilder(logger)
    unsignedPath := outputPath + ".unsigned"

    if err := builder.BuildFile(ukiConfig, unsignedPath); err != nil {
        return err
    }
    defer os.Remove(unsignedPath)

    // 3. Sign with DB key
    signer, err := authenticode.NewSigner(ctx, signerOpts)
    if err != nil {
        return err
    }

    if err := signer.SignFile(unsignedPath, outputPath); err != nil {
        return err
    }

    return nil
}
```

### PE/COFF Implementation Details

The UKI package includes a native PE/COFF implementation:

- **Section Alignment**: the stub's own section alignment, 4KB (0x1000) when
  the stub declares none
- **File Alignment**: 512 bytes (0x200) for raw data
- **Section Characteristics**: data sections are
  `IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ` (`0x40000040`)
- **Virtual Addresses**: each added section gets the next section-aligned
  `VirtualAddress` and the image size is updated, so UEFI PE loaders (OVMF)
  accept the binary (`pkg/uki/pe.go`)

`NewObjcopyBuilder` instead sets `VirtualAddress=0` on the data sections.

### Standards and references

- [UAPI Group UKI Specification](https://uapi-group.org/specifications/specs/unified_kernel_image/)
- [systemd UKI Documentation](https://systemd.io/BOOT_LOADER_SPECIFICATION/)
- [PE/COFF Specification](https://docs.microsoft.com/en-us/windows/win32/debug/pe-format)

---

## UEFI variables and key enrollment

The UEFI NVRAM and key-enrollment package `pkg/uefi`.

Native Go implementation for UEFI firmware operations including NVRAM manipulation, Secure Boot key enrollment, and EFI Signature List (ESL) encoding.

### Overview

The `pkg/uefi` package provides pure Go support for UEFI data structures and operations. It enables native enrollment of Secure Boot keys into OVMF NVRAM files without external dependencies like `virt-fw-vars` or `efitools`.

**Key Capabilities:**
- UEFI GUID handling with well-known GUIDs
- EFI Signature List (ESL) encoding and decoding
- Firmware Volume parsing (OVMF_VARS.fd)
- Variable Store manipulation
- Secure Boot key enrollment (PK, KEK, db, dbx)
- Platform information storage

### Features

| Feature | Description |
|---------|-------------|
| **GUID Management** | Parse, generate, and serialize 128-bit UUIDs in UEFI format |
| **ESL Encoding** | Create signature lists from X.509 certificates or hashes |
| **ESL Decoding** | Parse existing signature lists from binary data |
| **NVRAM Parsing** | Read OVMF firmware volume and variable store structures |
| **Variable Access** | Get, set, list, and delete UEFI variables |
| **Key Enrollment** | Automated Secure Boot key enrollment (PK, KEK, db) |
| **Platform Info** | Store/retrieve platform identification in NVRAM |
| **Status Checking** | Query Secure Boot and Setup Mode status |

### Key Hierarchy

UEFI Secure Boot uses a hierarchical trust model where each key authorizes the next level:

```
                    +------------------+
                    |  Platform Key    |
                    |      (PK)        |
                    +--------+---------+
                             |
                             | Authorizes updates to
                             v
                    +------------------+
                    | Key Exchange Key |
                    |      (KEK)       |
                    +--------+---------+
                             |
                             | Authorizes updates to
                             v
              +------------------------------+
              |                              |
              v                              v
     +----------------+            +------------------+
     | Signature DB   |            | Forbidden Sig DB |
     |     (db)       |            |      (dbx)       |
     +-------+--------+            +------------------+
             |                              |
             | Contains trusted             | Contains revoked
             | certificates/hashes          | certificates/hashes
             v                              v
     +----------------+            +------------------+
     | Signed EFI     |            | Blocked EFI      |
     | Binaries       |            | Binaries         |
     +----------------+            +------------------+
```

**Key Descriptions:**

| Key | GUID | Purpose |
|-----|------|---------|
| **PK** | EFI Global Variable | Root of trust, controls KEK updates |
| **KEK** | EFI Global Variable | Controls db/dbx updates |
| **db** | Image Security Database | Trusted signing certificates/hashes |
| **dbx** | Image Security Database | Revoked/forbidden certificates/hashes |

### EFI Signature List (ESL) Format

The ESL format is used to store collections of signatures (certificates or hashes) in UEFI variables.

#### ESL Structure

```
+---------------------------+
| EFI_SIGNATURE_LIST Header |  28 bytes
+---------------------------+
| SignatureType    (GUID)   |  16 bytes - Type of signatures
| SignatureListSize (u32)   |   4 bytes - Total list size
| SignatureHeaderSize (u32) |   4 bytes - Optional header size
| SignatureSize     (u32)   |   4 bytes - Size of each signature
+---------------------------+
| Optional Header           |  SignatureHeaderSize bytes
+---------------------------+
| EFI_SIGNATURE_DATA[]      |  Variable (repeated)
+---------------------------+

EFI_SIGNATURE_DATA:
+---------------------------+
| SignatureOwner (GUID)     |  16 bytes - Owner identifier
| SignatureData  (bytes)    |  Variable - Certificate or hash
+---------------------------+
```

#### Signature Type GUIDs

| Type | GUID | Data Size |
|------|------|-----------|
| X.509 Certificate | `A5C059A1-94E4-4AA7-87B5-AB155C2BF072` | Variable |
| X.509 SHA-256 (`EFIX509SHA256`) | `3BD2A492-96C0-4079-B420-FCF98EF103ED` | 48 bytes |
| SHA-256 Hash | `C1C41626-504C-4092-ACA9-41F936934328` | 32 bytes |
| SHA-384 Hash | `FF3E5307-9FD0-48C9-85F1-8AD56C701E01` | 48 bytes |
| SHA-512 Hash | `093E0FAE-A6C4-4F50-9F1B-D41E2B89C19A` | 64 bytes |
| RSA-2048 | `3C5766E8-269C-4E34-AA14-ED776E85B3B6` | 256 bytes |
| PKCS#7 | `4AAFD29D-68DF-49EE-8AA9-347D375665A7` | Variable |

#### Creating Signature Lists

```go
import "github.com/jeremyhahn/go-trusted-platform/pkg/uefi"

// Create ESL from X.509 certificate (DER-encoded)
certDER, _ := os.ReadFile("cert.der")
ownerGUID := uefi.NewGUID()
esl := uefi.NewSignatureListFromCert(certDER, ownerGUID)

// Create ESL from SHA-256 hash
hash := sha256.Sum256(data)
hashESL := uefi.NewSignatureListFromHash(hash[:], uefi.EFISHA256, ownerGUID)

// Serialize to binary
eslBytes := esl.Bytes()

// Concatenate multiple lists into one []byte
combined := uefi.ConcatSignatureLists(esl1, esl2, esl3)
```

#### Parsing Signature Lists

```go
// Parse single signature list
esl, bytesRead, err := uefi.ParseSignatureList(data)
if err != nil {
    log.Fatal(err)
}

fmt.Printf("Type: %s\n", esl.SignatureType.String())
fmt.Printf("Signatures: %d\n", esl.SignatureCount())
fmt.Printf("Is X.509: %v\n", esl.IsX509())

// Parse concatenated lists
lists, err := uefi.ParseSignatureLists(data)
for _, list := range lists {
    fmt.Printf("List with %d signatures\n", list.SignatureCount())
}
```

### NVRAM Manipulation

The NVRAM component provides read/write access to OVMF firmware variable stores.

#### Opening NVRAM Files

```go
import "github.com/jeremyhahn/go-trusted-platform/pkg/uefi"

// Open existing NVRAM file
nvram, err := uefi.OpenNVRAM("/path/to/OVMF_VARS.fd")
if err != nil {
    log.Fatal(err)
}

// Parse from byte slice
data, _ := os.ReadFile("/path/to/OVMF_VARS.fd")
nvram, err := uefi.ParseNVRAM(data, "/path/to/OVMF_VARS.fd")
```

#### Variable Operations

```go
// List all variables
vars := nvram.ListVariables()
for _, v := range vars {
    fmt.Printf("Name: %s, GUID: %s, Size: %d\n",
        v.Name, v.GUID.String(), len(v.Data))
}

// Get specific variable
pk, err := nvram.GetVariable("PK", uefi.EFIGlobalVariable)
if err == uefi.ErrVariableNotFound {
    fmt.Println("PK not enrolled")
}

// Set variable
attrs := uefi.AttrNonVolatile |
         uefi.AttrBootserviceAccess |
         uefi.AttrRuntimeAccess
err = nvram.SetVariable("MyVar", uefi.TrustedPlatformGUID, attrs, data)

// Delete variable
err = nvram.DeleteVariable("MyVar", uefi.TrustedPlatformGUID)

// Save changes
err = nvram.Save()          // Save to original path
err = nvram.SaveTo(newPath) // Save to new path
```

#### Variable Attributes

| Constant | Value | Description |
|----------|-------|-------------|
| `AttrNonVolatile` | 0x01 | Persists across power cycles |
| `AttrBootserviceAccess` | 0x02 | Accessible during boot services |
| `AttrRuntimeAccess` | 0x04 | Accessible during runtime |
| `AttrHardwareErrorRecord` | 0x08 | Hardware error record |
| `AttrAuthenticatedWriteAccess` | 0x10 | Count-based authentication (deprecated in UEFI) |
| `AttrTimeBasedAuthWriteAccess` | 0x20 | Time-based authentication |
| `AttrAppendWrite` | 0x40 | Append to existing data |

**Standard combinations:**
```go
// Secure Boot variables (PK, KEK, db, dbx)
uefi.SecureBootAttributes // NV | BS | RT | TIME_BASED_AUTH

// Runtime-accessible variables
attrs := uefi.AttrNonVolatile |
         uefi.AttrBootserviceAccess |
         uefi.AttrRuntimeAccess
```

### Secure Boot Key Enrollment

The `SecureBootEnroller` provides high-level API for automated key enrollment.

#### Configuration

```go
import "github.com/jeremyhahn/go-trusted-platform/pkg/uefi"

config := &uefi.SecureBootEnrollerConfig{
    // Path to NVRAM file (will be created if needed)
    NVRAMPath: "/path/to/OVMF_VARS.fd",

    // Directory containing PK.crt, KEK.crt, DB.crt
    KeysDir: "/path/to/keys",

    // Optional: template NVRAM file; when empty, the common OVMF
    // locations under /usr/share are tried
    TemplatePath: "/usr/share/OVMF/OVMF_VARS_4M.fd",

    // Optional: owner GUID (auto-generated if nil)
    OwnerGUID: nil,
}

enroller, err := uefi.NewSecureBootEnroller(config, logger)
```

#### Key Enrollment

```go
// Enroll all Secure Boot keys
err := enroller.EnrollKeys(ctx)
if err != nil {
    log.Fatalf("Failed to enroll keys: %v", err)
}

// This performs:
// 1. Initialize NVRAM from template (if needed)
// 2. Load PK.crt, KEK.crt, DB.crt from KeysDir (PEM or DER)
// 3. Create ESL structures for each certificate
// 4. Set PK, KEK, db variables (SecureBootAttributes)
// 5. Save NVRAM
```

`SecureBoot` and `SetupMode` are not written. The firmware derives them at
every boot from PK presence (PK present means User Mode with Secure Boot on),
so enrolling PK is what turns Secure Boot on (`pkg/uefi/enrollment.go`).
`GetEnrollmentStatus` applies the same rule and prefers a stored value only
when the store has one.

#### Checking Enrollment Status

```go
status, err := enroller.GetEnrollmentStatus()
if err != nil {
    log.Fatal(err)
}

fmt.Printf("Secure Boot: %v\n", status.SecureBootEnabled)
fmt.Printf("Setup Mode: %v\n", status.SetupMode)
fmt.Printf("PK enrolled: %v\n", status.HasPK)
fmt.Printf("KEK enrolled: %v\n", status.HasKEK)
fmt.Printf("db enrolled: %v\n", status.HasDB)
fmt.Printf("dbx enrolled: %v\n", status.HasDBX)
fmt.Printf("All keys enrolled: %v\n", status.KeysEnrolled)

// Human-readable status
fmt.Println(status.String())
// Output: SecureBoot: enabled, Mode: User Mode, PK: true, KEK: true, db: true, dbx: false
```

### Platform Information Storage

Store platform identification data in NVRAM for boot-time verification.

#### Setting Platform Info

```go
info := &uefi.PlatformInfo{
    Version:   "1.0.0",
    BuildDate: "2025-01-15T12:00:00Z",
    GitCommit: "abc123def",
}

err := enroller.SetPlatformInfo(ctx, info) // Version is required
// Stores: "1.0.0|2025-01-15T12:00:00Z|abc123def"
// Variable: TRUSTED_PLATFORM
// GUID: F47E4B3D-8C21-4A9F-B6E5-1D2C3E4F5A6B
```

#### Reading Platform Info

```go
info, err := enroller.GetPlatformInfo()
if err != nil {
    log.Fatal(err)
}

fmt.Printf("Version: %s\n", info.Version)
fmt.Printf("Build: %s\n", info.BuildDate)
fmt.Printf("Commit: %s\n", info.GitCommit)
```

#### Combined Enrollment with Platform Info

```go
info := &uefi.PlatformInfo{Version: "1.0.0"}
err := enroller.EnrollKeysWithPlatformInfo(ctx, info)
// Enrolls keys AND sets platform info in one operation
```

### Usage Examples

#### Complete Key Enrollment Workflow

```go
package main

import (
    "context"
    "log"

    "github.com/jeremyhahn/go-trusted-platform/pkg/logging"
    "github.com/jeremyhahn/go-trusted-platform/pkg/uefi"
)

func main() {
    ctx := context.Background()
    logger := logging.DefaultLogger()

    // Configure enroller
    config := &uefi.SecureBootEnrollerConfig{
        NVRAMPath:    "./work/nvram/OVMF_VARS.fd",
        KeysDir:      "./work/secure-boot-keys",
        TemplatePath: "/usr/share/OVMF/OVMF_VARS_4M.fd",
    }

    enroller, err := uefi.NewSecureBootEnroller(config, logger)
    if err != nil {
        log.Fatal(err)
    }

    // Enroll keys with platform info
    info := &uefi.PlatformInfo{
        Version:   "1.0.0",
        BuildDate: "2025-01-15",
        GitCommit: "abc123",
    }

    if err := enroller.EnrollKeysWithPlatformInfo(ctx, info); err != nil {
        log.Fatal(err)
    }

    // Verify enrollment
    status, _ := enroller.GetEnrollmentStatus()
    log.Printf("Enrollment status: %s", status.String())
}
```

#### Manual NVRAM Manipulation

```go
package main

import (
    "crypto/x509"
    "log"
    "os"

    "github.com/jeremyhahn/go-trusted-platform/pkg/uefi"
)

func main() {
    // Open NVRAM
    nvram, err := uefi.OpenNVRAM("./OVMF_VARS.fd")
    if err != nil {
        log.Fatal(err)
    }

    // Load certificate (DER)
    certData, _ := os.ReadFile("./DB.crt")
    cert, _ := x509.ParseCertificate(certData)

    // Create signature list
    ownerGUID := uefi.NewGUID()
    esl := uefi.NewSignatureListFromCert(cert.Raw, ownerGUID)

    // Set db variable
    err = nvram.SetVariable("db",
        uefi.EFIImageSecurityDatabase,
        uefi.SecureBootAttributes,
        esl.Bytes())
    if err != nil {
        log.Fatal(err)
    }

    // Save
    if err := nvram.Save(); err != nil {
        log.Fatal(err)
    }
}
```

#### GUID Operations

```go
// Generate random GUID
guid := uefi.NewGUID()
fmt.Println(guid.String()) // upper-case 8-4-4-4-12 form

// Parse GUID from string
guid, err := uefi.ParseGUID("8BE4DF61-93CA-11D2-AA0D-00E098032B8C")

// Parse with braces
guid, _ = uefi.ParseGUID("{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}")

// Convert to bytes (mixed-endian UEFI format)
bytes := guid.Bytes() // 16 bytes

// Create from bytes
guid, err = uefi.GUIDFromBytes(bytes)

// Compare GUIDs
if guid.Equal(uefi.EFIGlobalVariable) {
    fmt.Println("Is EFI Global Variable GUID")
}

// Check if zero
if guid.IsZero() {
    fmt.Println("GUID is all zeros")
}
```

### Live System (efivarfs)

On a running UEFI system the package reads and writes the firmware variables
through efivarfs (`EfivarsPath`, default `/sys/firmware/efi/efivars`):

| Function | Purpose |
|----------|---------|
| `EfivarsAvailable`, `IsSetupMode`, `SecureBootEnabled` | Firmware state checks |
| `ReadSecureBootStatus`, `ReadDBCertificates` | Read the Secure Boot state and the db certificates |
| `EnrollKeysToEfivars(ctx, pk, kek, db, ts)` | Enroll in the order db, KEK, PK (PK last); refuses with `ErrEfivarsUnavailable` or `ErrNotSetupMode` |
| `VerifySignedUKI(verifier, ukiPath, dbCert, logger)` | Check the UKI is signed by exactly `dbCert` before PK is enrolled |

The `...FromDir` / `...Dir` variants take the efivars directory as an argument.

### Error Handling

The package defines typed errors for robust error handling:

```go
var (
    uefi.ErrInvalidFormat     // Invalid data format
    uefi.ErrInvalidGUID       // Invalid GUID
    uefi.ErrInvalidSignature  // Invalid signature in header
    uefi.ErrInvalidChecksum   // Checksum mismatch
    uefi.ErrVariableNotFound  // Variable not found
    uefi.ErrInsufficientSpace // Insufficient space in variable store
    uefi.ErrReadOnly          // Attempt to modify read-only value
)

// Example usage
v, err := nvram.GetVariable("PK", uefi.EFIGlobalVariable)
if errors.Is(err, uefi.ErrVariableNotFound) {
    fmt.Println("Platform Key not enrolled")
}
```

### Well-Known GUIDs

| Variable | GUID | Constant |
|----------|------|----------|
| EFI Global Variable | `8BE4DF61-93CA-11D2-AA0D-00E098032B8C` | `EFIGlobalVariable` |
| Image Security Database | `D719B2CB-3D3A-4596-A3BC-DAD00E67656F` | `EFIImageSecurityDatabase` |
| X.509 Certificate | `A5C059A1-94E4-4AA7-87B5-AB155C2BF072` | `EFIX509Cert` |
| SHA-256 Hash | `C1C41626-504C-4092-ACA9-41F936934328` | `EFISHA256` |
| Trusted Platform | `F47E4B3D-8C21-4A9F-B6E5-1D2C3E4F5A6B` | `TrustedPlatformGUID` |
| FFS2 | `8C8CE578-8A3D-4F1C-9935-896185C32DD3` | `FFS2GUID` |
| FFS3 | `5473C07A-3DCB-4DCA-BD6F-1E9689E7349A` | `FFS3GUID` |
| NVRAM Variable Store | `DDCF3616-3275-4164-98B6-FE85707FFE7D` | `NVRAMVariableStoreGUID` |
| Authenticated Variable | `AAF32C78-947B-439A-A180-2E144EC37792` | `AuthenticatedVariableGUID` |

### Standards and references

- [UEFI Specification 2.10](https://uefi.org/specs/UEFI/2.10/)
- [UEFI Platform Initialization Specification 1.8](https://uefi.org/specs/PI/1.8/)
- [EDK2 MdeModulePkg](https://github.com/tianocore/edk2/tree/master/MdeModulePkg)

---

## 9. Related

- [architecture.md](architecture.md) — boundaries, trust model, rejected alternatives
- [api.md](api.md) — the transport matrix
- [cli.md](cli.md) · [user.md](user.md)
- [`docs/ima/engineering.md`](../ima/engineering.md) — the PCR 10 half
- [`docs/attestation/`](../attestation/) · [`docs/installer/`](../installer/) ·
  [`docs/provisioning/`](../provisioning/) · [`docs/vtpm/`](../vtpm/)
