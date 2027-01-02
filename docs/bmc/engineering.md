# BMC — Engineering Contract

> **Status: NORMATIVE** · Scope: `pkg/bmc/`, `pkg/quirks/`, `pkg/bmc/smc/`, `pkg/bmc/credentials/`, `pkg/app/bmc_*.go` · Last verified: 2026-08-18
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).
>
> Design and boundaries: [architecture.md](architecture.md). Transport matrix:
> [api.md](api.md).

---

## 1. Package layout

`pkg/bmc/` — the feature:

| File | Holds |
|---|---|
| `types.go` | `Client`, `ClientFactory`, `ProfileStore`, `PowerState`, `BootDevice`, `Protocol`, `SensorReading`, `SystemInfo`, `VirtualMediaInfo` |
| `config.go` | `Config`, `DefaultConfig`, `DefaultRedfishConfig`, `Validate`, `Endpoint` |
| `factory.go` | `DefaultClientFactory`, `RedfishClientFactory`, the `protocolFactories` dispatch map |
| `service.go` | `Service`, `ServiceParams`, `NewService`, the profile-keyed client cache |
| `service_cert.go`, `service_user.go` | `Service` methods that build per-call cert/user managers |
| `ipmi.go`, `rmcp.go`, `ipmi_sdr.go`, `ipmi_fru.go` | IPMI 2.0 RMCP+ transport, SDR parsing, FRU parsing, `IPMIClientFactory` |
| `rmcp_sol.go`, `rmcp_sol_errors.go` | `SOLSession` and its errors |
| `redfish.go`, `redfish_transport.go`, `redfish_types.go`, `redfish_errors.go` | Redfish client, `peerCertificate`, `ErrRedfishRequest` |
| `vendor.go` | `Vendor`, `VendorProbe`, `RecommendCertBackend`, `ManufacturerString` |
| `cert.go`, `auto_cert.go`, `redfish_cert.go`, `cert_restore.go`, `cert_info.go` | `CertBackend`, `CertificateManager`, `ManagedCertificateManager`, `AutoCertManager`, the backend factory registry, `CertificateInfo` |
| `user.go`, `ipmi_user.go`, `redfish_user.go` | `Privilege`, `User`, `UserManager`, `ManagedUserManager` |
| `credentials.go` | `Credentials`, `CredentialStore`, `MemoryStore`, `CredentialPath` |
| `rotation.go` | `RotationEngine`, `RotationOptions`, `GenerateRandomPassword` |
| `credential_settle.go` | `CredentialSettler`, `CredentialEvent`, `CredentialState` |
| `enrollment.go` | `EnrollmentConfig`, `DefaultEnrollmentConfig` |
| `tls.go` | `TLSProvider`, `BuildTLSConfig`, `HTTPSEndpoint`, `ErrTLSProvider` |
| `virtualmedia.go`, `vmedia_*.go` | `MediaSpec`, `MediaProtocol`, the three-backend dispatch chain |
| `vboot_smc_oem_ipmi.go` | Supermicro OEM IPMI boot-override backend (registered in the `bootOverrideBackends` map in `redfish.go`) |
| `discovery.go`, `mac_smc_oem_ipmi.go` | `DiscoverMAC`, `DiscoverMACs`, `DetectProtocol` |
| `errors.go` | The typed error set (§6) |
| `mock.go` | `MockClient`, for consumers' unit tests |

Subpackages: `pkg/bmc/smc/` (Supermicro ATEN CGI cert upload and restore),
`pkg/bmc/credentials/` (`QuicBaaSStore`), `pkg/bmc/attestation/` (**scaffolding
only** — see §12).

`pkg/quirks/` — `quirks.go` (`Quirk`, `MediaType`, `Resolve`, `Default`),
`registry.go` (`buildRegistry`, the only table permitted to hold vendor and
model strings), `errors.go` (`ErrUnknownManufacturer`).

Ceremonies live in `pkg/app/`: `bmc_enroll.go`, `bmc_restore.go`,
`bmc_cert.go`, `bmc_cert_init.go`.

## 2. Exported surface

### Core

```go
type Client interface {
    PowerOn(ctx) error;  PowerOff(ctx) error;  PowerReset(ctx) error
    PowerCycle(ctx) error;  PowerStatus(ctx) (PowerState, error)
    SetBootDevice(ctx, device BootDevice, persistent bool) error
    GetBootDevice(ctx) (BootDevice, error)
    MountISO(ctx, isoURL string) error;  UnmountISO(ctx) error
    MountVirtualMedia(ctx, spec *MediaSpec) error;  UnmountVirtualMedia(ctx) error
    VirtualMediaStatus(ctx) (*VirtualMediaInfo, error)
    GetSensors(ctx) ([]SensorReading, error)
    GetSystemInfo(ctx) (*SystemInfo, error)
    HardwareIdentity(ctx) (quirks.Identity, error)
    Console(ctx) (*SOLSession, error)
    ClearUEFIBootEntries(ctx) error
    GetEventLog(ctx) (*EventLog, error)
    Close() error
}

type ClientFactory interface{ NewClient(config *Config) (Client, error) }
type ProfileStore  interface{ Get(ctx, id uint64) (*Config, error) }
```

`HardwareIdentity` returns the `quirks.Identity` the client resolves its own
registry entry from, so a caller lands on that client's entry and no other.
It is **not** `SystemInfo`: over IPMI, `SystemInfo.Manufacturer` is the raw
IANA enterprise number (or the FRU Product Manufacturer) and
`SystemInfo.Product` is the FRU Product Name, while the quirk identity is the
vendor name derived from that number plus the FRU Board Product and Product
Part Number. It is in-process only — there is no wire surface for it, and
`SystemInfo` and the six transports are unchanged.

A non-nil error from it means the answer was not definitive and was not
cached, **not** that nothing was learned: the returned `Identity` may be
partially populated (the IPMI path names the vendor from Get Device ID and
can then fail reading the FRU), and the client resolves its own quirk from
that same partial value. Callers retry first, then prefer a partial identity
to none. The bootstrap orchestrator
is its consumer; see
[`docs/architecture/vendor-quirks.md`](../architecture/vendor-quirks.md).

Constructors:

| Constructor | Returns | Notes |
|---|---|---|
| `NewDefaultClientFactory(*slog.Logger) *DefaultClientFactory` | dispatches on `Config.Protocol` via `protocolFactories`; an unsupported protocol is `ErrInvalidConfig` | **used by the daemon** (`newDaemonBMCService`, `pkg/api/daemon/bmc_service.go`) and the standalone CLI path — see §4 |
| `NewIPMIClientFactory(*slog.Logger) *IPMIClientFactory` | always an IPMI client | used by `pkg/bmc` and its tests |
| `NewRedfishClientFactory(*slog.Logger) *RedfishClientFactory` | always a Redfish client | A redirect of a write (any request but GET or HEAD) is not followed and is reported as an error; a redirected read is followed only to the scheme, host and port it was sent to, and any other target is an error. The client dials `Config.Port`, 623 included, and asks the `TLSProvider` for that port. `Close` destroys the password. |
| `NewService(ServiceParams) (*Service, error)` | profile-facing service | `Factory` required; `Profiles` optional |
| `NewVendorProbe(*Config, *slog.Logger) (*VendorProbe, error)` | one unauthenticated `GET /redfish/v1/` | no session, no caching |
| `NewAutoCertManager(*Config, CertBackend, *slog.Logger) (*AutoCertManager, error)` | vendor-dispatching cert manager | probing deferred to first use |
| `NewRedfishCertManager(*Config, *slog.Logger) (ManagedCertificateManager, error)` | Redfish `CertificateService` backend | registered in `pkg/bmc`'s own `init()` |
| `smc.NewCertManager(*bmc.Config, *slog.Logger) (*smc.CertManager, error)` | ATEN CGI backend | registers itself on side-effect import |
| `NewUserManager(ctx, *Config, *slog.Logger) (ManagedUserManager, error)` | opens a fresh RMCP+ session | caller **must** `Close` |
| `NewRedfishUserManager(*Config, *slog.Logger) (ManagedUserManager, error)` | Redfish `AccountService` backend | |
| `NewIPMIUserManager(sender, channel uint8, *slog.Logger) UserManager` | raw IPMI backend over an existing session | |
| `NewRotationEngine(RotationOptions) (*RotationEngine, error)` | two-phase rotation engine | `Store` and `Factory` required; every `Factory` call must sign in anew, never return a pooled client |
| `NewMemoryStore() *MemoryStore` | in-memory `CredentialStore` | tests and single-process use |
| `credentials.NewQuicBaaSStore(SecretsService) (*QuicBaaSStore, error)` | persistent `CredentialStore` | encryption at rest is the service's |
| `NewCredentials(username string, password []byte) *Credentials` | password moved into locked memory | |
| `NewCredentialsFromStrings(username, password string) *Credentials` | same, from strings | |
| `NewCertificateInfo(*x509.Certificate, now time.Time) *CertificateInfo` | metadata view | |

Package functions:

`BuildTLSConfig(ctx, *Config) (*tls.Config, error)`,
`HTTPSEndpoint(*Config) string`,
`RecommendCertBackend(Vendor) CertBackend`,
`RegisterCertFactory(CertBackend, CertManagerFactory)`,
`DiscoverMAC(ctx, *Config, *slog.Logger) (string, error)`,
`DiscoverMACs(ctx, *Config, *slog.Logger) ([]string, error)`,
`DetectProtocol(ctx, address string, timeout time.Duration) Protocol`,
`GenerateRandomPassword(n int) (*memguard.MemoryEnclave, error)`,
`CredentialPath(name string) string`,
`NameFromCredentialPath(path string) string`,
`MarshalCredentials(*Credentials) ([]byte, error)`,
`UnmarshalCredentials([]byte) (*Credentials, error)`,
`DefaultConfig() *Config`, `DefaultRedfishConfig() *Config`,
`DefaultEnrollmentConfig() *EnrollmentConfig`.

`pkg/quirks`: `ResolveIdentity(Identity) Quirk`,
`Resolve(manufacturer, model string) Quirk`, `Default() Quirk`.

### Enumerations — the exact string values

| Type | Values |
|---|---|
| `PowerState` | `"on"`, `"off"`, `"unknown"` |
| `BootDevice` | `"pxe"`, `"disk"`, `"cdrom"`, `"virtual_media"`, `"none"` |
| `Protocol` | `"ipmi"`, `"redfish"` |
| `CertBackend` | `"auto"`, `"redfish"`, `"smc-cgi"` |
| `Vendor` | `"unknown"`, `"supermicro"`, `"dell"`, `"hpe"`, `"lenovo"`, `"generic"` |
| `MediaProtocol` | `"http"`, `"https"`, `"cifs"`, `"nfs"` (URL scheme `smb` also maps to `cifs`) |
| `Privilege` (a `uint8`, **not** a string) | `PrivilegeCallback` `0x01`, `PrivilegeUser` `0x02`, `PrivilegeOperator` `0x03`, `PrivilegeAdministrator` `0x04`, `PrivilegeNoAccess` `0x0F` |

Every one of these has an `IsValid()` method backed by a package-level map, not
a `switch`.

**The SDK's enums are different values for the same concepts.**
`sdk/go/services/bmc/types.go` declares `PowerState` as `"ON"`/`"OFF"`/
`"UNKNOWN"`/`"UNSPECIFIED"`, `BootDevice` as `"PXE"`/`"DISK"`/`"CDROM"`/
`"VIRTUAL_MEDIA"`/`"NONE"`/`"UNSPECIFIED"`, and `Privilege` as a **string**
(`"ADMINISTRATOR"`, `"OPERATOR"`, `"USER"`, `"CALLBACK"`, `"NO_ACCESS"`,
`"UNSPECIFIED"`). They are proto-derived and converted at the boundary
(`PowerStateFromProto`, `BootDeviceToProto`, `PrivilegeToProto`). Do not compare
a `bmc.PowerState` with a `bmcsvc.PowerState`.

## 3. Configuration — two different types, one word

This is the single largest source of confusion in this feature.

### 3.1 `bmc.Config` — the runtime type (platformd YAML, top-level `bmc:`)

Bound to `App.BMCConfig` (`pkg/app/app.go`, tag `yaml:"bmc,omitempty" mapstructure:"bmc"`).

| Key | Go field | Type | Default | Meaning |
|---|---|---|---|---|
| `address` | `Address` | string | — | **Required.** IP or hostname |
| `port` | `Port` | int | `623` (`DefaultConfig`) / `443` (`DefaultRedfishConfig`) | 1–65535 |
| `username` | `Username` | string | — | |
| `password` | `Password` | string, `secret:"true"` | — | Use a `kms://` reference |
| `protocol` | `Protocol` | `Protocol` | `ipmi` | `ipmi` or `redfish` |
| `encryptionkey` | `EncryptionKey` | string, `secret:"true"` | — | Hex KG key for IPMI 2.0 RAKP |
| `solpayloadinstance` | `SOLPayloadInstance` | byte | `0` | `0` = consult the quirk registry, fall back to `0x01`. Permitted `0x01`–`0x0F` |
| `certificate` | `Certificate` | `*common.Identity` | nil | nil disables BMC TLS management |
| `key` | `Key` | `*common.KeyConfig` | nil | |
| `backend` | `Backend` | `CertBackend` | `""` → treated as `auto` | |
| `allowcgifallback` | `AllowCGIFallback` | bool | `false` | Permits auto-mode to select `smc-cgi` |
| `enrollment` | `Enrollment` | `*EnrollmentConfig` | nil → `DefaultEnrollmentConfig()` | |
| — | `TLS` | `TLSProvider` | nil | `yaml:"-" json:"-"` — injected by the daemon, never serialized |

`Config.Validate()` enforces, in order: non-empty `address`; `port` in
1–65535; `Protocol.IsValid()`; then `validateCertBlock`:

- `certificate` and `key` must both be set or both be absent, else
  `ErrInvalidConfig{Field: "certificate/key"}`.
- With neither set, `backend` must be empty — a configured backend with no cert
  block is a lie about what the node is doing.
- `Certificate.ACME.Challenge` must be present **and equal to `"dns-01"`**.
  Anything else is `ErrInvalidConfig{Field: "certificate.acme.challenge"}`,
  raised at config load, not at first renewal.

Example (placeholder values only):

```yaml
bmc:
  address: bmc.example.com
  port: 443
  username: admin
  password: "kms://bmc/password?ensure=true&len=16&enc=base64"
  protocol: redfish
  backend: auto
  allowcgifallback: false
  certificate:                   # common.Identity — acme / sans / subject / valid
    acme:
      challenge: dns-01          # ENFORCED: any other value fails config load
    valid: 90
  key:                           # common.KeyConfig
    algorithm: ECDSA
  enrollment:
    auto: false
    replace-certificate: true
    backup: true
    rotate-password: false
    dns-register: true
    dane-publish: true
```

### 3.2 `entities.BMCConfig` — the persisted device-profile type

`pkg/device/entities/bmc.go`. **Five fields only:** `address`, `port`,
`username`, `password` (`secret:"true"`), `protocol`. Constants
`DefaultBMCIPMIPort = 623`, `DefaultBMCRedfishPort = 443`;
`EffectivePort()` falls back to the protocol default when `port` is `0`.
Validation errors are their own types: `ErrBMCAddressRequired`,
`ErrBMCInvalidPort`, `ErrBMCUnknownProtocol`, `ErrBMCUsernameRequired`,
`ErrBMCPasswordRequired`.

`profileBMCToConfig` (`pkg/api/daemon/bmc_profile_store.go`) maps those five
fields plus the injected `TLSProvider` into a `*bmc.Config`. **`Certificate`,
`Key`, `Backend`, `AllowCGIFallback`, `Enrollment`, `EncryptionKey` and
`SOLPayloadInstance` are left at their zero values on this path.** A device
profile therefore cannot carry an enrollment policy or a cert backend today,
whatever `configuration.md` shows.

### 3.3 `EnrollmentConfig`

| YAML | Field | Default | Effect |
|---|---|---|---|
| `auto` | `Auto` | `false` | Enroll on first BMC contact without an operator call |
| `replace-certificate` | `ReplaceCertificate` | `true` | Deploy a platform-issued certificate |
| `backup` | `Backup` | `true` | Capture the factory certificate before replacing it |
| `rotate-password` | `RotatePassword` | `false` | Disruptive; opt in explicitly |
| `dns-register` | `DNSRegister` | `true` | A record `<hostname>-bmc.<zone>` |
| `dane-publish` | `DANEPublish` | `true` | TLSA records; needs the previous two |

`Config.effectiveEnrollment()` returns `Enrollment` when non-nil, else
`DefaultEnrollmentConfig()`. Per-call `*bool` overrides
(`app.BMCEnrollOptions`) win over the profile value; a nil pointer means "keep
the profile default", which is what makes the CLI flags tri-state.

### 3.4 Environment variables

| Variable | Consumed by | Meaning |
|---|---|---|
| `PLATFORM_CA_CERT` | `pkg/cli/commands/bmc/helpers.go` | CA bundle verifying the platformd TLS certificate on the raw-HTTP CLI path |
| `PLATFORM_CLIENT_CERT` | same | Client certificate for mutual TLS to platformd |
| `PLATFORM_CLIENT_KEY` | same | Client key |
| `PLATFORMCTL_BACKUPS_DIR` | `pkg/cli/commands/bmc/enroll.go` | Default for `--backups-dir` (flag wins) |

Precedence on the CLI: **flag > environment > built-in default.**

## 4. Invariants

1. **`bmc.Service` caches one client per profile ID, for the settings it was
   built from.** Every operation reads the profile again; a changed address,
   port, protocol, user name, password, encryption key or SOL payload instance
   replaces the client, and `Service.Invalidate` drops it whatever changed.
   Concurrent misses may both construct; the client stored first is used and the
   loser is closed (see section 9).
   The cached IPMI client also replaces its own RMCP+ session: after an
   unanswered command, a mismatched answer or 45 seconds without an answer, the
   next operation opens a new one (`renewSession`, `pkg/bmc/ipmi.go`). The
   operation that lost the session returns its error, and an open serial console
   keeps the session it has.
2. **`Profiles` is optional; `Factory` is not.** `NewService` returns
   `ErrInvalidConfig{Reason: "client factory is required"}` for a nil factory.
   With a nil `Profiles`, every profile-based method returns
   `ErrProfileNotFound{ProfileID: id}` rather than dereferencing nil.
3. **A `ProfileStore.Get` error reaches the caller unchanged.** The store says
   whether the profile is missing (`ErrProfileNotFound`) or the lookup failed
   (`ErrProfileLookup`), so a storage fault never looks like a missing profile.
4. **`Config.Validate()` runs inside every `NewClient`.** Invalid config never
   reaches a transport.
5. **The profile's protocol selects the daemon's client.**
   `pkg/api/daemon/daemon.go` builds the service through `newDaemonBMCService`
   (`pkg/api/daemon/bmc_service.go`) with `bmc.NewDefaultClientFactory`: a
   device profile with `protocol: redfish` gets a Redfish client over HTTPS, one
   with `protocol: ipmi` an IPMI client, and any other protocol is refused with
   `ErrInvalidConfig`. `TestDaemonBMCService_ProtocolDispatch` proves each case.
   The factory covers the cached power, boot and media client only: user
   management (`userManagerFor`) still opens an IPMI session for every profile,
   except that `SetUserEnabled` has a Redfish path (see 7).
6. **The IPMI client borrows a Redfish client lazily.** `ensureRedfishClient`
   builds one on port `443` with the same address, credentials and `TLSProvider`,
   and `MountISO`, `UnmountISO`, `MountVirtualMedia`, `UnmountVirtualMedia`,
   `VirtualMediaStatus` and `ClearUEFIBootEntries` delegate to it. Consequence:
   a `protocol: ipmi` profile (an IPMI client under (5)) can still use virtual
   media, and then requires HTTPS reachability on 443. `VirtualMediaStatus`
   answers "not mounted" when Redfish fails, with two exceptions: a controller
   without TLS 1.3 is `ErrVirtualMedia` wrapping `ErrTLS13Required`, and a
   profile whose port is not 0, 443 or 623 gets the `ErrInvalidConfig` refusal,
   because the controller behind 443 can be a different one.
7. **Cert and user managers are per call, never cached.** `certManagerFor` and
   `userManagerFor` build a fresh manager each time and the `Service` methods
   `defer mgr.Close()`. Cert managers hold short-lived TLS state; user managers
   hold a live RMCP+ session.
8. **`AutoCertManager` probes once, then caches.** `resolveBackends` is guarded
   by a mutex and memoizes `primary`, `fallback`, `resolved` and `vendor`.
   `Backend()` returns the requested backend until the probe has run.
9. **`GetWebCertificate` never depends on the backend.** It reads the live TLS
   handshake peer certificate, so it works on any BMC — including one whose
   firmware supports no certificate management at all.
10. **Fallback only triggers on an "unsupported" signal.**
    `isUnsupportedBackendError` matches `ErrRedfishRequest` status `501`, `405`
    or `404`, or the strings `not implemented`, `unimplemented`, `not supported`,
    `methodnotallowed`, `method not allowed`, `501`. Anything else propagates
    immediately. Fallback construction is best-effort: a candidate whose factory
    errors is skipped, not fatal.
11. **The virtual-media backend chain is ordered and fall-through is typed.**
    `virtualMediaBackends()` returns standard Redfish → Supermicro OEM Redfish →
    Supermicro CGI. Only `ErrVirtualMediaLicenseRequired` and
    `ErrVirtualMediaUnsupported` advance the chain; anything else returns
    `ErrVirtualMediaBackendFailed`. Exhausting the chain gives
    `ErrVirtualMediaAllBackendsFailed` carrying every `VirtualMediaAttempt`.
12. **`MediaSpec.Validate()` infers `Protocol` from the URL scheme** when empty,
    and rejects an explicit `Protocol` that contradicts the scheme.
13. **`quirks.Resolve` always returns a valid `Quirk`.** No nil check, no error.
14. **`pkg/quirks` must never import `pkg/bmc`.** Backend and strategy names are
    opaque strings on the quirks side.
15. **Enrollment always returns a complete step list.** Skipped steps are
    recorded with `OK: true` and a skip reason; a failure returns the partial
    result so the operator sees exactly how far the ceremony got.
16. **DANE publication failure is non-fatal in both ceremonies**, and so is
    `pin-delete` in restore. The certificate is already deployed by then; the
    TOFU resolver re-pins on the next connection.
17. **Restore never re-uploads the backed-up factory certificate.** The platform
    holds no private key for it. The BMC regenerates its own.
    A device enrolled on another port than 443 after an enrollment without a port
    keeps the name and the pin of its TLSA records under `_443._tcp`
    (`BMCEnrollment.LegacyTLSAName`, `LegacyTLSAPin`). For it the restore has the
    step `dane-unpublish-legacy`: it removes the record of that pin unless another
    enrollment at the address has the same one, and is not `OK` while a record
    there cannot be attributed to an enrolled device or the records cannot be
    checked. The new enrollment then keeps both fields for the next restore.
18. **The stored record holds the password the controller has, after every step
    of a rotation.** The new password is stored as pending beside the current
    one before the controller sees it, and replaces it only after a new session
    signed in with it. Either is dropped only on proof.
19. **An uncertain credential costs the controller at most one refused sign-in
    per password.** `CredentialSettler.Settle` tries the current password, then
    the pending one, while every other operation on the controller waits for the
    result. A refused password is not sent again in this process.

## 5. Fail-closed paths

| Path | Behavior |
|---|---|
| No `TLSProvider` on a Redfish/HTTPS connection | `BuildTLSConfig` returns system roots at TLS 1.3 only — which **fails** against a self-signed BMC. The doc comment names this "the correct secure default" |
| Management controller without TLS 1.3 | Every BMC connection offers TLS 1.3 only: the Redfish client and vendor probe, the Supermicro CGI certificate manager, discovery, every `platformctl bmc` verb (standalone and through platformd) and the capture dial. A controller that answers with TLS 1.2 or less is refused with `bmc.ErrTLS13Required`, which names its address and says it does not speak TLS 1.3; callers test for it with `errors.As`. No request is sent. Discovery counts the refusal as Redfish present and does not fall back to IPMI, and the IPMI client's `VirtualMediaStatus` returns the refusal, not "not mounted". The dial allows 30 s to connect and 10 s for the handshake |
| platformd without TLS 1.3 | Every `platformctl bmc` verb, over REST (behind an HTTP CONNECT proxy too) or gRPC, fails with `bmc.ErrTLS13Required` naming platformd's address, not the proxy's. A status that platformd sent and an untrusted certificate are reported as they are |
| `certificate` set, `challenge != dns-01` | Config load fails. The node does not start with a BMC cert policy that cannot succeed |
| `certificate` set without `key` (or the reverse) | Config load fails |
| `backend` set with no `certificate`/`key` | Config load fails |
| Auto mode resolves to `smc-cgi` with `allowcgifallback: false` | `ErrAutoCertCGIGated`. No upload is attempted |
| Standalone Redfish with neither `--bmc-pin` nor `--bmc-ca-file`, non-interactive | `ErrBMCNoPinOrCAFile`. Interactive sessions get capture-then-confirm instead |
| `--bmc-pass-file` mode looser than `0600` | `ErrBMCInsecurePasswordFile`. The file is not read |
| `--bmc-host` given together with `--server-url`/`--profile-id` | `ErrBMCFlagConflict`. Neither mode is guessed |
| Neither `--bmc-host` nor daemon flags | `ErrBMCNoMode` |
| `bmc cert restore` without `--factory` | Rejected. The flag exists solely to make accidental invocation impossible |
| `Provision` / `ProvisionStatus` with no baremetal orchestrator wired | gRPC `Unavailable` with reason `SERVICE_NOT_CONFIGURED`, REST `503` — the daemon passes `nil` for the baremetal service today |
| Rotation refused by the controller, or no session opened | The pending password is dropped and `ErrRotationReverted` is returned |
| Rotation without proof that the controller took the password | Both passwords stay stored and `ErrCredentialUncertain` is returned |
| Rotation of a record that holds a pending password | `ErrCredentialUncertain`. No session is opened and nothing is written |
| Operation on a controller whose record holds a pending password | The credential is settled first. Both passwords refused: `ErrCredentialUncertain`, then and for every later operation, without another sign-in. Controller not reachable: the connection error, and the record is unchanged |
| IPMI password (or KG key) shorter than 14 bytes, **under FIPS activation** | `ErrFIPSKeyTooShort` at session open. See below |

**The FIPS credential floor.** IPMI 2.0 derives its RMCP+ session keys
directly from the BMC password, and FIPS 140-3 requires at least 112 bits of
keying material for an HMAC key. `crypto/hmac.New` enforces that by **panicking**
rather than returning an error, which would take the whole process down
mid-handshake. `rmcpValidateSessionSecret` therefore refuses a short password at
session open, before a socket is dialled, with a typed error.

Two properties of that check are deliberate and easy to get wrong:

- **It is a runtime check, not a build-tag one**, unlike this package's
  algorithm tables (`//go:build fips`, so MD5 and SHA-1 are absent from the
  binary): `crypto/hmac` enforces on `GODEBUG`, which an untagged binary can
  also run under. Why the two switches differ is in
  [FIPS mode](../fips/architecture.md).
- **Non-FIPS behaviour is unchanged.** A short password is accepted as it always
  was. A FIPS-capable build is not a FIPS-activated one.

The operational consequence, stated rather than softened: under FIPS activation
a controller whose password is shorter than 14 bytes is **unreachable over
RMCP+**. Redfish over TLS is unaffected and remains available for it. This is
The security model's FIPS rule applied to an interop surface — restrict to approved options, or
disable with a clear typed error — and the error says the mode is the constraint
so it does not read as a broken controller or a wrong password.

The one deliberate exception is `captureAndConfirmSPKI`: it dials with
`InsecureSkipVerify` to capture the peer certificate, exchanges **no application
data**, closes the connection, prints subject/issuer/expiry/SPKI pin to stderr,
requires a literal `yes`/`y` on stdin, and then reconnects pinned. It is the
only `InsecureSkipVerify` call site on this path and is annotated as such.

## 6. Error semantics

All `pkg/bmc` errors are **value types implementing `error`**, matched with
`errors.As` on the value (not a pointer). Those carrying a `Cause` implement
`Unwrap`.

### Configuration and lifecycle

| Error | Returned when |
|---|---|
| `ErrNilConfig` | A nil `*Config` reached a constructor |
| `ErrInvalidConfig{Field, Reason}` | Validation failure; `Field` names the YAML key |
| `ErrConnectionFailed{Address, Cause}` | Dial, HTTP or decode failure reaching the BMC |
| `ErrRedfishServiceRootStatus{Status}` | Non-2xx from `/redfish/v1/` during vendor probing |
| `ErrClientClosed` | An operation on a closed client |
| `ErrProfileNotFound{ProfileID}` | Profile absent, has no BMC block, or no `ProfileStore` is wired |
| `ErrTLSProvider{Endpoint, Err}` | The injected `TLSProvider` failed |
| `ErrUnsupportedOperation{Operation}` | The active protocol cannot do it |

### Control operations

`ErrPowerOperation{Operation, Cause}`, `ErrBootDevice{Device, Cause}`,
`ErrInvalidBootDevice{Device}`, `ErrInvalidPowerState{State}`,
`ErrVirtualMedia{Operation, Cause}`, `ErrInventory{Cause}`,
`ErrSensorRead{Cause}`.

`ErrEventLogRead{Operation, Cause}` is what `GetEventLog` returns when the SEL
cannot be read (IPMI Get SEL Info / Get SEL Entry, Redfish LogServices). It
returns `ErrUnsupportedOperation` — not a stub — when the board genuinely has
no such surface: no Redfish `LogServices`, or no SEL among them.

Two carry design intent worth stating:

- **`ErrBootOverrideUnsupported{Backend, Vendor, Device, Reason, Cause}`** is a
  *soft* failure without a `Cause`. The Redfish dispatch layer treats it as "try
  the standard DMTF PATCH instead", so a vendor backend that is a documented stub
  does not block the orchestrator's boot flow. With a `Cause` the backend routes
  the device but was refused: the Supermicro OEM command on a Redfish port other
  than 443, because UDP 623 can be another controller's. `SetBootDevice` then
  fails a PXE request and sends no PATCH, which X10 ATEN firmware ignores when
  the disk has a UEFI entry. A clear sends the PATCH and then reports the refusal,
  because the vendor's own override can still be set.
- **`ErrUEFIBootClearUnsupported{Manufacturer, Model, Cause}`** is what
  `ClearUEFIBootEntries` returns when the BMC advertises no `BiosReset` action
  and no vendor fallback is wired. The caller routes to a vendor CGI path or
  surfaces the limitation; it is not swallowed.

### IPMI transport

`ErrRAKPAuthFailed`, `ErrSessionClosed`, `ErrPacketTooShort`,
`ErrIntegrityCheckFailed`, `ErrCompletionCode`,
`ErrResponseMismatch{Command, NetFn, GotCommand, GotNetFn}` (the datagram
answers another exchange), `ErrUDPSend`, `ErrUDPRecv`,
`ErrDecryptFailed`, `ErrEncryptFailed`, `ErrIPMIShortResponse{Command, Got, Want}`,
`ErrSDRParse{Reason}`, `ErrSDRResponseTooShort{Operation, Length, Expected}`,
`ErrGetSDRRepoInfo`, `ErrReserveSDR`, `ErrGetFRUInfo`, `ErrReadFRU{Offset, Cause}`,
`ErrFRURead{Reason, Cause}`, `ErrBMCResetTimeout{Cause}`.

SOL: `ErrSOLActivateFailed`, `ErrSOLDeactivateFailed`, `ErrSOLSessionClosed`,
`ErrSOLTimeout`, `ErrSOLStalePacket{Sequence}`.

Discovery: `ErrMACNotFound`, `ErrProtocolDetectionFailed`,
`ErrMACDiscoveryUnsupported`, `ErrOEMMACParse`, `ErrOEMMACCommand`.

### Certificate management

`ErrAutoCertResolve{Cause}`, `ErrAutoCertCGIGated{Vendor}`,
`ErrAutoCertBackendUnavailable{Backend}` (almost always a missing side-effect
import of a backend subpackage),
`ErrAutoCertAllBackendsFailed{Primary, Fallback, PrimaryE, FallbackE}`.

`pkg/bmc/smc`: `ErrLoginFailed`, `ErrNoSessionCookie`, `ErrUploadFailed`,
`ErrValidateFailed`, `ErrResetFailed`, `ErrInvalidInput`, `ErrTransport`,
`ErrDefaultSSLFailed`, `ErrRestoreUnchanged`.

### Credentials and rotation — the state each one leaves behind

`ErrCredentialsNotFound{Name}`, `ErrInvalidCredentials{Reason}`,
`ErrInvalidRotationConfig{Field, Reason}`.

| Error of `RotateOnce` | BMC has | Store has | Operator action |
|---|---|---|---|
| `ErrRotationInProgress{Name}` | not touched | not touched | Wait for the running rotation |
| `ErrRotationGenerate{Cause}` | current | current | Retry |
| `ErrRotationStoreAhead{Cause}` | current | current; also pending when the answer to the write was lost | Fix the store, retry |
| `ErrRotationReverted{Cause}` | current | current | Fix the cause, retry |
| `ErrCredentialUncertain{Name, Cause}` | one of the two | current and pending | None: the next operation on the controller settles it |

`Cause` of the last two is `ErrRotationConnect{Phase}` (`apply` or `verify`),
`ErrRotationApply` or `ErrRotationVerify`, and `ErrRotationStoreCurrent` when
the write that ends the rotation failed. `ErrCredentialUncertain` without a
cause means that an earlier rotation left the record uncertain.

**What counts as a refusal** (`passwordNotTaken` in `rotation.go`): a command
that was never sent (`ErrInvalidConfig`, a session that is closed or lost, a
Redfish request that got no connection), an IPMI completion code of
`refusedCompletionCodes`, and a Redfish 4xx status other than 408. Everything
else proves nothing and leaves the credential uncertain: a timeout, a 5xx
status, a completion code that says the answer is missing, and an error the
engine does not know.

No error or log line of a rotation carries a password. A controller can repeat
the value it refused in its answer; `withoutPasswords` replaces it with
`[REDACTED]`, and the error then wraps the text only.

**Settling an uncertain credential** (`CredentialSettler.Settle` in
`credential_settle.go`). One sign-in with the current password, then, only when
that is refused, one with the pending password. The one that signs in becomes
the current password and the other leaves the record, in one write.

| Result of `Settle` | Store has | Next operation |
|---|---|---|
| credentials | the password that signed in | uses it |
| `ErrCredentialUncertain` with the cause `ErrPasswordsRefused` | current and pending | the same error, without a sign-in |
| the error of the sign-in | current and pending | tries that password again |
| `ErrCredentialSettleStore{Name, Cause}` | what it had; the settled record when the answer to the write was lost | settles again |
| `ErrRotationInProgress{Name}` | the running rotation decides | settles if the record is still uncertain |

A sign-in is refused (`signInRefused`) when `ErrRAKPAuthFailed` carries the RMCP+
status `0x0D` (unauthorized name) or `0x0F` (invalid integrity check value) or
reports that the controller's key exchange code does not match the password, and
when `ErrRedfishRequest` carries 401 or 403. Every other error, such as a
timeout, a busy controller or a 5xx status, decides nothing.

What was refused is remembered in memory, bound to a keyed digest of the user
name and both passwords. A changed record is therefore settled anew, and so is
an unchanged one after a restart of the daemon: each password is then tried
once more.

### SDK boundary

`sdk/go/services/bmc/errors.go` wraps every RPC failure in a **pointer** type
with `Unwrap`: `*ErrPowerFailed`, `*ErrBootDeviceFailed`,
`*ErrVirtualMediaFailed`, `*ErrSensorsFailed`, `*ErrSystemInfoFailed`,
`*ErrProvisionFailed`, `*ErrCertificateFailed`, `*ErrUserFailed`,
`*ErrEnrollFailed`, `*ErrRestoreFailed`. Each carries `ProfileID` and `Cause`;
the power, media, cert and user variants also carry `Action`.
`NewClient` returns `common.ErrNilConnection` for a nil adapter or nil
underlying connection.

### Transport mapping

REST responses use the platform envelope
`{"code", "success", "error", "payload"}`. Status mapping follows the platform
table in [`docs/daemon/api.md`](../daemon/api.md) §4; the BMC-specific causes
are in [api.md](api.md) §7.

## 7. Persistence

| What | Where | Shape |
|---|---|---|
| BMC connection settings | Device profile entity | `entities.BMCConfig`, five fields |
| BMC account credentials | QuicBaaS secrets service | key `bmc/<name>` (`CredentialPath`); value is `credentialRecord` JSON (`{"username","password","pending","controller"}`; `pending` is the password of an unfinished rotation and is left out when there is none; `controller` is the owner's `host:port` and is left out when it is not known); **versioned**, `Put` creates a new version, `Delete` is a soft delete preserving history, `History` returns newest-first |
| Enrollment outcome | `Device.BMCEnrollment` (`entities.BMCEnrollment`) | `Host`, `Port`, `DNSName`, SPKI pin, `FactoryCertSHA256`, TLSA state |
| Managed cert targets | `CertTargetRegistry`, in memory | `CertTarget` named `bmc.<nodeID>` |
| Factory certificate backup | **client side only**, under `<backups-dir>/<hostname>/bmc/` | `factory-cert.pem`, `factory-cert.json`, `enrollment.json`; directory `0700`, files `0600` |

**BMC TLS private keys are never persisted.** `generateBMCKeyPair`
(`pkg/app/bmc_cert.go`) makes a fresh key for each issuance and each renewal. It
stays in memory until it is shipped to the BMC, and never enters the KMS. A key
the operator supplies to `bmc cert replace` is not stored either. BMC *account*
passwords do persist, for audit and rotation.

**Where a profile operation's account comes from.** The daemon turns a device
profile into a `bmc.Config` in one place (`profileBMCConfig` in
`pkg/api/daemon/bmc_profile_store.go`), used by every profile operation and by
REST and gRPC enrollment and restore. It looks up the record named by
`bmc.ConfigCredentialName` for the profile's controller (the address alone for
HTTPS port 443, `address:port` for any other, `address:udp-port` for IPMI on a
UDP port other than 623) in the store
`App.BMCCredentialStore` builds from the secrets service. An IPMI profile on
port 623 is the controller on 443; a Redfish profile on 623 is a controller of
its own, stored as `address:623`. A record replaces the profile's `username` and `password`;
`ErrCredentialsNotFound` keeps the profile's own account; any other store error
fails the lookup with `ErrProfileLookup{ProfileID, Cause}` and never falls back
to the profile's password. Neither error carries a password. A record with a pending
password is settled here before the operation signs in (§6); the daemon wraps the
store in one `CredentialSettler`, which all these paths share. With no App or no
secrets service the store is nil and the profile's account is used. `Service` reads the account
again for every operation, also when the client is cached: an account that is
incomplete or cannot be read fails the operation, and one that changed builds a
new client.

**Which controller a record belongs to.** A controller is a BMC host and its
HTTPS port. `BMCEnrollment.Port` records that port (443 for ports 0 and 443
and for IPMI on 623; 623 for Redfish on 623), and enrollment, restore, certificate replacement and the renewal's DNS
name match a device on host and port (`bmcControllers` in
`pkg/app/bmc_controller.go`). An enrollment with no port is from before the port
was recorded. `BMCEnrollment.IPMIPort` marks a port that is the UDP port of an IPMI
service on a port of its own; it never matches the HTTPS port of the same number.
No HTTPS port is known for such a controller, so `NewAutoCertManager` refuses it
with `ErrInvalidConfig`, before enrollment stores an account or issues a
certificate. An IPMI profile on port 623 has its certificate replaced on 443. An
enrollment with no port matches only the controller on the standard port, and only when
it is the one such enrollment at the host and no profile puts a controller on
another port there. Any other match is refused; naming the device enrolls it
again and records the port. The pin and the TLSA records are kept under the
same HTTPS port. A stored account records its controller in the `controller`
field, written when enrollment stores the account and kept by rotation.
`App.BMCCredentialStore` releases an account that names its controller without
listing any record. An account under a bare address that names none is compared with
the devices and profiles once: the store remembers, in memory, a keyed digest of the
user name and password that passed, and compares again when they change or the daemon
restarts. It does not write the owner to the record, because the store has no
conditional write and the owner could undo a rotation. A refusal is not remembered.
Such an account is refused
while a profile or an enrollment puts a controller on another port at that
address; a device enrolled on 443 does not settle it, because enrollment stamps
the port also when it stored no account. Both refusals are the caller's precondition: REST answers 409, gRPC
`FailedPrecondition`. The operator's procedure is in
[user.md](user.md#one-address-several-controllers).

Compatibility: `credentialRecord` is the on-disk contract for stored
credentials; changing its field names breaks every stored credential. A record
without `pending` has no unfinished rotation. `Put` writes the whole record: one
given without a pending password drops a stored one.
`MarshalCredentials` returns plaintext bytes that **the caller must zero** after
the store write — the doc comment says so and `UnmarshalCredentials` zeroes its
input unconditionally via `defer zero(b)`.

## 8. Protected memory

Non-negotiable, and enforced by signature rather than convention:

- `UserManager.CreateUser` and `SetUserPassword` take `*memguard.MemoryEnclave`. Raw
  `string`/`[]byte` passwords are deliberately absent from the interface.
- `CertificateManager.ReplaceWebCertificate` takes `certPEM []byte` and
  `keyPEM *memguard.MemoryEnclave`.
- `PasswordGenerator` is `func() (*memguard.MemoryEnclave, error)`;
  `GenerateRandomPassword(n)` returns one. `DefaultPasswordLength` is `20`; the
  alphabet is `[A-Za-z0-9]` only, because BMC firmware routinely mangles
  punctuation.
- `Credentials.Password` is a `*memguard.MemoryEnclave`; `Credentials` itself
  has `Destroy`, `IsAlive` and `Clone`.
- `Service.ReplaceWebCertificate` copies the caller's `keyPEM` into a fresh
  `memguard.MemoryEnclave` and destroys it on return — and its doc comment states that
  it does **not** scrub the caller's slice. Callers own that.
- Intermediate `[]byte` buffers (PEM bundles, multipart bodies) are zeroed
  immediately after `httpClient.Do` returns.

## 9. Concurrency

- `Service.clients` is a map guarded by `cacheMu`. `clientFor` reads the profile's
  configuration on every call and uses the cached client only while its endpoint
  and account are the current ones; otherwise it builds a client without the
  mutex and stores it under it. It closes its own client when another caller
  stored one of the same settings first, and closes it and reads the profile
  again when the cache entry changed to other settings or was invalidated
  meanwhile, so a client of an older account never replaces a newer one.
  `Service.builds` tracks the `clientFor` calls that read a configuration or
  build a client, per profile, and only those: `Invalidate` marks its own
  profile's builds stale, so their clients are closed and rebuilt from the
  current configuration, and leaves other profiles' builds alone.
- `Invalidate`, `Close` and a `clientFor` that replaces a client take it out of
  the map under the mutex, so exactly one of them closes each client; a
  replacement cached while `Close` runs stays cached. An operation holds its
  client from `clientFor` until `release`, and a client that left the map is
  closed only after its last operation, so an operation overlapping an
  invalidation or a changed account finishes on the client it started with and
  never sees `ErrClientClosed`. `Invalidate` and `Close` wait for that.
  `clientFor` does not: it closes an idle replaced client itself and leaves a
  busy one to a goroutine, tracked in `Service.replaced` so that `Close` waits
  for it. No mutex is held across a network dial, that wait or a client close.
- `ipmiClient` is shared by every caller of a profile, so its lifecycle is
  locked in two layers. `openMu` serialises lazy establishment (`ensureOpen`,
  `ensureRedfishClient`), so concurrent first callers open exactly one RMCP+
  session. `opMu` is an `RWMutex`: every operation holds it for reading from
  `acquire` / `acquireRedfish` until it returns, and `Close` flips `closed`,
  then holds it for writing while it tears down the session and the Redfish
  delegate — so `Close` waits for in-flight operations, and an operation never
  has its session pulled out from under it. Helpers reached from an operation
  (`readFRU`, `hardwareIdentity`, `resolveSOLPayloadInstance`) run under the
  caller's read lock and never acquire again. A `SOLSession` returned by
  `Console` keeps using the client's RMCP+ session, so it holds the read pin
  until its first `Deactivate` (`releasePin`, once); `Close` deactivates every
  console still open before taking the write lock, so closing the client never
  waits on a console its owner forgot. Below the client, `rmcpSession.Send`
  holds `exchangeMu` across the write-then-read of one command — the RMCP+
  session has no request correlation (`rqSeq` is fixed) — and
  `unwrapResponse` rejects a datagram whose command or netFn does not answer
  the request (`ErrResponseMismatch`), so concurrent IPMI commands on the
  shared client are serialised per exchange and a crossed response is an
  error rather than another command's data; `rebindForSOL` swaps the socket
  under the same lock. An active console is the exception: its receive loop
  owns the socket's reads (which is why `openSOLConsole` in `pkg/bootstrap`
  and the CLI console open a client dedicated to the console), and
  `Deactivate` waits for the loop to return (`loopDone`) before it sends
  Deactivate Payload, so that command's response is not swallowed. The console
  takes a packet only when it belongs to its session, is protected as the
  session agreed, and has a newer session sequence number than the last one
  taken; `Deactivate` takes only the answer to its own command. When the reader
  falls behind, the loop goes on taking the BMC's acknowledgements and leaves
  the output it has no room for unacknowledged, so the BMC sends it again.
  The IPMI-derived hardware identity is an `atomic.Pointer`
  filled with `CompareAndSwap` (§10).
- `AutoCertManager` guards `resolveBackends`, `Backend()` and `Close()` with a
  `sync.Mutex`. Its lazily-built managers are shared once resolved.
- The cert-backend factory registry is guarded by a `sync.RWMutex`;
  `RegisterCertFactory` replaces an existing entry for the same backend and
  ignores a nil factory.
- `MemoryStore` uses a `sync.RWMutex`.
- `quirks.registry` is built once in `init()` and read-only thereafter.
- `ipmiClient.closed` is an `atomic.Bool`; every method checks it first.
- `SOLSession` is an `io.ReadWriteCloser` — a single long-lived stream, not
  safe to fan out.

## 10. Vendor quirk resolution

`ResolveIdentity(Identity{Manufacturer, Model, PartNumber})`, case-insensitive
and whitespace-trimmed on every field:

1. board-specific entries for that manufacturer whose non-empty `model` key
   is a **substring** of `Model` (so `x10sdv` matches `X10SDV-TP8F`) **or**
   whose non-empty `partNumberPrefix` is a **prefix** of `PartNumber` (so
   `sys-5018d-fn` matches `SYS-5018D-FN8T-AS001` on firmware that serves the
   placeholder `Model: Super Server`). The most specific wins: a `model` key
   **equal** to `Model` beats a substring or prefix hit, then the longer
   matching key; declaration order only breaks exact ties
2. the manufacturer-wide entry (no model or part-number key)
3. `Default()`

`Resolve(manufacturer, model)` is `ResolveIdentity` with an empty
`PartNumber`. The returned `Quirk.Key` names the winning entry
(`supermicro/x10sdv`, `supermicro`, `default`, …); `redfishClient` logs it at
`Info` once when discovery caches the identity, and `ipmiClient` logs its
own resolution — manufacturer from the Get Device ID IANA number, model and
part number from the FRU — once when `hardwareIdentity` first caches it
(`manufacturerName` is that identity's `Manufacturer` field).

`Vendor.ManufacturerString()` supplies the canonical Redfish
`System.Manufacturer` key: `Supermicro`, `Dell Inc.`, `HPE`, `Lenovo`; `""` for
`VendorUnknown` and `VendorGeneric`, which resolve to `Default()`.

Vendor detection (`classifyVendor`) reads the service root's standardized
`Vendor` field first, matching lower-cased substrings
(`supermicro`, `dell`, `hpe`, `hewlett`, `lenovo`); falls back to `Oem`
extension keys (`Supermicro`, `Dell`, `Hpe`, `Hp`, `Lenovo`) — which is what
rescues X10 ATEN firmware that omits `Vendor` entirely; and returns
`VendorGeneric` when the root parses with a `RedfishVersion` but no vendor
signal, `VendorUnknown` otherwise.

`recommendedCertBackend` maps `supermicro` → `smc-cgi` and everything else →
`redfish`.

**Adding a board is a data-only change**: one entry in
`pkg/quirks/registry.go`. No control-path edits.

## 11. Test strategy

| Layer | Location | Covers |
|---|---|---|
| Unit | `pkg/bmc/*_test.go`, `pkg/bmc/smc/*_test.go`, `pkg/bmc/credentials/*_test.go`, `pkg/quirks/quirks_test.go` | Config validation, factory dispatch, vendor classification, quirk resolution, cert-backend selection and fallback, virtual-media dispatch, rotation state machine, credential marshalling, SDR/FRU parsing, RMCP+ framing |
| Unit (CLI) | `pkg/cli/commands/bmc/*_test.go` | Flag validation, mode conflict, standalone config construction, enroll option tri-state |
| Unit (API) | `pkg/webservice/v1/bmc/*_test.go`, `pkg/api/mcp/bmc_dispatch_test.go`, `pkg/api/daemon/quic_dispatch_guard_test.go` | Handler status codes, MCP tool dispatch, QUIC opcode routing |
| Unit (SDK parity) | `pkg/api/daemon/bmc_{quic,mcp,embedded}_sdk_test.go` (drivers in `bmc_sdk_parity_test.go`) | Every `BMCService` method through the SDK's QUIC, MCP and embedded adapters against the daemon's handlers; the gRPC scope and not-found refusals |
| Unit (simulators) | `test/integration/bmc/vbmc/main_test.go`, `pkg/bmc/rmcpsim/simulator_test.go` | The harness's own simulators: vBMC config loading and Redfish identity routes (httptest), the RMCP+ responder's handshake, credential rotation, IPMI handlers and malformed-packet silence (127.0.0.1 UDP). Untagged; `make test` runs them through `TEST_UNIT_PKGS` |
| Integration | `test/integration/bmc/` | Real containerized vBMC responders |

Make targets: `make test-bmc` (runs `./pkg/bmc/...`,
`./pkg/app/bmc_cert_test.go`, `./pkg/cli/commands/bmc/...`),
`make coverage-bmc`, `make integration-test-bmc` (drives
`build/docker/devcontainer/run-integration-tests.sh bmc`).

**Fault-injection seams**, for anyone writing a test:

- `newBMCClient` in `pkg/cli/commands/bmc/standalone.go` is a package-level
  `var` specifically so tests can inject a `MockClient`.
- `bmc.MockClient` (`pkg/bmc/mock.go`) implements the full `Client` interface.
- `runEnroll` takes a `bmcEnroller` parameter; a non-nil value bypasses SDK
  construction entirely.
- `enrollCore` (`pkg/app/bmc_enroll.go`) is a struct of function fields —
  `certFetcher`, `certIssuer`, `pinUpdater`, `credStore`, `dnsRegister`,
  `danePublish`, `deviceLoader`, `deviceSaver`. Every one is individually
  replaceable, and several are documented as "may be nil", which is how the
  skip-with-reason step outcomes get exercised.
- `RotationOptions` takes an injectable `PasswordGenerator` and
  `UserManagerFactory`.
- `credentials.SecretsService` is a narrowed interface with a compile-time
  assertion (`var _ SecretsService = (baasservice.SecretsService)(nil)`), so a
  fake needs six methods rather than the full QuicBaaS surface.

**Integration tests must not use `httptest` or in-process doubles.** Two vBMC
flavors run beside the devcontainer on the shared compose network:
`vbmc-supermicro` (`VBMC_VENDOR=Supermicro`; Redfish HTTPS + ATEN CGI + IPMI
RMCP+) and `vbmc-dell` (`VBMC_VENDOR=Dell`; Redfish HTTPS + IPMI RMCP+). Both
serve HTTPS on `8443` and IPMI RMCP+ on UDP `6230`, expose `GET /debug/stats`
for counter assertions and `GET /healthz` for liveness. Helpers:
`bmctest.WaitForReady`, `bmctest.ConfigFor`, `bmctest.WithDNSCert`,
`bmctest.GetStats`, flavors `bmctest.VBMCFlavorSupermicro` /
`VBMCFlavorDell`.

vBMC does **not** simulate firmware operations, the SEL, sensor data records,
persistent storage, virtual media, or a full UEFI boot sequence. It is not a
substitute for hardware validation.

**Parity gap.** `conventions/feature-docs.md` §4 requires every `cli.md` verb to
have a `CommandDefinition` in the integration parity suite. **No
`CommandDefinition` type exists anywhere in this repository**; the
name appears only in documentation. The requirement is unmet
repo-wide, not specifically for BMC.

## 12. `pkg/bmc/attestation` — scaffolding, not a capability

The package defines `AttestationProvider`, `Evidence`, `EvidenceMetadata`,
`Measurement`, `Policy`, `VerifyResult`, `Verifier`, `Target`, a
`ProviderFactory` registry (`Register`, `NewProvider`, `DetectVendor`), and
three backends: `dell.RedfishBackend`, `hpe.ILOBackend`,
`supermicro.StubBackend`.

**Nothing outside the package imports it.** The three backends are stubs: every
operation returns `ErrNotImplemented` (Dell, HPE) or
`ErrAttestationUnsupported` (Supermicro, whose tool needs a board with a
hardware root of trust). Treat the package as a design placeholder; it has no CLI, no route, and no
transport. Design note: [`docs/architecture/bmc-attestation.md`](../architecture/bmc-attestation.md).

## 13. Observability

Structured events emitted by this feature:

| Event | Emitted by | Fields |
|---|---|---|
| `bmc: vendor probe complete` | `VendorProbe.Detect` | `address`, `vendor`, `redfish_version` |
| `bmc: autocert: resolved backend` | `AutoCertManager.resolveBackends` | `vendor`, `requested`, `resolved`, `has_fallback` |
| `bmc: autocert: primary backend unsupported, trying fallback` | `ReplaceWebCertificate` | `primary`, `fallback`, `error` |
| `bmc: autocert: fallback backend succeeded` | same | `backend` |
| `bmc: created Redfish fallback client for virtual media` | `ipmiClient.ensureRedfishClient` | `address` |
| `bmc: failed to close duplicate client`, `bmc: failed to close stale client`, `bmc: failed to close replaced client` | `Service.clientFor` | `profile_id`, `error` (warn) |
| `bmc: failed to close invalidated client` | `Service.Invalidate` | `profile_id`, `error` (warn) |
| `bmc: rotation: new password stored as pending, applying to BMC` | `RotateOnce` | `name`, `slot` |
| `bmc: rotation: verified` | `RotateOnce` | `name`, `slot` |
| `bmc: rotation: nothing changed, pending password dropped` | `RotateOnce` | `name`, `slot`, `cause` |
| `bmc: rotation: not finished, current and pending password kept` | `RotateOnce` | `name`, `slot`, `cause` |
| `bmc: credential: state changed` | `CredentialSettler.Settle` | `name`, `profile_id`, `state` |
| `bmc: credential: store failed while settling` | same | `name`, `error` |
| `bmc-cert-init: no BMC TLS management configured; skipping` | `initBMCCertManagement` | — |
| `bmc-cert-init: BMC TLS management initialized` | same | `device_id`, `node_id`, `backend` |
| `BMC gRPC service initialized and registered successfully` | `pkg/api/daemon/daemon.go` | — |
| `BMC gRPC enroller wired` / `BMC gRPC restorer wired` | same | — |
| `BMC REST enroller wired` | same | — |
| `BMC management routes registered` | `rest_service.go` | — |

**Absence of the two `autocert:` lines means `AutoCertManager` was never
constructed for that BMC** — check that `certificate:` and `key:` are both
populated.

**Platform events.** The daemon publishes the state of a stored credential on
its event stream with the source `bmc.credential` (`bmc_credential_events.go` in
`pkg/api/daemon`). The metadata is `credential`, `address`, `profile_id` and
`state`; no event carries a password.

| `state` | Severity | Published when |
|---|---|---|
| `uncertain` | warning | the first operation after an unfinished rotation, or after a restart, finds a pending password |
| `refused` | critical | the controller refused both passwords |
| `settled` | info | one password signed in and is the current one |

The audit record for the trust lifecycle is `app.BMCEnrollResult.Steps` and
`app.BMCRestoreResult.Steps` (surfaced through the SDK as
`bmcsvc.EnrollResult` / `bmcsvc.RestoreResult`), persisted in condensed form on
`Device.BMCEnrollment`. `BMCEnrollStep.Detail` is documented as never
containing secret material.

**Never log:** BMC passwords, `MediaSpec.Password`, TLS private key PEM,
`memguard.MemoryEnclave` contents, or the marshalled `credentialRecord`.

---

## Validating the X10 certificate upload on hardware

The hardware procedure that validates the Supermicro ATEN CGI certificate upload (`pkg/bmc/smc`) against a real X10 BMC.

### Purpose

platformd replaces the web certificate of a Supermicro X10 BMC through
the vendor's CGI endpoints (`pkg/bmc/smc/cgi_cert.go`). An operator
follows this runbook to confirm that flow against one board and firmware
version before relying on it, that is, before setting `backend: smc-cgi`
for BMCs in production.

### Why the gate exists

`pkg/bmc/smc/` implements the five-step ATEN CGI cert upload flow
(login -> upload_ssl -> SSL_VALIDATE -> BMC_reset -> logout) based on
publicly documented behavior. The devcontainer vBMC responder
(`test/integration/bmc/vbmc`) stubs the same endpoints but is **not** a
byte-for-byte replica of ATEN firmware. Firmware revisions vary;
undocumented quirks (multipart boundary handling, cookie scope,
validate-response shape) can break the flow against specific hardware.

Two fields of `bmc.Config` (`pkg/bmc/config.go`) decide whether the CGI
backend is used:

- `Backend` (`backend: smc-cgi` in platformd's `bmc:` block) selects it
  explicitly. This is the setting this procedure uses.
- `AllowCGIFallback` (default `false`) lets `auto` mode select it when
  the BMC is detected as Supermicro. While it is `false`, `auto` fails on
  such a BMC with `ErrAutoCertCGIGated`. In platformd's `bmc:` block the key is
  `allowcgifallback`; the loader ignores the spelling `allow_cgi_fallback`.

A device profile carries neither field. `platformctl bmc cert replace`
therefore always runs in `auto` mode, with `--profile-id` as well as with
`--bmc-host`, and answers `ErrAutoCertCGIGated` for a Supermicro BMC.
The CGI flow runs when platformd provisions or renews the BMC named in
its own `bmc:` block.

### Hardware requirements

- Supermicro X10 generation board with ATEN BMC firmware
  - X10SDV-TP8F, X10SDV-4C-7TP4F, or similar
  - BMC firmware 3.x or 4.x (platform variations expected)
- Network-reachable BMC over HTTPS (port 443)
- BMC administrator credentials
- An ACME issuer platformd can reach: the `bmc:` block requires
  `certificate.acme.challenge: dns-01`
- Certificates the BMC will accept
  - Standard RSA-2048 or ECDSA P-256 leaves with valid SANs
  - CN / SAN matching the BMC's hostname or IP

### Validation procedure

#### 1. Capture the baseline

Before touching anything, record the BMC's current state so you can
restore after testing:

```bash
# Export the current BMC cert (will be overwritten during test)
openssl s_client -connect <bmc-ip>:443 -showcerts </dev/null 2>/dev/null \
    | openssl x509 -outform PEM > /tmp/bmc-orig.pem
```

Note the board model and the BMC firmware version shown in the BMC web UI.

#### 2. Build the vBMC

```bash
# From the repository root: build the vBMC harness binary
go build -o /tmp/vbmc ./test/integration/bmc/vbmc
```

#### 3. Dry-run against the vBMC first

Confirm platformd's CGI path works against the well-behaved vBMC
before pointing it at real hardware. Start the vBMC on a local port:

```bash
VBMC_HTTPS_ADDR=:28443 VBMC_VENDOR=Supermicro /tmp/vbmc &
```

Point the `bmc:` block of a test platformd at it, then start that
platformd. The username and password are the ones the vBMC was started
with (`VBMC_IPMI_USER`, `VBMC_IPMI_PASSWORD`):

```yaml
bmc:
  address: 127.0.0.1
  port: 28443
  username: <bmc-user>
  password: "kms://<path>"
  protocol: redfish
  backend: smc-cgi
  certificate:
    acme:
      challenge: dns-01
  key:
    algorithm: ECDSA
```

At boot platformd issues a certificate and uploads it when the BMC does
not already carry the configured one, and logs
`bmc-cert-init: issued initial BMC certificate`. A failure is logged as
`bmc-cert-init: initial certificate provisioning failed` and does not
stop platformd; the renewal sweep tries again.

```bash
curl -sk https://127.0.0.1:28443/debug/stats
# Expect: "cert_replace": 1, "reset": 1

# Confirm the vBMC now serves the new cert
openssl s_client -connect 127.0.0.1:28443 -showcerts </dev/null 2>/dev/null \
    | openssl x509 -subject -issuer -noout
```

If this fails against the vBMC, **stop** -- fix the platform code
before touching hardware.

#### 4. Capture a HAR trace of the platform's CGI flow

Record the exact wire bytes platformd sends so you can diff against
real-hardware behavior. Restart the vBMC, put a reverse proxy in front of
it, set `port: 28444` in the `bmc:` block and restart platformd:

```bash
mitmdump --mode reverse:https://127.0.0.1:28443 -p 28444 --ssl-insecure \
    --set hardump=/tmp/vbmc-baseline.har
```

platformd must trust the certificate the proxy presents. Save
`/tmp/vbmc-baseline.har` as the reference platform behavior. The trace
holds the BMC password and the uploaded private key: use test
credentials, and store it accordingly.

#### 5. Run against the real X10

Set `address`, `port: 443` and the credentials of the real BMC in the
`bmc:` block, keep `backend: smc-cgi`, and restart platformd. Keep its log
for the record.

#### 6. Verify success

Expected outcomes:

- [ ] platformd logged `bmc-cert-init: issued initial BMC certificate`
- [ ] BMC web UI responds on HTTPS after the reset (platformd polls
      for up to 5 minutes)
- [ ] New cert is served on next TLS handshake:

      ```bash
      openssl s_client -connect <bmc-ip>:443 -showcerts </dev/null 2>/dev/null \
          | openssl x509 -subject -issuer -noout
      # Expect: the BMC's subject and your ACME CA as the issuer
      ```

- [ ] Browser to `https://<bmc-ip>/` shows a valid cert chain
      anchored at your ACME CA
- [ ] IPMI over LAN still works (the cert swap must not have
      disrupted IPMI users):

      ```bash
      ipmitool -H <bmc-ip> -U ADMIN -P <pwd> chassis status
      ```

If any check fails, capture the HAR trace of the real interaction
(via mitmproxy on the platformd host) and diff against the vBMC
baseline from step 4. The diff identifies the firmware quirk to
handle in `pkg/bmc/smc/cgi_cert.go`.

#### 7. Record the firmware variant

In your own change record, note:

- Board model
- Firmware version
- Validation date + operator
- Any deviations from the platform's canonical flow (even if
  tolerated -- document them so regressions are detectable)
- HAR diff attached or linked if there were any

#### 8. Enable it for the validated firmware

Once a firmware version passes all checks, set `backend: smc-cgi` in the
`bmc:` block of each node whose BMC runs it:

```yaml
bmc:
  backend: smc-cgi
```

Removing the setting returns the node to `auto` mode, which fails with
`ErrAutoCertCGIGated` on a Supermicro BMC.

### Failure taxonomy

| Symptom | Likely cause | Next step |
|---|---|---|
| login.cgi returns 401 with a valid SID cookie anyway | Some ATEN firmware issues SID eagerly; check if upload_ssl still works | Fix is a successful-despite-401 tolerance in `smc/cgi_cert.go:login` |
| upload_ssl.cgi returns 500 or HTML error page | Firmware rejected the PEM format (expects DER? expects specific newline encoding?) | Capture HAR; compare multipart body byte-for-byte to vBMC baseline |
| SSL_VALIDATE returns 404 | Firmware doesn't implement this op -- already handled with tolerance in code (`ErrValidateFailed` with 404 status is swallowed) | Verify the tolerance is firing; if not, the response shape differs |
| BMC_reset.cgi returns 200 but BMC doesn't actually reset | Firmware requires a different CGI endpoint or a full IPMI cold-reset | Add a fallback via IPMI cold-reset when CGI reset doesn't produce a TLS disconnect within N seconds |
| New cert served but chain is broken | BMC stripped intermediates during validation | Send leaf-only; have platformd pre-chain at a trusted anchor the BMC already knows |
| IPMI stops working after cert swap | Firmware regenerates IPMI auth keys on cert change | Re-run `platformctl bmc user update-password` to restore known credentials |

### If validation fails

1. Open an issue with the exact firmware version and the HAR diff,
   with credentials and the private key removed
2. Do not set `backend: smc-cgi` for BMCs on that firmware
3. After a code fix, repeat the procedure from step 3

### Non-goals

- This procedure does not cover IPMI user management
  (`pkg/bmc/ipmi_user.go`)
- It does not cover other vendors' BMCs, which use the Redfish
  `CertificateService`

---

## 14. Related

- [architecture.md](architecture.md) · [api.md](api.md) · [cli.md](cli.md) · [user.md](user.md)
- [`docs/daemon/api.md`](../daemon/api.md) — transports, QUIC opcodes, status bytes, authorization
- [`docs/bmc/architecture.md`](architecture.md#bmc-tls-certificates) — the certificate lifecycle
- [`docs/architecture/vendor-quirks.md`](../architecture/vendor-quirks.md) — the quirk registry design note
- [`docs/device/`](../device/) — device templates and profiles
- [`docs/bootstrap/`](../bootstrap/) — the orchestrator that enrolls at phase 5a
