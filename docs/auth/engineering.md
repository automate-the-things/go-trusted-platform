# Platform Authentication — Engineering Contract

> **Status: NORMATIVE** · Scope: `pkg/auth/` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

---

## 1. Package layout

`pkg/auth/` — five non-test files. There is nothing else in the package.

| File | Holds |
|---|---|
| `doc.go` | Package documentation |
| `interface.go` | `IdentityField`, `Identity`, `Authenticator`, `MTLSConfig`, `MTLSOption`, the seven options, `DefaultMTLSConfig` |
| `mtls.go` | `MTLSAdapter` and its two constructors |
| `validator.go` | Free-function X.509 and TCG validators |
| `errors.go` | Sixteen typed errors |

Everything else described in this folder lives outside `pkg/auth` and is
inventoried in [architecture.md](architecture.md) §4.

## 2. Exported surface — `pkg/auth`

### Identity fields

```go
type IdentityField int

const (
    IdentityFieldEmail IdentityField = iota  // "email"
    IdentityFieldCN                          // "cn"
    IdentityFieldSerialNumber                // "serial_number"
    IdentityFieldSubjectDN                   // "subject_dn"
    IdentityFieldOrganization                // "organization"
    IdentityFieldOrganizationalUnit          // "organizational_unit"
)

func (f IdentityField) String() string // unlisted values render as "unknown"
```

`extractFromField` maps them to, respectively: first email SAN,
`Subject.CommonName`, `Subject.SerialNumber`, `Subject.String()`, first
`Subject.Organization`, first `Subject.OrganizationalUnit`.

### Identity

```go
type Identity struct {
    ID              string
    TenantID        string
    UserID          string  // empty until IAM resolution; pkg/auth never sets it
    Email           string
    Name            string  // Subject.CommonName
    CertFingerprint string  // lowercase hex SHA-256 of cert.Raw
    CertExpiry      time.Time
    IssuedAt        time.Time // cert.NotBefore
    Issuer          string    // Issuer.CommonName
    SerialNumber    string    // cert.SerialNumber.Text(16)
    Attributes      map[string]string
}

func (i *Identity) IsExpired() bool
func (i *Identity) TimeUntilExpiry() time.Duration
```

`Attributes` is populated, when present, with `subject_serial`, `organization`,
`organizational_unit`, and `dns_names` (comma-joined).

**`CertFingerprint` is plain lowercase hex, not colon-separated.** An unexported
`formatFingerprint` produces the uppercase colon form and is not reachable from
outside the package.

### The interface

```go
type Authenticator interface {
    Authenticate(ctx context.Context, clientCert *x509.Certificate) (*Identity, error)
    ValidateChain(ctx context.Context, certs []*x509.Certificate) error
    ExtractIdentity(cert *x509.Certificate) (*Identity, error)
    ExtractTenant(cert *x509.Certificate) (string, error)
}
```

`*MTLSAdapter` is the only implementation in this repository.
`MTLSAuthenticator` in `pkg/proxy/authchain.go` is a narrower one-method seam over the same type
(`var _ MTLSAuthenticator = (*auth.MTLSAdapter)(nil)`).

### Configuration and options

```go
type MTLSConfig struct {
    TrustedRoots       *x509.CertPool
    RequireRevocation  bool
    RevocationEndpoint string
    IdentityField      IdentityField
    TenantField        IdentityField
    DefaultTenant      string
    ValidateIDevID     bool
    RequireClientAuth  bool
}

type MTLSOption func(*MTLSConfig)

func WithTrustedRoots(roots *x509.CertPool) MTLSOption
func WithRequireRevocation(endpoint string) MTLSOption   // sets RequireRevocation = true
func WithIdentityField(field IdentityField) MTLSOption
func WithTenantField(field IdentityField) MTLSOption
func WithDefaultTenant(tenant string) MTLSOption
func WithIDevIDValidation(enabled bool) MTLSOption
func WithRequireClientAuth(required bool) MTLSOption

func DefaultMTLSConfig() *MTLSConfig
```

`DefaultMTLSConfig` returns `IdentityField: IdentityFieldEmail`,
`TenantField: IdentityFieldOrganizationalUnit`, `RequireClientAuth: true`, and zero
values for everything else — **notably `TrustedRoots: nil` and
`RequireRevocation: false`**.

`TenantField`, `DefaultTenant`, `RequireClientAuth` and `RevocationEndpoint` are
stored and never read inside `pkg/auth`. The tenant is always the first subject
OU, so `WithTenantField` and `WithDefaultTenant` have no effect.
`RequireClientAuth` is advisory for the caller
building its `tls.Config`; `RevocationEndpoint` is recorded but the revocation
check goes through the CA, not that URL.

### The adapter

```go
type MTLSAdapter struct { /* logger, ca, config */ }

func NewMTLSAdapter(
    logger *logging.Logger,
    ca quicbaasca.CACertificateAuthority,
    opts ...MTLSOption,
) (*MTLSAdapter, error)

func NewMTLSAdapterFromRoots(
    logger *logging.Logger,
    roots *x509.CertPool,
    opts ...MTLSOption,
) (*MTLSAdapter, error)

func (m *MTLSAdapter) Authenticate(ctx context.Context, cert *x509.Certificate) (*Identity, error)
func (m *MTLSAdapter) ValidateChain(ctx context.Context, certs []*x509.Certificate) error
func (m *MTLSAdapter) ExtractIdentity(cert *x509.Certificate) (*Identity, error)
func (m *MTLSAdapter) ExtractTenant(cert *x509.Certificate) (string, error)
func (m *MTLSAdapter) Config() *MTLSConfig
func (m *MTLSAdapter) SetTrustedRoots(roots *x509.CertPool)
func (m *MTLSAdapter) String() string
```

`quicbaasca` is `github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ca`.

- `NewMTLSAdapter` requires a non-nil logger (`ErrNilLogger`) **and** a non-nil
  CA (`ErrNilCA`). When no `WithTrustedRoots` was supplied it calls
  `ca.CABundleCertPool()`; **on error it logs a warning and leaves the pool
  nil** — it does not fail. Such an adapter refuses every certificate with
  `ErrMissingTrustedRoots` until roots are set.
- `NewMTLSAdapterFromRoots` requires a non-nil logger and a non-nil pool
  (`ErrMissingTrustedRoots`), sets `TrustedRoots` **after** applying options
  (so `WithTrustedRoots` is overridden), leaves `ca` nil, and rejects
  `RequireRevocation` with `ErrRevocationRequiresCA`.
- `SetTrustedRoots` mutates the shared `*MTLSConfig` **without a lock**. Do not
  call it while requests are in flight.
- `Config()` returns the live pointer, not a copy. Mutating it mutates the
  adapter.

### Free-function validators (`validator.go`)

```go
func ValidateCertificate(ctx context.Context, cert *x509.Certificate, roots *x509.CertPool) error
func ValidateIDevID(ctx context.Context, cert *x509.Certificate) error
func ValidateIAK(ctx context.Context, cert *x509.Certificate) error

func HasKeyUsage(cert *x509.Certificate, usage x509.KeyUsage) bool
func HasExtKeyUsage(cert *x509.Certificate, usage x509.ExtKeyUsage) bool
func HasAnyExtKeyUsage(cert *x509.Certificate, usages ...x509.ExtKeyUsage) bool
func RequireExtKeyUsage(cert *x509.Certificate, usage x509.ExtKeyUsage) error

func IsClientAuthCertificate(cert *x509.Certificate) bool  // ClientAuth or Any
func IsServerAuthCertificate(cert *x509.Certificate) bool  // ServerAuth or Any
func IsCACertificate(cert *x509.Certificate) bool
func IsExpired(cert *x509.Certificate) bool                // nil ⇒ true
func IsNotYetValid(cert *x509.Certificate) bool            // nil ⇒ true
func ValidityRemaining(cert *x509.Certificate) time.Duration // nil ⇒ 0
```

The TCG OIDs are unexported package variables:

| Name | OID | Meaning |
|---|---|---|
| `oidTCGIDevID` | `2.23.133.5.4.2` | TPM 2.0 IDevID certificate |
| `oidTCGIAK` | `2.23.133.5.4.1` | TPM 2.0 IAK certificate |
| `oidTCGManufacturer` | `2.23.133.2.1` | TPM manufacturer |
| `oidTCGModel` | `2.23.133.2.2` | TPM model |
| `oidTCGVersion` | `2.23.133.2.3` | TPM version |

`ValidateIDevID` requires `KeyUsageDigitalSignature`, then accepts either the
IDevID OID **or**, as a fallback, any of manufacturer/model/version. `ValidateIAK`
requires `KeyUsageDigitalSignature`, then the IAK OID **or**, as a fallback,
manufacturer alone. Both fallbacks are looser than the TCG profile; a caller
needing the strict form must inspect `cert.Extensions` itself.

## 3. Invariants

1. **`Authenticate` order is fixed**: nil check → `NotBefore` → `NotAfter` →
   chain (a nil `TrustedRoots` is `ErrMissingTrustedRoots`) → revocation (only if
   `RequireRevocation`) → IDevID (advisory) → identity → tenant. Reordering
   changes which error a caller sees for a doubly-invalid certificate.
2. **Chain verification requires `ExtKeyUsageClientAuth`.** Both
   `validateCertificate` and `ValidateChain` set
   `KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}`. A
   server-auth-only certificate fails with `ErrChainValidationFailed` even
   though its chain is sound.
3. **`ValidateChain` treats `certs[0]` as the leaf** and every later element as
   an intermediate. `Authenticate` gets the leaf alone and passes no
   intermediates, so they must be in `TrustedRoots`. It does **not** check dates itself beyond
   `CurrentTime: time.Now()` inside `Verify`.
4. **`ExtractIdentity` never returns a nil identity with a nil error.** If the
   configured field is empty it falls back (email → CN → `Subject.SerialNumber`
   → first DNS SAN) and returns `ErrIdentityNotFound` when all are empty.
5. **`ExtractTenant` returns `Subject.OrganizationalUnit[0]`** regardless of
   `TenantField` and `DefaultTenant`. With no OU, or with an empty first OU, it
   returns `ErrTenantNotFound`.
6. **`Authenticate` sets `Identity.TenantID`; `ExtractIdentity` does not.**
   Calling `ExtractIdentity` directly yields an identity with an empty tenant.
7. **`Identity.UserID` is never populated by this package.** It exists for the
   IAM resolution step that happens elsewhere.
8. **`MTLSAdapter` is safe for concurrent reads** — `Authenticate`,
   `ValidateChain`, `ExtractIdentity`, `ExtractTenant` do not mutate. It is
   **not** safe against a concurrent `SetTrustedRoots`.
9. **The adapter performs no I/O except the optional CA call** in
   `checkRevocation`.

## 3b. Admin claim and route-level authorization

> Architecture: [architecture.md §6b, §6c](architecture.md).

### Package layout

| File | Holds |
|---|---|
| `pkg/webservice/v1/adminclaim/service.go` | `Service` — the ceremony's business logic; `FIDO2Ceremony`, `FactorLister`, `TokenIssuer` seams; `PeerCertificates` |
| `pkg/webservice/v1/adminclaim/proof.go` | `LoadTrustAnchor`, `verifyAdminCertificate`, `verifyChallengeSignature` |
| `pkg/webservice/v1/adminclaim/anchor.go` | `WriteTrustAnchor` — writes the claim trust anchor from the CA chain when the embedded server has not, after it proves that the chain issued the admin certificate (`ErrAnchorChainRejected` otherwise) |
| `pkg/webservice/v1/adminclaim/store.go` | `secretStore` — single-use, TTL'd, capped nonce/claim-token store |
| `pkg/webservice/v1/adminclaim/handler.go` | `RestHandler` — HTTP binding only, plus `RegisterRoutes` |
| `pkg/webservice/v1/adminclaim/errors.go` | Typed errors |
| `pkg/webservice/v1/middleware/iam/guard.go` | `SessionGuard` — `RequireRoles`, `RequireAllRoles`, `RequireTenant`, `RequireOwnTenant`, `RequireOwnTenantOrSystem`, `RequireOwnTenantNameOrSystem` |
| `pkg/webservice/v1/middleware/adapter.go` | `Authenticator` — `AuthMiddleware` → `func(http.Handler) http.Handler` |
| `pkg/cli/commands/admin/` | `platformctl admin claim` / `claim-status`; the encoded key is held in `secure.Buffer` (memguard, mlocked) through the `xkms/secure` package of the quicbaas SDK and destroyed on return |

The handler holds **no** ceremony logic and the service holds **no** HTTP —
the boundary between a public interface and business logic.

### SDK consumption

Everything reaches auth capabilities through the quicbaas SDK:

| Need | Call |
|---|---|
| Is the admin claimed? Was a `fido2` factor revoked before? | `Security().Auth().Factors().List(ctx, "admin")` — one read answers both |
| WebAuthn registration | `Security().Auth().FIDO2().Begin/FinishRegistration` |

**The passkey is NOT enrolled via `Factors().Add`.** The WebAuthn registration
ceremony already write-through enrols the `fido2` factor; calling `Add` from
the client would duplicate or conflict with what the ceremony recorded. The
platform only *reads* through the factors surface.

Both calls are tenant-scoped through one helper
(`sdktransport.ContextWithTenant`) — the SDK ceremony structs carry no tenant
field, and an unscoped call fails closed in the SDK with `tenant is required`.

### Wiring

`serve.go` derives the trust anchor from the embedded server's own data
directory — `<quicbaas data-dir>/certs/ca-chain.crt` — rather than a separate
config key that could drift out of sync with the bundle it must validate.
`RegistryParams` carries it as `AdminTrustAnchorPath`, alongside
`FactorsSDKClient`. `HandlerRegistry.AdminClaimRestHandler()` returns `nil`
(routes unregistered) when any of them is absent.

It also returns `nil` — **before** looking at any dependency — when
`JWT.PlatformToken.Enabled` makes the broker validator the inbound seam.
The ceremony completes by minting a platform-local JWT, and that seam accepts
only broker-issued bearers, so a completed claim would hand the operator a
session every protected route rejects.
`HandlerRegistry.brokerTokenSeamEnabled()` answers from configuration alone, so
asking which seam is in force never builds the validator or its JWKS client.

`Router.authMiddleware()` resolves the one inbound auth seam: the broker
platform-token middleware when `JWT.PlatformToken.Enabled`, else the platform
JWT handler. The WebAuthn handler is never a candidate: its `Verify` is a
pass-through that authenticates nothing.

### Invariants

1. **Guards fail closed with no session.** Every `SessionGuard` method answers
   401 when `GetSessionFromContext` finds nothing, so mounting a guard without
   an authenticator ahead of it denies the route.
2. **`RequireTenant("")` denies everyone.** An unconfigured tenant guard
   cannot distinguish the system tenant from any other.
2b. **`RequireOwnTenant` has no system-tenant carve-out.** A handler that
   takes its target tenant from the URL is reachable only for the caller's
   own tenant, whoever they are. A request that names no tenant is admitted
   and resolves it from the verified session instead.
2c. **The claim ceremony is not offered when its session would be rejected.**
   `AdminClaimRestHandler` refuses registration under the broker seam (see
   Wiring above), so the ceremony never mints a credential the same server
   will not accept.
3. **Verification happens once.** `jwt.RestHandler.Verify` publishes the
   session; guards never re-parse a token. `jwt.Service.requestToken` is the
   single extraction point and accepts `Authorization: Bearer` (header wins,
   scheme REQUIRED) or the `jwt` / `token` cookie the console sends.
3b. **Resource handlers resolve identity from the session, not a token.**
   `IAMHandlers.getTenantID` reads `iam.GetSessionFromContext`. Anything that
   re-derives identity from raw request material can desync from the guard
   that authorised the request.
4. **`NewIAMRouter` returns an error** without a complete `Authorization`
   (all four guards); the caller leaves the routes unregistered.
5. **Role matching is exact and case-sensitive.** `administrator` does not
   satisfy `RequireRoles("admin")`.
6. **Claim secrets are single-use under concurrency.** `secretStore.redeem`
   is `sync.Map.LoadAndDelete`, so exactly one caller wins a race.
6b. **`secretStore.issue` reserves its slot atomically** — `outstanding.Add(1)`
   first, handed back on refusal or failure. The counter may momentarily read
   above the cap while losers give their slot back; the number of STORED
   entries never does.
6c. **Only `PeerCertificates[0]` is an mTLS proof.** TLS proves possession of
   the private key for the leaf alone; the rest of the list is a
   client-supplied chain.
6d. **The SPIFFE tenant segment is compared** against the operating tenant,
   so another tenant's `admin` cannot claim the system identity.
6e. **`FinishPasskey` holds `completing` across redeem → claimed-check →
   enrol → materialise**, and orders every fallible step BEFORE the
   irreversible SDK enrolment. The lock is process-local, so a multi-instance
   deployment refuses the ceremony (`ErrMultiInstanceUnsupported`).
6f. **`secretStore` is keyed by SHA-256 of the secret**, never the secret,
   so a claim token is not recoverable from the daemon's heap.
7. **`passkey/begin` peeks, `passkey/finish` redeems.** Begin must not spend
   a token finish still needs; finish spends it whatever the outcome.
8. **The ceremony is closed while a non-revoked `fido2` factor exists** for
   the admin — checked at every step, not only at the start. `Claimed()` is a
   statement about LIVE state, not history: removing the last factor
   re-opens the ceremony, which is the recovery path for a lost
   authenticator. See
   [architecture.md §6b.5](architecture.md).
8a. **A re-claim is never silent.** The listing that refuses a claimed
   identity in `FinishPasskey` is also the history the audit record is
   decided by, read once, before the enrolment adds the new passkey. Exactly
   one record is written per completed claim:
   - no revoked `fido2` factor → the routine INFO record
     `adminclaim: system admin claimed` (a first claim; other factor types
     do not count);
   - one or more revoked `fido2` factors → a `security_log` record, severity
     `High`, category `Access Control`, source `authentication`, whose
     `details` JSON carries `event: "adminclaim.reclaim"`, the identity,
     email, tenant, `claimed_at`, the new `credential_id` and
     `replaced_factors[]` (`enrollment_id`, `enrolled_at`, `revoked_at`);
   - an error-free but empty SDK answer (no listing) → the same record with
     `event: "adminclaim.reclaim_status_unknown"` and no replaced factors:
     nothing proves it is a first claim, so it is raised, not assumed.

   A listing that **fails** refuses the claim (the existing fail-closed
   path, before any enrolment), so a claim never completes with its audit
   decision unmade. The record goes through the platform's audit emitter,
   `logging.Logger.Security`. It is stored at level `SECURITY` and shown on
   the console's Platform → Logs page under that filter (see
   [daemon engineering §9](../daemon/engineering.md)).
9. **`RefreshToken` re-reads the user and mints from the store**, not from
   the presented token. `GenerateToken` derives `tenant_id`, `email` and
   `roles` from the user it is handed. A refresh therefore observes a
   revocation, and fails closed when the user is gone.
10. **The claim materialises the platform-local admin** with `common.ROLE_ADMIN`
   and the operating tenant. The platform user store is separate from the
   QuicBaaS IAM store and the console's `roles` claim is derived from the
   former; without this the claimed operator would sign in with no roles and
   every gated surface would refuse them.

### Test strategy

| Layer | Location | Covers |
|---|---|---|
| Ceremony | `pkg/webservice/v1/adminclaim/service_test.go` | Both proof paths, leaf-only mTLS acceptance, read-error fail-closed, non-stranding ordering, and completion serialisation, the rejection cases (foreign CA, wrong CN, wrong SPIFFE user, wrong key, no signature, expired, self-signed, garbage PEM, foreign peer cert), replay, already-claimed at every step, role materialisation, token spent on failure, the claim audit record (first claim routine, re-claim `High` with the replaced factor, unknown history `High`, unreadable history refuses before enrolment) |
| Proof primitives | `.../proof_test.go` | Anchor loading, EKU rejection, the mandatory SPIFFE identity (including a suffix smuggled into the tenant segment), ECDSA/RSA/Ed25519 verification, unsupported key type, every typed error |
| Store | `.../store_test.go` | Single use, expiry via injected clock, capacity refusal, sweep reclaim, 32-way redemption race with exactly one winner, and a 256-way issue burst that must not exceed the cap |
| REST | `.../handler_test.go` | Real router + real response writer; status fails closed, rejection is uninformative, mTLS peer path, rate limit |
| Guards | `pkg/webservice/v1/middleware/iam/guard_test.go` | Fail-closed without a session, exact role matching, the tenant boundary, promotion through `AuthMiddleware` |
| Route gating | `pkg/webservice/v1/rest/iam/router_test.go` | Every route authenticates and requires `admin`; tenant records demand the system tenant; tenant-scoped collections demand the caller's own tenant. `TestRegisterRoutes_RealGuardsDenyEndToEnd` uses the real guard and asserts the wire response; `TestRegisterRoutes_EveryTenantScopedRouteIsGuarded` walks the route table so a new route cannot skip the guard |
| Session publish | `pkg/webservice/v1/jwt/handler_test.go` | `Verify` publishes roles/tenant, publishes none for an unprivileged token, and a refresh preserves the tenant/roles a guard acts on |
| Login ceremony | `pkg/webservice/v1/login/driver_test.go` | The one driver every login route runs on: the fido2 challenge is usernameless and tenant-scoped; the credential id is submitted as the lookup key and the assertion as the proof; a single-shot factor completes in one request with no signature; the mtls binder declines both verbs and reaches no backbone (403); an error-free ceremony with no bearer is refused 401; a bearer naming nobody is refused 401 and mints nothing; a failed mint is a 500, not a rejected login; the backbone's bearer and refresh never reach the client; a missing backbone refuses 403; an unregistered factor is a 500; a browser login is minted into the principal's workspace, not the ceremony's operating tenant, without mutating the backbone's identity (`TestDriverLandsABrowserLoginInThePrincipalsWorkspace`); a principal whose workspace cannot be resolved, is empty, or is the operating tenant is refused 403 and nothing is minted (`TestDriverRefusesABrowserLoginWithNoWorkspace`); a workspace session carries the roles the resolver reports for the workspace and the subject, never the backbone's (`TestDriverGivesAWorkspaceSessionTheWorkspaceRolesOnly`), none without a resolver (`TestDriverGivesAWorkspaceSessionNoRolesWithoutAResolver`), and a failed role lookup is a 500 that mints nothing (`TestDriverRefusesAWorkspaceSessionWhoseRolesCannotBeResolved`). Fixtures come from `login/logintest` |
| Workspace roles | `pkg/webservice/v1/rest/iam/workspace_roles_test.go` | The resolver reads the workspace's IAM user by email and returns the names of its roles; a user the workspace does not hold (`NotFound`) has no roles and no error; any other lookup failure is returned; a nil IAM client is refused with `ErrRoleResolverClientMissing` |
| Workspace resolution | `pkg/platform/service/tenant_user_test.go` | `TestTenantUserService_Workspace_ReturnsTheUsersOwnTenant`: the user's own tenant, confirmed through the tenant manager. `TestTenantUserService_Workspace_RefusesAPrincipalWithNoWorkspace`: no email, an unknown user, a user in no tenant and a deleted workspace each fail with a typed error, never a fallback tenant |
| Session issuance | `pkg/webservice/v1/jwt/session_issuer_test.go` | Which claims a backbone-issued session carries and which it deliberately omits (`uid`); an incomplete identity is refused rather than minted weaker; a signing failure returns no credential; a credential from a foreign signer is rejected by the seam (the control that makes the acceptance test mean something) |
| User-id claim exactness | `pkg/webservice/v1/jwt/service_test.go`, `.../handler_test.go`, `pkg/webservice/v1/middleware/tenant/context_test.go` | A user id above 2^53 survives the real issuer and the real validator exactly; a schemaless (`jwt.MapClaims`) decode sees `uid`/`user_id`/`sub` as the exact decimal string, not a float64 (fails on the numeric claim); `PlatformUserID` and the tenant middleware refuse a missing, numeric, non-decimal or overflowing `uid`; refresh (401) and session creation (400) refuse a backbone session whose numeric subject would otherwise name a platform user |
| Login seam gate | `pkg/webservice/v1/registry_tenant_wiring_test.go` | The login driver (and the WebAuthn routes with it) is declined under the broker seam, which does not accept a platform-minted session, and declined with no signer; built on the default seam. Same refusal `AdminClaimRestHandler` makes. The fido2 factor is offered only with a workspace resolver (a tenant manager behind the tenant user service) and withheld without one |
| Login → seam, end to end | `pkg/webservice/v1/jwt/handler_test.go` | `TestLoginSessionIsAcceptedByTheDefaultProtectedRouteSeam`: log in over the real driver and the real signer, then present what the login returned to the seam every protected route runs. It must reach the handler with the backbone's identity published as the session, scoped to the principal's workspace with the roles it holds there. `TestLoginWorkspaceSessionOfAnOperatingAdminIsRefusedByTheAdminGuard`: an operating-tenant admin who is a plain workspace member logs in to a session with only `member`, which the IAM router's admin guard refuses 403 |
| Login delegation | `pkg/webservice/v1/webauthn/webauthn_test.go` | The WebAuthn login verbs reach the backbone **without** consulting the platform user store |
| CLI | `pkg/cli/commands/admin/claim_test.go` | Full flow against a fake daemon, signature verified against the bundle, every failure mode, Ed25519 signing |

**What the login tests do not cover.** Every login test above fakes the SDK
`AuthService`, so none of them reaches the WebAuthn verifier in go-xkms. They
prove the platform's half of the ceremony only. Test a complete ceremony with a
real authenticator separately.

Fault-injection seams: `FIDO2Ceremony`, `FactorLister`, `TokenIssuer` and
`service.UserServicer` are all narrow interfaces; `secretStore.now` is an
injectable clock so expiry is tested without sleeping.

## 4. Error semantics

All sixteen are typed structs in `pkg/auth/errors.go` with **value receivers**;
match with `errors.As` on the value type.

| Error | Fields | Returned when |
|---|---|---|
| `ErrAuthenticationFailed` | `Reason` | Declared; not returned anywhere inside `pkg/auth` |
| `ErrCertificateInvalid` | `Reason` | `"certificate not yet valid"`; `"empty certificate chain"` |
| `ErrCertificateExpired` | — | `now.After(cert.NotAfter)` |
| `ErrCertificateRevoked` | — | The CA reports the serial number as revoked (`IsRevoked`) |
| `ErrChainValidationFailed` | `Cause` (unwraps) | `cert.Verify` / `leaf.Verify` failed |
| `ErrIdentityNotFound` | — | No identity field and no fallback yielded a value |
| `ErrTenantNotFound` | — | The certificate subject has no OU, or its first OU is empty |
| `ErrTPMAttestationFailed` | `Reason` | Certificate carries neither IDevID/IAK nor TPM OIDs |
| `ErrNilCertificate` | — | nil `*x509.Certificate` |
| `ErrNilLogger` | — | nil logger at construction |
| `ErrNilCA` | — | nil CA in `NewMTLSAdapter` |
| `ErrMissingTrustedRoots` | — | nil pool in `Authenticate`, `NewMTLSAdapterFromRoots` or `ValidateCertificate` |
| `ErrRevocationCheckFailed` | `Reason`, `Err` (unwraps) | The CA's revocation lookup failed, so the status is unknown |
| `ErrInvalidKeyUsage` | `Expected`, `Actual` | Missing `DigitalSignature` on IDevID/IAK |
| `ErrInvalidExtKeyUsage` | `Expected` | `RequireExtKeyUsage` failed |
| `ErrRevocationRequiresCA` | — | `WithRequireRevocation` on `NewMTLSAdapterFromRoots` |

**`ErrAuthenticationFailed` is declared and unused** inside the package. It is
part of the exported vocabulary for callers; `Authenticate` does not produce it.

### Fail-closed paths

- Nil certificate → `ErrNilCertificate`, always.
- Expired or not-yet-valid → refused before anything else.
- No root pool, or a chain that does not verify → refused.
- Revocation check on: a revoked certificate, or a lookup that fails → refused.
- No extractable identity → refused.
- No subject OU, or an empty first OU, so no tenant → refused.
- `NewMTLSAdapterFromRoots` + `WithRequireRevocation` → refused **at
  construction**, so a misconfiguration cannot degrade into an unchecked
  request path.
- gRPC mTLS interceptor: no peer, no TLS info, or no client certificates →
  `codes.Unauthenticated`.
- `jwt.RestHandler.Verify`: a request carrying no token, or one this signer
  did not produce, → **401 with an error envelope**. `jwt.Service.ParseToken`
  reports to its caller and writes nothing.

### Checks that do not refuse

1. **A `ValidateIDevID` failure inside `Authenticate` does not fail
   authentication**, because not every client certificate is a device
   certificate. Call `ValidateIDevID` or `ValidateIAK` yourself where a device
   certificate is required.
2. **`checkRevocation` returns nil when the adapter has no CA.** That happens
   only with `NewMTLSAdapterFromRoots`, which rejects `RequireRevocation` at
   construction.

## 5. Transport-layer contracts

Not `pkg/auth`, but the code that consumes it.

### gRPC mTLS (`pkg/api/daemon/mtls_interceptor.go`)

```go
type MTLSInterceptorConfig struct {
    Authenticator auth.Authenticator
    Logger        *logging.Logger
    SkipMethods   []string
}

func MTLSUnaryInterceptor(cfg *MTLSInterceptorConfig) grpc.UnaryServerInterceptor
func MTLSStreamInterceptor(cfg *MTLSInterceptorConfig) grpc.StreamServerInterceptor
func IdentityFromContext(ctx context.Context) *auth.Identity

const ContextKeyIdentity contextKey = "mtls-identity"

type ErrMTLSNoPeerInfo struct{}
type ErrMTLSNoTLSInfo struct{}
type ErrMTLSNoCertificates struct{}
```

Wired by `selectGRPCTCPAuth` in `pkg/api/daemon/transport_auth.go` when mTLS is
enabled, with `WithTrustedRoots(config.MTLSClientCAPool)` when that pool is set.

### gRPC platform token (`pkg/api/grpc/oidc_interceptor.go`)

```go
type TokenValidator interface { /* ValidateToken */ }
type AuthorizationChecker interface { /* CheckPermission */ }

func OIDCUnaryInterceptor(opts ...OIDCInterceptorOption) grpc.UnaryServerInterceptor
func OIDCStreamInterceptor(opts ...OIDCInterceptorOption) grpc.StreamServerInterceptor

func WithTokenValidator(v TokenValidator) OIDCInterceptorOption
func WithAuthorizationChecker(c AuthorizationChecker) OIDCInterceptorOption
func WithSkipMethods(methods ...string) OIDCInterceptorOption
func WithRequireAuth(require bool) OIDCInterceptorOption

func ContextWithToken(ctx context.Context, token string) context.Context
func TokenFromContext(ctx context.Context) (string, bool)
func AddBearerToken(ctx context.Context, token string) context.Context
```

Errors: `ErrTokenValidatorNotConfigured`, `ErrMissingAuthorizationHeader`,
`ErrInvalidAuthorizationHeader`, `ErrTokenValidationFailed`, `ErrScopeDenied`,
`ErrAuthorizationCheckerRequired`, `ErrAuthorizationCheckFailed`.

A validator that is a `ClaimsTokenValidator` authorizes the method's catalog
scope itself (`AuthorizeToken`). A validator that only reports validity cannot,
so the interceptor asks the `AuthorizationChecker` with the method's
`resource`/`action`: no checker is `PermissionDenied`
(`ErrAuthorizationCheckerRequired`), a checker error is `Unavailable`
(`ErrAuthorizationCheckFailed`), and a refusal is `PermissionDenied`
(`ErrScopeDenied`). An invalid token is `Unauthenticated` before the checker is
asked. With platform tokens off the daemon's `selectGRPCTCPAuth` installs its
local validator with `iamTokenAuthorizer`, the IAM-PEP checker QUIC uses, and
refuses the transport without a PEP.

Both `AuthorizationChecker` implementations in `pkg/api/daemon` refuse an
empty resource or action with `ErrEmptyPermission` before the PEP is asked.
`iamTokenAuthorizer` sends the token principal to
`IAMPEPClient.Check`; the shared platform-token validator's `CheckPermission`
first requires the `resource:action` scope in the token, then asks the same
PEP for the token's subject and tenant. A PEP error is
`ErrIAMPermissionCheckFailed`, a missing PEP `ErrPEPClientNotAvailable`; both
deny.

Under embedded quicbaas that PEP exists but cannot decide: the embedded
transport of the SDK answers every `Check` with `ServiceNotConfigured`.
`daemon.New` therefore runs `Config.validateGRPCAuthorization` and
`Config.validateQUICAuthorization` and returns `ErrEmbeddedPEPUnavailable`
(`pkg/api/daemon/errors.go`) when the listener is on, mTLS is off, platform
tokens are off, IAM validation is on and quicbaas is embedded or unset.
`NewService` does not run the checks: it serves no listener.

### Unix `SO_PEERCRED` (`pkg/util/peercred/peercred.go`)

```go
type UnixCredentials struct { /* PID, UID, GID */ }
func (c UnixCredentials) IsRoot() bool

func NewUnixTransportCredentials(opts ...UnixTransportOption) credentials.TransportCredentials
func WithRequireCredentials(require bool) UnixTransportOption

func UnixCredentialsUnaryInterceptor() grpc.UnaryServerInterceptor
func UnixCredentialsUnaryInterceptorRequired() grpc.UnaryServerInterceptor
func UnixCredentialsStreamInterceptor() grpc.StreamServerInterceptor
func UnixCredentialsStreamInterceptorRequired() grpc.StreamServerInterceptor

func ExtractUnixCredentials(conn net.Conn) (UnixCredentials, error)
func ContextWithUnixCredentials(ctx context.Context, creds UnixCredentials) context.Context
func UnixCredentialsFromContext(ctx context.Context) (UnixCredentials, bool)
func MustUnixCredentialsFromContext(ctx context.Context) UnixCredentials

func RequireRoot(ctx context.Context) error
func RequireUID(ctx context.Context, uid uint32) error
func RequireGID(ctx context.Context, gid uint32) error
func RequireUIDOrRoot(ctx context.Context, uid uint32) error
```

Errors: `ErrUnixCredentialsUnavailable`, `ErrNilConnection`,
`ErrNotUnixConnection`, `ErrPeerNotAvailable`, `ErrCredentialsNotInContext`,
`ErrSyscallFailed`.

### QUIC (`pkg/api/quic/auth.go`)

```go
type AuthMiddleware struct { /* ... */ }
func NewAuthMiddleware(opts ...AuthMiddlewareOption) *AuthMiddleware

func WithQUICTokenValidator(v TokenValidator) AuthMiddlewareOption
func WithQUICAuthorizationChecker(c AuthorizationChecker) AuthMiddlewareOption
func WithQUICRequireAuth(require bool) AuthMiddlewareOption // default true
func WithQUICPeerAuthenticated() AuthMiddlewareOption        // mTLS: the peer certificate authenticates

func (m *AuthMiddleware) GuardRequest(ctx context.Context, req *quicwire.Request) (context.Context, *quicwire.Response)
func (m *AuthMiddleware) AuthenticateRequest(ctx context.Context, req *quicwire.Request) (context.Context, *quicwire.Response)
func (m *AuthMiddleware) AuthorizeRequest(ctx context.Context, resource, action string) *quicwire.Response

// opcode_permissions.go — the operation catalog
type OpcodePermission struct { Resource, Action string }
func (p OpcodePermission) Scope() string
func LookupOperationPermission(opcode byte, payload []byte) (perm OpcodePermission, preAuth bool, err error)
```

`GuardRequest` is what the daemon's `QUICServiceHandler.HandleRequest` runs on
every frame before dispatch. Frames on the pre-auth list pass with no
credential. Every other frame is first authenticated, then classified by
`LookupOperationPermission`, then authorized by `AuthorizeRequest`.
Classification keys on the opcode, or for a category opcode on the sub-opcode
in `payload[0]`. A category frame with no sub-opcode fails with
`ErrSubOpcodeMissing` → `StatusInvalidRequest`. An unclassified operation fails
with `ErrOperationNotClassified` → `StatusPermissionDenied`.
`NewQUICServiceHandler` refuses to build a handler without a middleware
(`ErrQUICAuthMiddlewareRequired`).

`AuthenticateRequest` prefers the claims path when the validator implements
`ClaimsTokenValidator` — `AuthorizeToken(ctx, token, "", "", "", "")` — and
stashes the resulting `AuthorizedContext`. `AuthorizeRequest` then enforces
`authCtx.RequireScope(scopeForOperation(resource, action))`. A token without
scope claims goes to the `AuthorizationChecker` instead. When that is a
`PrincipalAuthorizationChecker`, as the daemon's `iamTokenAuthorizer` is,
`GuardRequest` binds the principal the check was decided for to the handler's
context; the token is not read again, and an admission that names no principal
is refused. **QUIC carries no
DPoP frame**, so proof / htm / htu are always empty: every QUIC token is a
bearer token.

The pre-auth list (`preAuthOpcodes`) is `OpHealth`, `OpLiveness`,
`OpReadiness` and `OpIAMAuthenticate`; the sub-operation list
(`preAuthSubOpcodes`) holds, under `OpProvisioningCategory`, the diskless boot
pair `DeviceSubBootCertificate` and `DeviceSubBootDelivery` and the
pre-enrollment calls `ProvisioningSubGetNonce`, `ProvisioningSubFetchConfig`,
`ProvisioningSubSignDigest` and `ProvisioningSubPollSession`; and, under
`OpIAMCategory`, `InvitationSubGetByToken` and `InvitationSubAccept`. The
service behind each one authenticates the request itself. Each entry carries its
reason; nothing else is exempt. Under mTLS (`WithQUICPeerAuthenticated`) a tokenless frame is
authenticated by the verified peer certificate, and a presented token is
still validated.

### MCP (`pkg/api/mcp/`)

```go
type AuthorizationChecker struct { /* authService, authManager, toolPermissions */ }
func NewAuthorizationChecker(authService AuthorizationService, authManager AuthManager, opts ...AuthorizationCheckerOption) *AuthorizationChecker
func WithPEPClient(pep iam.PEPClient) AuthorizationCheckerOption // decides a permission when the token was checked without a scope
func WithToolPermissions(module quicbaas.ModuleMCPToolPermissions) AuthorizationCheckerOption
func (c *AuthorizationChecker) Authenticate(ctx context.Context, token string) *AuthorizationError // the listing methods
func (c *AuthorizationChecker) AuthorizeTool(ctx context.Context, toolName, token string) (context.Context, *AuthorizationError)
func (c *AuthorizationChecker) CheckToolAuthorization(ctx context.Context, toolName, token string) *AuthorizationError

type OAuthProtectedResourceMetadata struct { /* RFC 9728 */ }
type OAuthMetadataConfig struct { ResourceURL string; AuthorizationServerURLs []string; DocumentationURL string }
func NewOAuthMetadataHandler(config *OAuthMetadataConfig) *OAuthMetadataHandler
func (h *OAuthMetadataHandler) ServeHTTP(w http.ResponseWriter, r *http.Request)
func (h *OAuthMetadataHandler) Validate() error

const WWWAuthenticateHeader = "WWW-Authenticate"
const BearerRealm = "Trusted Platform MCP"
func WWWAuthenticateChallenge(realm, scope, errorCode, errorDescription string) string
func SetWWWAuthenticateHeader(w http.ResponseWriter, scope, errorCode, errorDescription string)
```

`AuthorizeTool` refuses a tool that has no entry in `toolPermissions` with
`AuthErrorToolNotClassified`. It admits a tool whose entry is the empty string
without a credential: the health probes, `iam_authenticate`, the two diskless
boot tools, the four pre-enrollment `provision_*` tools and the two invitee
tools, `platform_invitation_get_by_token` and `platform_invitation_accept`. A
tool marked `PermissionIdentityGated` needs an authenticated caller, and its
handler decides the rest. Every other tool needs its scope or an allow from the
policy enforcement point; without an authorization backend it is refused.

## 6. Configuration

`pkg/auth` reads **no** configuration file and **no** environment variable. Its
entire configuration is the `MTLSOption` set passed at construction.

The CLI's auth surface reads:

| Variable | Read by | Effect |
|---|---|---|
| `PLATFORMCTL_QUICBAAS_ADDR` | `resolveQuicBaaSAddress` | Overrides the go-quicbaas address; highest precedence |
| `PLATFORMCTL_USER_PIN` | `resolveAuthLoginEnv` | Fills `--pin` when the flag is absent |
| `PLATFORMCTL_CLIENT_CERT` | `resolveAuthLoginEnv` | Fills `--client-cert` when the flag is absent |
| `PLATFORMCTL_TOKEN_PATH` | `resolveAuthLoginEnv` | Fills `--token-path` when the flag is absent |

Address precedence when no env var is set: local context →
`/run/quicbaas.sock` (Unix); remote context → the context's configured server
(REST for `http(s)://`, gRPC otherwise); **embedded context is an error** —
`"auth: embedded context cannot dial quicbaas (set PLATFORMCTL_QUICBAAS_ADDR)"`.

## 7. Persistence

`pkg/auth` persists nothing.

The admin claim can write its trust anchor (`WriteTrustAnchor`, §3b). The only
other file this feature writes is the session token from
`platformctl auth login --save-token`: `$HOME/.platformctl/session.token` by
default, file mode `0600`, directory mode `0700`, contents `<token>\n`.
`ErrTokenWrite` (from `sdk/go/services/auth`) wraps failures.

## 8. Test strategy

| Layer | Location | Covers |
|---|---|---|
| Unit | `pkg/auth/{interface,errors,mtls,validator}_test.go` | Field extraction and fallbacks, chain verification, revocation mapping, IDevID/IAK OID handling, every error's message, both constructors |
| Interceptor | `pkg/api/daemon/mtls_interceptor_test.go` | Peer extraction, skip methods, context propagation, stream wrapping |
| Proxy chain | `pkg/proxy/authchain_test.go` | The `MTLSAuthenticator` seam and IDevID enforcement at the edge |
| CLI | `pkg/cli/commands/canonical_auth_login_test.go`, `canonical_surface_test.go` | Flag binding, env resolution, factory substitution via `SetAuthClientFactory` |

Fault-injection seams:
- `auth.Authenticator` — substitute a failing authenticator in any interceptor.
- `pkg/proxy.MTLSAuthenticator` — one method, trivial to fake.
- `commands.SetAuthClientFactory(f)` returns a restorer; use it with `defer` to
  swap in an in-process auth service.
- `TokenValidator` / `AuthorizationChecker` on gRPC and QUIC.

## 9. Observability

`pkg/auth` logs at debug, plus one warning at construction, through `*logging.Logger`:

| Event | Level | Message shape |
|---|---|---|
| CA bundle pool fetch failed at construction | warn | `auth: failed to get CA bundle cert pool: %v` |
| IDevID validation failed (non-fatal) | debug | `auth: IDevID validation failed: %v` |
| Successful authentication | debug | `auth: authenticated identity %s for tenant %s` |

The mTLS interceptor logs the same class of events at debug when a logger is
configured (`mtls: no peer info in context`, `mtls: peer auth info is not TLS`,
`mtls: no client certificates in TLS state`, `mtls: authentication failed`,
`mtls: authenticated %s (tenant: %s)`).

**There are no metrics and no audit records for authentication outcomes** in
`pkg/auth` or the mTLS interceptor. Repeated failed client-certificate
authentication is visible only at debug log level.

**Never log**: a bearer token, a session token, a PIN, or a private key. The
certificate fingerprint (`Identity.CertFingerprint`) is the correct thing to log
to identify a client.

## 10. Related

- [architecture.md](architecture.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md)
- [`docs/iam/engineering.md`](../iam/engineering.md) — the identity/RBAC half
- [`docs/daemon/api.md`](../daemon/api.md) — transports and authorization catalogs
- [`docs/proxy/`](../proxy/) — the edge auth chain
