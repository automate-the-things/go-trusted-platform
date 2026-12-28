# Platform Authentication — Architecture

> **Status: NORMATIVE** · Scope: `pkg/auth/` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

---

## 1. Read this first: what `pkg/auth` actually is

**`pkg/auth` is a certificate-to-identity extractor. That is the whole
package.** Five non-test Go files, no storage, no network calls of its own, no
tokens, no sessions, no roles, no policy.

Given an `*x509.Certificate` it will: check validity dates, verify the chain
against the configured root pool (and refuse the certificate when no pool is
configured), optionally ask a CA whether the certificate is
revoked, optionally check TCG IDevID/IAK markers, and project the certificate
into an `auth.Identity` struct — an ID, a tenant, an email, a fingerprint, a
serial, and a small attribute map.

**It is not IAM.** It does not know what a user is, it does not decide what
anyone may do, and it never talks to an identity store.

| Question | Answered by | Documented in |
|---|---|---|
| "Is this X.509 certificate one of ours, and whose is it?" | `pkg/auth` | **this folder** |
| "Who is this principal, what roles do they hold, may they do X?" | go-qrdb's identity model and its single RBAC decision point, composed by go-quicbaas, re-exported here | [`docs/iam/`](../iam/) |
| "Is this bearer token valid, and does it carry the scope this call needs?" | The per-transport interceptors, against a broker-issued platform token | [`docs/daemon/api.md`](../daemon/api.md) §5 |

Token validation lives in the transport packages and is catalogued in
[`docs/daemon/api.md`](../daemon/api.md).

**This document does not duplicate [`docs/iam/`](../iam/).** Where a question
is about identities, groups, roles, policies, applications or invitations, go
there.

## 2. The problem

A platform that provisions bare metal has principals that predate any user
account: a machine holding a TPM-issued IDevID, an installer holding an
enrollment credential, a `gatewayd` process holding a platform-issued client
certificate. Those principals authenticate with a certificate, on a transport,
before anything resembling a session exists.

Meanwhile human and service principals authenticate with factors — mTLS, FIDO2,
PIV — and receive a token. Both paths have to arrive at the same notion of "who
is this" so downstream authorization has one input.

## 3. The shape chosen

**Two layers, deliberately separate.**

1. **Certificate → `auth.Identity`** (`pkg/auth`). A pure function of a
   certificate plus a configured trust anchor. Reusable by any transport, any
   binary, with no daemon and no database.

2. **Transport → authenticated context.** Each transport owns its own
   interceptor/middleware, all of which either wrap layer 1 (mTLS) or validate a
   broker-issued platform token:

   | Transport | Mechanism | Where |
   |---|---|---|
   | gRPC (TCP) | mTLS interceptor → `auth.Authenticator` | `pkg/api/daemon/mtls_interceptor.go` |
   | gRPC (TCP) | OIDC / platform-token interceptor | `pkg/api/grpc/oidc_interceptor.go` |
   | Unix socket | `SO_PEERCRED`, kernel-verified PID/UID/GID | `pkg/util/peercred/peercred.go` |
   | QUIC | `AuthMiddleware` over the frame's token field | `pkg/api/quic/auth.go` |
   | MCP | OAuth 2.1 bearer or verified client certificate + `AuthorizationChecker` | `pkg/api/mcp/authz.go`, `oauth_metadata.go` |
   | REST | JWT middleware; `/login`, `/login/refresh`, WebAuthn | `pkg/webservice/v1/router/` |
   | Edge proxy | `pkg/proxy` auth chain, seamed to `auth.MTLSAdapter` | `pkg/proxy/authchain.go` |

3. **Session issuance is not in this repo.** `platformctl auth login` and the
   whole N-factor enrolment surface delegate to
   `go-quicbaas/sdk/go`'s `Security().Auth().Factors()` through the thin wrapper
   `sdk/go/services/auth`. The backbone holds the enrolments.

### Alternatives rejected

| Alternative | Why it was rejected |
|---|---|
| **Put identity extraction inside each transport's interceptor** | Each copy of "which certificate field is the tenant" is one more place for them to diverge. `pkg/auth` is one small library that gRPC, the proxy, `gatewayd` and the IAM middleware all call. |
| **Make `pkg/auth` own users, roles and sessions** | go-qrdb owns the identity model and the single RBAC decision point. A second one here would drift, and the drift would only surface when two authorization decisions disagreed. |
| **A single fixed identity field (always CN)** | Certificates in this fleet are issued for different purposes: IDevIDs carry TPM serials, human certificates carry emails, service certificates carry DNS names. `MTLSConfig.IdentityField` selects; `extractFallbackIdentity` tries email → CN → subject serial → first DNS SAN when the selected field is empty. |
| **Require a CA for every `MTLSAdapter`** | `gatewayd` validates platform-issued client certificates without hosting the CA in-process; it sources roots through `pkg/trust`. `NewMTLSAdapterFromRoots` exists for exactly that. |
| **Silently skip revocation when no CA is available** | That is fail-open on the one check whose whole point is catching a stolen certificate. `NewMTLSAdapterFromRoots` rejects `WithRequireRevocation` at construction time with `ErrRevocationRequiresCA` — the failure happens at assembly, not at request time. |
| **Treat a failed IDevID check as an authentication failure** | Not every client certificate is an IDevID. `Authenticate` logs the failure at debug and continues. This is a **fail-open** decision with a real cost, called out in §6.3. Callers that need a device certificate call `auth.ValidateIDevID` / `auth.ValidateIAK` directly and act on the error. |
| **Implement the platform's own token issuer** | Platform tokens are minted by the broker and enforced here by offline `scp` claim checks. The one token the platform signs itself is the web session (§5, "Why the platform still mints the bearer"). |
| **Password authentication on the platform API** | No transport authenticates a password. The QUIC `IAMAuthenticate` operation answers `StatusUnavailable`, because the daemon wires no service behind it, and the MCP tool `iam_authenticate` refuses. Authentication is certificate-based (mTLS, IDevID), WebAuthn/FIDO2/PIV, or bearer token. |

## 4. Component boundaries

| Piece | Location | Owner |
|---|---|---|
| Certificate → `Identity` projection | `pkg/auth/mtls.go`, `interface.go` | this repo |
| X.509 / TCG validators (`ValidateCertificate`, `ValidateIDevID`, `ValidateIAK`, key-usage helpers) | `pkg/auth/validator.go` | this repo |
| Typed authentication errors | `pkg/auth/errors.go` | this repo |
| gRPC mTLS interceptors | `pkg/api/daemon/mtls_interceptor.go` | this repo |
| gRPC platform-token / OIDC interceptors | `pkg/api/grpc/oidc_interceptor.go` | this repo |
| Unix `SO_PEERCRED` credentials and interceptors | `pkg/util/peercred/peercred.go` | this repo |
| QUIC auth middleware and operation catalog (opcode / sub-opcode → permission) | `pkg/api/quic/auth.go`, `opcode_permissions.go` | this repo |
| MCP OAuth 2.1 metadata and tool authorization | `pkg/api/mcp/oauth_metadata.go`, `authz.go` | this repo |
| REST login / refresh / WebAuthn routers | `pkg/webservice/v1/router/authentication.go`, `webauthn.go` | this repo |
| IDevID/IAK attestation middleware | `pkg/webservice/v1/middleware/iam/attestation.go` | this repo |
| Edge-proxy auth chain | `pkg/proxy/authchain.go` | this repo — [`docs/proxy/`](../proxy/) |
| `platformctl auth` / `platformctl credential` | `pkg/cli/commands/canonical_auth.go` | this repo |
| Auth SDK wrapper | `sdk/go/services/auth` | this repo |
| **Certificate issuance and revocation state** | go-xkms `TrustedCA`, reached through the `xkms/ca` package of `go-quicbaas/sdk/go` | **not this repo** — [`docs/ca/`](../ca/) |
| **Identity model, users, groups, roles, policies, the single RBAC PDP** | go-qrdb, composed by go-quicbaas | **not this repo** — [`docs/iam/`](../iam/) |
| **N-factor enrolment and login** | go-quicbaas `Security().Auth().Factors()` over go-qrdb | **not this repo** |
| **Platform token minting** | The broker | **not this repo** |
| **Invitations** | `InvitationService` — [`docs/tenant/architecture.md`](../tenant/architecture.md) | this repo, **different feature** |

## 5. Data flow

### A machine authenticating with a client certificate (gRPC/TCP)

1. TLS handshake completes with `RequireAndVerifyClientCert`; Go populates
   `tls.ConnectionState.VerifiedChains`.
2. `MTLSUnaryInterceptor` skips the method if it is in `SkipMethods`;
   otherwise `authenticateFromPeer` pulls `credentials.TLSInfo` off the gRPC
   peer.
3. `extractClientCerts` prefers `VerifiedChains[0]`, falling back to
   `PeerCertificates`.
4. `auth.MTLSAdapter.Authenticate(ctx, leaf)`:
   dates → chain verify against `TrustedRoots` with `ExtKeyUsageClientAuth` →
   optional revocation check via the CA → optional IDevID check (advisory) →
   `ExtractIdentity` → `ExtractTenant` (the first subject OU). `Authenticate`
   gets the leaf alone, so a CA that issues client certificates through an
   intermediate needs that intermediate in `TrustedRoots`.
5. The `*auth.Identity` is stored on the context under `ContextKeyIdentity`;
   handlers read it with `daemon.IdentityFromContext`.

Nothing is persisted. Nothing crosses a host boundary except the TLS handshake
itself and, when revocation checking is on, the call to the CA.

### A human authenticating and receiving a token

1. `platformctl auth login [--method mtls|fido2|piv]` resolves a go-quicbaas
   address from `PLATFORMCTL_QUICBAAS_ADDR`, else the active CLI context. A
   `fido2` login also needs `--tenant`, the tenant the login runs in.
2. `Client.Login` (`sdk/go/services/auth/client.go`) performs the factor exchange against
   go-quicbaas.
3. A session token comes back; `--save-token` writes it `0600` under
   `$HOME/.platformctl/session.token` (or `--token-path`).
4. Subsequent platform calls present it as a bearer token, validated per
   transport and enforced against the `scp` claim.

The platform services receive the resulting token, not the factor.

### A browser authenticating with WebAuthn

`/api/v1/webauthn/login/begin` → `finish`. Both verbs delegate to the platform's
single unified login driver (`pkg/webservice/v1/login`), which drives qrdb's
login ceremony through the quicbaas SDK. **The backbone authenticates; the
platform issues.** Every factor proof is verified upstream and every principal
is resolved upstream — the REST layer runs no ceremony and holds no credential
store — and the driver then mints the session credential from the identity the
ceremony resolved.

The ceremony is **usernameless**. `BeginLogin` sends no hint, which drives the
backbone's discoverable-credential flow; the authenticator picks the credential
and the backbone resolves the principal from the credential id the assertion
carries — the same base64url encoding the registration write-through enrolled
the factor under. No username is collected and no directory is searched, which
is why an account on a public email domain is not a special case.

**Registration therefore requires a resident key.** A credential the
authenticator cannot discover would enrol and then never sign in, so the
platform sets the embedded server's `iam.webauthn.resident_key_requirement` to
`required` (`pkg/storage/quicbaas/config.go`, `ToQuicBaaSConfig`) instead of
taking the upstream `preferred` default. The registration options then carry
`authenticatorSelection.residentKey: "required"`, and an authenticator that
cannot store a discoverable credential refuses the ceremony in the browser. The
setting is the embedded server's; a platform on a remote quicbaas transport gets
whatever that server's own `iam.webauthn` section says. A credential enrolled
before this rule under `preferred` keeps working only if the authenticator made
it discoverable anyway; one that did not must be registered again.

`begin` answers with the `PublicKeyCredentialRequestOptions` the browser passes
to `navigator.credentials.get()`, plus the `session_id` the client echoes back on
`finish` in the `X-Session-Id` header — the platform persists no ceremony state.

`/api/v1/login` is the same driver's **mTLS** route. mTLS is a single-shot
factor: possession was proven by the handshake before the request body was read,
so there is no challenge to issue and nothing for the client to sign, and the
driver would complete the ceremony in the one request. It reads no request body
either way: an mTLS login has no credential *in* the request.

#### The mTLS factor is declined, and not only because it cannot work

The mTLS binder (`login.MTLSBinder`) refuses both verbs, so `/api/v1/login`
answers **403** and no ceremony is opened. The backbone derives the login from
the verified peer certificate of the connection, and `go-quicbaas/sdk/go`
exports no way for the platform to bind its caller's certificate to the
ceremony.

Opening a ceremony anyway would be unsafe. The SDK client can run in **remote
transport mode** (`App.QuicBaaSSDKClient` in `pkg/app/app.go`), where the
connection the backbone sees is **platformd's**, so the login would resolve
platformd's own certificate and not the browser's.

Refusing in the binder means no `FinishLogin` carrying an identity the platform
did not intend ever leaves the process. Begin **and** Finish both refuse, so the
binder does not depend on the order in which the driver calls them.

Every route answers with the same session object — `bearer` and `expiresAt`.

#### Why the platform still mints the bearer

The inbound seam every protected route shares is `Router.authMiddleware`
(`pkg/webservice/v1/router.go`). With `JWT.PlatformToken` disabled, which is the
default, it validates tokens **this platform's signer** produced. The
backbone's bearer is signed by the quicbaas OIDC token service with a different
key, and the platform cannot validate it inbound through the SDK: the
`ValidateToken` call of the SDK's auth client expects a `*service.TokenClaims`,
while the embedded transport answers with the service's own response type.

So the driver mints, through `login.SessionIssuer` — one seam, implemented by
`jwt.Service`, the same signer the inbound middleware verifies with. The
alternative is a login that authenticates the operator correctly and then answers with a credential the next
request to the same server rejects with a 401.

Issuance cannot widen what the ceremony decided. It runs only after the
backbone returned a bearer (the evidence the ceremony succeeded) *and* an
identity (who it succeeded for); a bearer with no identity is refused 401
rather than minted into an anonymous session, and a mint that fails is a 500 —
a platform fault — never a rejected login. The claims are a projection of the
backbone's identity: `sub`/`user_id`/`email` from its subject and `roles` from
its roles; `tenant_id` is the tenant the factor's binder names, which for a
browser login is the user's workspace (below). `uid` is deliberately omitted:
it keys the platform user store and the backbone's subject keys a different
one, so copying one into the other could resolve an unrelated platform user on
a numeric collision. Every site that needs the platform user id therefore
refuses a backbone-issued session:

| Site | Backbone-issued session |
|------|-------------------------|
| `/login/refresh` — `jwt.RestHandler.RefreshToken` | Refreshed from IAM, never from the platform user store. The principal is read again in the session's IAM tenant (`rest/iam.WorkspaceRoleResolver.Principal`), and the new session carries the roles IAM holds now. `401 ErrInvalidToken` when the tenant no longer holds an active principal, IAM cannot be read, or no IAM client is wired. Tests: `TestHandlerRefreshToken_RefreshesABackboneSessionFromIAM`, `TestHandlerRefreshToken_BackboneSessionPicksUpAnIAMRevocation`, `TestHandlerRefreshToken_BackboneSessionFailsClosed` |
| Session creation — `jwt.RestHandler.CreateSession` | The roles come from the same IAM read as a refresh, and `401 ErrInvalidToken` answers when it fails. The platform user is still found by email, and a user outside the session's tenant is refused. Tests: `TestCreateSession_ResolvesABackboneSession`, `TestCreateSession_BackboneSessionFailsClosedOnIAM`, `TestCreateSession_BackboneSessionRefusesAnotherTenantsUser` |
| `POST /api/v1/invitations` — `rest/invitation` `resolveUserID` | Resolves no inviter (0) when the body names none; `InvitationService.Create` refuses it (`ErrInvalidInvitation`, "inviter ID is required") rather than recording an invitation from nobody. The tenant is the session's, which is the workspace |
| Tenant middleware — `middleware/tenant` `ExtractTenantContext` | `401 ErrMissingUserClaim`. Only tests construct it (`NewMiddleware`) |
| `InvitationService.Accept`, MCP `platform_invitation_accept` | Not session-derived: the redeemer's platform user id comes from registration (`RegisterInvitedUser`) or the tool's `user_id` argument, and 0 is refused |

No renewal credential reaches the client. The backbone mints one alongside its
own bearer, but it renews the backbone's session, and the client holds the
platform's. No platform route can redeem it.

The driver does not construct without a `SessionIssuer`.

When `JWT.PlatformToken.Enabled` makes the broker validator the inbound seam, a
platform-minted session is the credential that seam rejects. So
`HandlerRegistry.LoginDriver()` returns `nil`, and the login routes and the
WebAuthn routes, whose login verbs run on that driver, are not registered.
`AdminClaimRestHandler` declines the claim routes for the same reason. Neither
seam accepts both token types.

One driver serves every factor because there is one ceremony. A factor
contributes a *binder* — the translation between its HTTP shape and the two
ceremony requests, and the tenant its session lands in — never a second copy of
the Begin/Finish sequence.

#### Which tenant a login lands in

A browser login authenticates into the **user's own workspace**, never into the
operating or system tenant. The workspace is the tenant registration
created for the user (`TenantUserService.RegisterNewUser`) or an invitation
joined them to (`RegisterInvitedUser`); on the daemon both are go-quicbaas IAM
tenants.

The WebAuthn ceremony itself has to run in the operating tenant — that is where
the relying party and the enrolled credential live — so the identity the
backbone returns names the operating tenant. The driver therefore asks the
binder (`Binder.Tenant`) which tenant the session is for before it mints:

| Factor | `tenant_id` in the session |
|--------|----------------------------|
| `fido2` (browser) | The principal's workspace, from `TenantUserService.Workspace`: the platform user with the backbone subject's email, its `TenantID`, confirmed to still exist through the tenant manager. |
| `mtls` | None: the factor declines every verb. |

A browser login whose principal has **no workspace** — no platform user, a user
in no tenant, a deleted workspace, an invitation whose redemption never
finished, or a workspace that resolves to the operating tenant itself — is
refused `403` with `login.NoWorkspaceError`. A workspace account that is
suspended, locked, disabled or being deleted is refused `403` with
`login.InactiveAccountError`.

An unfinished invitation can still complete at login. When the passkey was
registered but the acceptance failed after it, a login with that same passkey
accepts the invitation first (`TenantUserService.ResumeRedemption`), provided
the invitation is still pending, has not expired, and names the user's email
and workspace. In every other case the login is refused as above.

There is no fallback to the operating tenant: the proof was good, but there is nowhere of
the principal's own to land. An operator whose only tenant is the operating one
signs in to that tenant through the admin claim, not the browser login.

Without a tenant user service (no tenant manager wired) the registry does not
offer the `fido2` factor at all, and declines the WebAuthn routes, registration
included, since the only tenant left for their sessions would be the operating
one.

Registration follows the same rule. The session minted at registration finish
is for the workspace the registration created or the invitation joined, minted
by `TenantUserService.IssueToken`; there is no unscoped JWT fallback. An
invitation into the operating tenant is refused `403` at registration begin,
before a ceremony opens or an account exists, and a registered user who still
resolves to no tenant or to the operating tenant is refused `403` at finish
instead of being issued a session.

**Ownership.** `is_tenant_owner` in a login session is always `false`. Ownership
has to come from the identity the backbone resolves, and the SDK does not carry it: `quicbaas.Identity` is go-qrdb's `transport.Identity` (`Subject`,
`TenantID`, `Roles`, `Metadata`), filled by go-qrdb's
`transport/embedded.defaultIdentityHydrator`, which copies the principal's
username, tenant and roles and sets only `factor_id` and `factor_type` in
`Metadata`. The platform does not fill the claim from its own user store.

**Roles.** The backbone's `roles` are the principal's roles in the ceremony's
tenant, the operating one, so a session moved into a workspace never carries
them: an admin of the operating tenant who is a plain member of their workspace
would otherwise be an admin there. Before minting, the driver asks its
`login.RoleResolver` for the principal's roles in the workspace and the session
carries those, and only those. On the daemon the resolver is
`restiam.WorkspaceRoleResolver`, which reads the workspace's go-quicbaas IAM user
by the backbone subject's email through the SDK
(`IAM().User().GetByEmail(ctx, workspace, email)`). That user holds role IDs or
names, so the resolver looks each one up and puts the role's name in the
session, which is what the session guards check. A reference it cannot find
stays as it is.

| Lookup | Session roles |
|--------|---------------|
| The workspace holds the user | That user's roles in the workspace |
| The workspace does not hold the user (`NotFound`: registration found no IAM client to mirror the user with, and the startup reconcile has not run since) | None |
| No IAM client wired, so no resolver | None |
| The user's account in the workspace is suspended, locked, disabled or being deleted | No session: `403` with `login.InactiveAccountError` |
| Any other failure | No session: `500` with `login.WorkspaceRolesError`, nothing is minted |

A session that stays in the ceremony's tenant keeps the backbone's roles.

### A local CLI over the Unix socket

No token, no certificate. `NewUnixTransportCredentials` performs `SO_PEERCRED`
during the server handshake and the kernel-verified `UnixCredentials{PID, UID,
GID}` land on the context. `RequireRoot` / `RequireUID` / `RequireGID` /
`RequireUIDOrRoot` are the assertions built on it.

## 6. Trust boundaries

1. **Trust anchor.** Everything `pkg/auth` concludes depends on
   `MTLSConfig.TrustedRoots`. `NewMTLSAdapter` fills it from
   `ca.CABundleCertPool()` when the caller supplied none; on failure it logs a
   warning and keeps a nil pool. **`Authenticate` refuses every certificate
   while `TrustedRoots` is nil**, with `ErrMissingTrustedRoots`.
   `NewMTLSAdapterFromRoots` requires a non-nil pool at construction.

2. **Revocation.** Off by default. `WithRequireRevocation(endpoint)` turns it
   on, and `NewMTLSAdapterFromRoots` refuses that combination
   (`ErrRevocationRequiresCA`) because revocation state lives in the CA. When it
   is on, `checkRevocation` asks the CA with `IsRevoked(serial)`. A revoked
   serial answers `ErrCertificateRevoked`; **a lookup that fails answers
   `ErrRevocationCheckFailed`**, so a certificate whose status is unknown is
   refused.

3. **IDevID/IAK checks are advisory inside `Authenticate`.** With
   `WithIDevIDValidation(true)`, a failing `ValidateIDevID` is logged at debug
   and authentication continues, on the reasoning that not every client
   certificate is a device certificate. **Attestation-gated paths must call
   `auth.ValidateIDevID` / `auth.ValidateIAK` themselves and act on the error**
   — which is exactly what `pkg/webservice/v1/middleware/iam/attestation.go` and
   `pkg/proxy/authchain.go` do.

4. **Identity extraction is not authorization.** `Identity.ID` and
   `Identity.TenantID` are whatever the certificate asserted, within the bounds
   of what the CA was willing to issue. **A CA that will issue a certificate
   with an arbitrary Organizational Unit is a CA that will issue arbitrary
   tenants.**

5. **The tenant is always the first subject OU.** `ExtractTenant` reads nothing
   else. A certificate with no OU, or with an empty first OU, is refused with
   `ErrTenantNotFound`.
   `MTLSConfig.TenantField` and `MTLSConfig.DefaultTenant` do not change that:
   no code reads them to choose or to fill in the tenant.

6. **`SkipMethods` is an authentication bypass by design.** The daemon's list,
   `grpcTCPSkipMethods`, holds the health, liveness and readiness probes and the
   two diskless boot calls, which authenticate the node themselves. Anything
   else added there is unauthenticated.

7. **Token validation is per transport, and the scope catalogs default to
   deny.** The gRPC catalog maps every registered RPC, and the OIDC
   interceptor answers `PermissionDenied` for any method that has no entry.
   The only exception is the pre-auth list `preAuthMethods` in
   `pkg/api/grpc/method_permissions.go`: the health, liveness and readiness
   probes, invitation redemption, pre-enrollment config delivery and
   the diskless boot calls (`DeviceService/BootCertificate`, `BootDelivery`).
   MCP and QUIC refuse an unmapped operation too. A contract test generated from
   the service descriptors fails when a new RPC ships without an entry
   ([`docs/daemon/api.md`](../daemon/api.md) §5). A token without scope
   claims (platform tokens off, the default) is authorized against the same
   catalog by the IAM PEP; without a PEP the gRPC TCP transport does not start.
   The embedded quicbaas SDK has a PEP client that answers every `Check` with
   `ServiceNotConfigured`, so `daemon.New` refuses gRPC TCP and QUIC with
   `ErrEmbeddedPEPUnavailable` when that is the only decision path: embedded
   quicbaas, mTLS off, platform tokens off. The operator enables mTLS
   or platform tokens instead
   ([daemon configuration](../daemon/configuration.md#grpc-tcp-needs-mtls-or-platform-tokens-under-embedded-quicbaas)).
   There is no local policy engine and no fallback to allow.
   The gRPC mTLS path authenticates the client certificate and does not apply the
   per-method scope catalog.

8. **QUIC authorizes every frame before dispatch, and fails closed.**
   `QUICServiceHandler` cannot be built without an `AuthMiddleware`
   (`ErrQUICAuthMiddlewareRequired`). `GuardRequest` admits two lists without a
   credential: `preAuthOpcodes` (health, liveness, readiness, IAM authenticate)
   and `preAuthSubOpcodes` (the diskless boot calls, pre-enrollment config
   delivery, and reading or accepting an invitation by its token). Every other frame is authenticated and then classified by the
   operation catalog in `pkg/api/quic/opcode_permissions.go`: the opcode, or
   for a category opcode its sub-opcode. The frame is authorized against the
   resulting resource/action pair. An unclassified operation is
   `StatusPermissionDenied`. With `requireAuth` set and no validator the
   middleware answers `StatusUnavailable`. Under mTLS the verified peer
   certificate authenticates a tokenless frame. Without mTLS,
   `SkipIAMValidation` disables authentication and the permission check
   together; the catalog still refuses unclassified operations. MCP likewise refuses permissioned tools when no authorization
   backend exists.

9. **Unix socket credentials are kernel-verified and unforgeable** — the
   strongest authentication in the platform — **and carry no tenant.** A local
   root process is authenticated as root, not as a tenant principal.

10. **Session tokens on disk.** `--save-token` writes the token to
    `$HOME/.platformctl/session.token`, mode `0600`, directory `0700`. It is a
    bearer credential in a file.

11. **PINs and certificates via environment.** `PLATFORMCTL_USER_PIN`,
    `PLATFORMCTL_CLIENT_CERT`, `PLATFORMCTL_TOKEN_PATH` are read by
    `auth login` when the corresponding flag is absent. Environment variables
    are visible to the process's children.

## 6b. Admin claim — taking possession of the first-boot system admin

> Code: `pkg/webservice/v1/adminclaim/` · CLI: `platformctl admin claim`
> ([cli.md](cli.md)) · API: [api.md](api.md) §2b.

### 6b.1 The problem

First boot of the embedded server creates a passwordless, certificate-based
`admin` user in the system tenant and enrols an `mtls` factor for it. A
browser cannot use that certificate to sign in to the console. The admin
claim turns proof of possession of the certificate into one passkey
registration, after which the administrator signs in like any other user.

### 6b.1a Three enrollment paths — and only one puts a key on the node

The `quicbaas:` section of the platform configuration
(`pkg/storage/quicbaas/config.go`) chooses the credential first boot
produces. The platform passes the keys through; the embedded server
implements the paths.

| Path | Platform config key | What reaches the node |
|---|---|---|
| **A. generate and distribute** (default) | neither path key set | certificate **and private key**, `admin.crt` and `admin.key`, in the `admin` directory of the embedded server's data directory |
| **B. sign a CSR** | `bootstrap-admin-csr-path` | certificate only; the key stays with whoever made the CSR |
| **C. adopt a held certificate** | `bootstrap-admin-piv-cert-path` | certificate only; the key stays on the PIV token |

Both path keys are strings and empty by default. The same section holds the
settings for the factors themselves:

| Key | Type | Default | Meaning |
|---|---|---|---|
| `self-service-registration.enabled` | boolean | `false` | Whether a person may register without an invitation. When it is off, a registration without an invitation token is refused `403`. |
| `admin-factors` | list of strings | empty: the mTLS factor alone | The login factors enrolled for that administrator: `mtls`, `fido2`, `piv` |
| `passkey-device` | string | empty: the only one attached | The FIDO2 authenticator to use when several are attached |
| `webauthn-attestation-roots-file` | string | empty | PEM bundle of the manufacturers' FIDO attestation roots. Without it the embedded server refuses every administrative WebAuthn enrollment. |
| `webauthn-aaguid-allowlist-file` | string | empty | JSON list of the authenticator models (AAGUIDs) the embedded server accepts for an attested enrollment. Without it the list is empty and every such enrollment is refused. |

The platform does not validate
the factor names; the embedded server does, during enrollment, so an unknown
name fails at first boot and not when the configuration is loaded.

### 6b.2 System-level enrollment is certificate-only

The system admin enrolls by certificate, never by an invitation token. The
certificate is the only anchor of a claim: it is what the operator proves
possession of, and nothing else opens the ceremony. The passkey registered
afterwards is an ordinary authentication factor on an identity that already
exists. Invitations bring in **tenant** administrators
([`docs/tenant/architecture.md`](../tenant/architecture.md)).

### 6b.3 The flow

```mermaid
sequenceDiagram
    participant Op as Operator
    participant CLI as platformctl admin claim
    participant PD as platformd (adminclaim)
    participant SDK as quicbaas SDK
    participant Br as Console (browser)

    Op->>CLI: run on the node
    CLI->>PD: GET /admin/claim/status
    PD->>SDK: list the admin's factors
    PD-->>CLI: claimed=false
    CLI->>PD: POST /admin/claim/challenge
    PD-->>CLI: nonce (single use, 2 min)
    CLI->>CLI: sign the nonce with the admin key
    CLI->>PD: POST /admin/claim/verify (certificate, nonce, signature)
    PD->>PD: chain, identity and signature checks
    PD-->>CLI: claim token (single use, 10 min)
    CLI-->>Op: token and console URL
    Op->>Br: paste the token
    Br->>PD: POST /admin/claim/passkey/begin (X-Admin-Claim)
    PD->>SDK: begin FIDO2 registration
    Br->>PD: POST /admin/claim/passkey/finish (X-Admin-Claim)
    PD->>PD: write the local admin user with role admin
    PD->>SDK: finish FIDO2 registration
    PD-->>Br: console bearer
```

Two proofs of possession are accepted:

| Situation | Proof |
|---|---|
| The **leaf** certificate of the TLS handshake is the admin's | The handshake itself: TLS proves possession of the leaf's private key. |
| Ordinary server-authenticated TLS (the CLI, the console) | A signature over the server's nonce, sent with the certificate. |

Both run the same certificate checks: a chain to the configured anchor, the
validity window, the TLS-client extended key usage, `CN == admin`, and a URI
SAN of exactly the shape
`spiffe://<trust-domain>/tenant/<operating tenant>/user/admin`.

The SPIFFE identity is mandatory. `quicbaas.spiffe-trust-domain` (a string,
`example.internal` in the built-in defaults) is a required
setting of the embedded server, so every first-boot admin certificate carries
the identity. The path is matched segment by segment, so a trust domain,
tenant or user name crafted to end in `user/admin` does not satisfy it. The
tenant segment is compared with the platform's operating tenant, because the
same CA also issues certificates for tenant users: an administrator named
`admin` in another tenant cannot claim the system admin.

The admin bundle that `/init` issues carries the same identity
(`pkg/app/backends.AdminIdentity`). Without a trust domain, `/init` refuses to
issue the bundle with `ErrAdminIdentityIncomplete`.

### 6b.4 Why the platform proves possession itself

On the in-process embedded transport, which `platformd` runs, the SDK's mTLS
login trusts a lookup key that the caller supplies. A certificate fingerprint
is not a secret, so accepting one over REST would authenticate anybody who
can read a public certificate. The platform is therefore the trust boundary
of this flow. It makes its own chain, identity and signature checks before it
calls the SDK.

### 6b.5 Fail-closed properties

- **The routes exist only where the ceremony can be verified.** Without an SDK
  ceremony client, a factor client, a trust anchor, an operating tenant or a
  configured admin e-mail address, they are not registered.
- **The flow is closed while an authenticator is enrolled** for the admin, so
  a copy of the bootstrap certificate cannot displace the operator's passkey.
  It is not irreversible: removing the last factor opens it again, which is
  the recovery path for a lost security key. A claim that completes over a
  revoked `fido2` factor raises a high-severity security event
  ([engineering.md](engineering.md) invariant 8a).
- **A multi-instance deployment refuses the ceremony.** Challenges and claim
  tokens live in the memory of one process, so several instances cannot keep
  them single-use. `Challenge`, `Prove`, `BeginPasskey` and `FinishPasskey`
  answer `ErrMultiInstanceUnsupported` (501 Not Implemented) when
  `MultiInstance` is set, whatever the transactions probe
  (`adminclaim.ProbeTransactions`) answers: the completion lease below cannot
  fence an enrolment that lands after the lease expired. Status still answers,
  so the console can tell this deployment from a broken one.
- **Status fails closed.** An SDK error is a 500, never "unclaimed".
- **Secrets are single-use, short-lived, limited in number and not kept.** The
  store holds the SHA-256 digest of each challenge and token and hashes what a
  caller presents. A restart invalidates all of them. At most 64 unspent
  challenges and 64 unspent claim tokens exist at a time; the next request gets
  429 (`ErrTooManyOutstanding`). The limit reserves its slot atomically, so
  concurrent callers cannot exceed it.
- **Every rejected proof is the same 403**, so a caller cannot probe the
  anchor, the identity rule and the challenge store one by one.
- **`passkey/finish` spends the claim token whatever the outcome**, so a failed
  attestation cannot be repeated against one proof.
- **Completion is serialised.** A lock makes the second of two concurrent
  claims see the first one's enrolment and get `ErrAlreadyClaimed`. A
  compare-and-swap lease on the store (`adminclaim/completion.go`) does the
  same between processes that share it. It is taken after the claim token is
  redeemed and before the factor history is read. A second holder gets
  `ErrClaimInProgress` (409), and a store that cannot run the transaction
  fails the claim closed (503). The lease expires after two minutes, its
  holder's work is limited to one, and it is released whatever the outcome.
- **The local admin record is written before the enrolment.** The enrolment
  closes the ceremony. A record grants nothing without a factor, so a store
  failure leaves the identity claimable. Only the token is issued after the
  enrolment; if that fails, the operator signs in with the new passkey.
- **A failed read is not an absent record.** `materialiseAdmin` stops when the
  user store cannot answer, and never replaces an existing admin record.
- **Only the handshake leaf counts.** A client may append any certificate to
  its chain, and TLS proves possession of the leaf's key alone.

## 6c. Server-side authorization — the gated set

The web API (`pkg/webservice/v1`) enforces authorization on the server. The
console hides what a user cannot do, but that is presentation only.

1. **`iam.SessionGuard`** (`pkg/webservice/v1/middleware/iam/guard.go`)
   implements `RequireRoles`, `RequireAllRoles`, `RequireTenant`,
   `RequireOwnTenant`, `RequireOwnTenantOrSystem` and
   `RequireOwnTenantNameOrSystem`. Every guard answers 401 when the request
   carries no session, so a guard mounted without an authenticator denies.
2. **The verifier publishes the session.** The JWT handler and the platform
   token middleware put the claims they verified on the request context as an
   `iam.IAMSession`. The guards never parse a token.

   `jwt.Service.ParseToken` accepts the platform JWT from the
   `Authorization: Bearer` header (`platformctl`, scripts, services) or from
   the `jwt` or `token` cookie (the console). The header wins. The `Bearer`
   scheme is required, so the verifier and the handlers always agree on which
   credential a request carries.
3. **Handlers read the verified session, never a token.** One verified
   identity drives both the decision and the tenant the handler acts on.
4. **`middleware.Authenticator`** adapts the authentication handler to the
   `func(http.Handler) http.Handler` shape that `mux.Router.Use` takes.

`Router.gated(roles...)` in `pkg/webservice/v1/authz.go` mounts the
authenticator and `RequireRoles` in front of a group of routes. If the
authentication handler cannot be built, the group answers 401 to every
request.

### The minimum gated set

**`/api/v1/iam/**` requires an authenticated caller with the `admin` role**,
reads included. The IAM, tenants, proxy and BMC routers and the PXE operator
and gateway routes also need a tenant guard, and stay unregistered when it
cannot be built. The KMS routes are registered but then refuse every request.

| Routes | Tenant guard | Rule |
|---|---|---|
| IAM routes that name a tenant, in the path or the `tenant_id` query | `RequireOwnTenant` | The named tenant is the caller's own. The system tenant gets no exception. A request that names no tenant uses the session's. |
| `/api/v1/iam/tenants` and `/api/v1/iam/tenants/{tenant}` | `RequireTenant` with the operating tenant | Tenant records belong to the control plane, so only the system tenant reaches them. A tenant admin reads their own tenant through `/api/v1/tenants`. |
| `/api/v1/kms/**`, `/api/v1/proxy/**`, `/api/v1/bmc/**`, the PXE operator and gateway routes | `RequireTenant` with the operating tenant | These act on one platform-wide store or key namespace. |

`TestRegisterRoutes_EveryTenantScopedRouteIsGuarded` walks the registered IAM
routes, so a new route cannot skip the guard of its neighbours.

### Reach

This section describes the `pkg/webservice/v1` router.
`TestRegisterRoutes_EveryRouteDeniesWithoutCredential` walks its finished
route table, sends a request without a credential to each route, and requires
a 401 or 403 from every route that the test does not list. The lists,
`publicRoutes` and `pendingRoutes` in `router_authz_test.go`, give the reason
for each entry. `TestRegisterRoutes_EveryDeclaredOpenRouteIsActuallyOpen`
asserts the opposite, so the lists cannot go stale.

`pkg/api/daemon.RESTServer` is a separate server with its own handlers in
`pkg/api/rest/`, and that audit does not walk it. It authenticates by mTLS or
platform token: `daemon.New` refuses to enable it without mTLS
(`ErrTransportAuthRequired`), and `restapi.ScopeGuard`
(`pkg/api/rest/route_scope.go`) checks a scope for each route. See
[`docs/daemon/api.md`](../daemon/api.md).

### The router is not the unit of authorization; the principal is

Some path prefixes serve two kinds of caller. Operators have a session.
Machines and invitees cannot have one, so a role gate over the whole prefix
would lock them out.

| Surface | Routes outside the role gate | What that caller presents |
|---|---|---|
| `/ca` | `/ca/bootstrap`, `/ca/crl`, `/ca/bundle`, `/ca/root`, `/ca/intermediate`, `/ca/info` | Nothing. The caller does not trust the platform yet, or is a relying party. |
| `/gateway` | `/gateway/telemetry`, `/gateway/desired-config/{id}`, `/gateway/vpn-leases/**` | A verified mTLS client certificate whose Common Name is the `gateway_id`: 401 without one, 403 for another gateway's id (`ControlPlane.authenticatedGateway`) |
| `/provisioning` | `/provisioning/config`, `/provisioning/config/nonce`, `/provisioning/sign`, `/provisioning/sessions/{sessionID}/poll` | EAB, plus the EK for signing, checked in the handler. The nonce and poll routes are the client's steps around that exchange. |
| `/device` | `/device/profile`, `/device/activate`, `/device/heartbeat`, `/device/boot/certificate` | A verified mTLS client certificate; for the boot certificate, a signature by the node's TPM-resident key over the connection |
| `/invitations` | `/invitations/accept`, `/invitations/token/{token}` | The invitation token |
| `/pxe` | `/pxe/webhook/complete`, mounted only when enabled | An HMAC-SHA256 of the body **and** a verified device client certificate ([`docs/ipxe/api.md`](../ipxe/api.md) §4) |
| `/attestation` | `/attestation/quote`, `/attestation/host`, `/attestation/clock` | An operator session, or a machine admitted by the node's caller policy ([`docs/attestation/api.md`](../attestation/api.md)) |

Three rules follow:

1. Check who calls each handler before you gate a prefix.
2. Split by principal, not by verb. `/ca/bootstrap` is a read that must stay
   open, and `/gateway/state` is a read that must be gated.
3. A route that authenticates its caller in another way needs its own test.
   The audit sees only that a request was refused, not what refused it.
   `TestGatewayFacingRoutes_RefuseACallerWithNoClientCertificate` and
   `TestGatewayFacingRoutes_AreNotBehindTheRoleGate` are the pair for the
   gateway.

### The gated surfaces

Each of these requires an authenticated caller with the `admin` role. Reads
are gated with the writes, because an inventory of keys, certificates or
workloads is what an attacker reads first.

| Surface | Why it is privileged |
|---|---|
| `/kms`, `/tenants`, `/tpm`, `/vtpm`, `/idevid`, `/ca/certificates/**`, and the CA `init`, `sign-csr` and `trust` routes | They hold, move or destroy credentials |
| `/platform/**`, except `/platform/service-registry` | Live configuration, service control, logs, and the health of each component |
| `/compute/**`, `/compute/images/**` | Workload lifecycle, container exec, image push and delete |
| `/sdn`, `/switches`, `/overlay`, `/dns`, `/eab`, `/ntp`, `/vpn`, `/proxy` | Network policy, tenant isolation, issuance credentials, the clock |
| `/gateway/status`, `/gateway/mode`, `/gateway/bgp/**`, `/gateway/ipam/**`, `/gateway/state/**` | Routing, addressing and the view of all gateways |
| `/bmc/**` | Out-of-band control of a machine |
| `/invitations`, `/platform/devices`, `/pxe`, `/provisioning/sessions/**`, `/provisioning/devices/**`, `/attestation`: the operator routes | Who joins a tenant, and what a machine boots with |
| `/cache`, `/messaging`, `/object-storage`, `/scheduler`, `/quicbaas` | The data services |

Several of these also check a scope for each route
(`middleware.ScopeAuthorizer`), so a platform token needs both the role and
the scope.

`/v2`, the OCI Distribution API at the host root, is gated for reads and
writes. A caller with a client certificate is judged by the node's caller
policy, as on the attestation quote route. Every other caller needs an
operator session with the `admin` role. `/compute/images` is the management
view of the same images.

`GET /api/v1/capabilities`, `/api/v1/config` and `/api/v1/events/{page}` need
an authenticated caller and no role.

#### `/api/v1/tenants` carries a within-tenant boundary the role cannot express

The `admin` role says that the caller is an administrator. It does not say of
which tenant, so a second guard decides that.

| Routes | Guard | Rule |
|---|---|---|
| `/tenants/{id}` and every `/{id}/**` | `RequireOwnTenantOrSystem` | The caller's own tenant, or the system tenant acting as the control plane |
| `GET /tenants`, `POST /tenants`, `POST /tenants/sync` | `RequireTenant` with the operating tenant | The operation covers all tenants |
| `GET /tenants/by-name/{name}` | `RequireOwnTenantNameOrSystem` | The caller's own tenant's name, or any name for the system tenant |

The by-name guard resolves the name first and then applies
`tenant.AuthorizeNameLookup`, the rule that gRPC, QUIC, MCP and the Unix
socket apply. Another tenant's name and an unknown name get the same 403
([`docs/tenant/api.md`](../tenant/api.md) §7).

### The permanently public routes

These answer a caller with no credential, and each must:

| Route | Why |
|---|---|
| `GET /api/v1/status` | Bootstrap liveness. The orchestrator (`pkg/bootstrap/orchestrator.go`) probes it on a node that has no credential yet. |
| `GET /health`, `GET /health/live`, `GET /health/ready` | Load-balancer and orchestrator probes at the host root. The body carries the overall status only. |
| `GET /api/v1/pubkey`, `GET /api/v1/certificate` | The server's own public key and certificate, which every TLS handshake presents |
| `/api/v1/login`, `/api/v1/login/refresh` | They issue the credential |
| `/api/v1/webauthn/**` | Registration and login run before a session exists |
| `/api/v1/admin/claim/**` | The ceremony of §6b, protected by the certificate proof |
| `GET /api/v1/ca/{bootstrap,crl,bundle,root,intermediate,info}`, `GET /v1/ca/bootstrap` at the host root | The CA's own chain, identity and CRL. No list of issued certificates and no key material. |
| `GET /api/v1/platform/service-registry` | Which REST surfaces are configured, so the console can show a dark one before login |
| `/api/v1/acme/**` | ACME authenticates by its own mechanisms: account keys and EAB. The directory, the nonce and the CA bundle are open by protocol. |

### What row #646 still owes

The row's pull request is an interim step, and the `auth` row stays open on
#646. An IAM or tenant gRPC call from a caller with no tenant-bound identity is
refused with `PermissionDenied`, unless kernel-verified Unix peer credentials
name root or the daemon's own account (`admitUnboundCaller`,
`pkg/api/daemon/iam_tenant_authz.go`). What is still open:

- **Platform permission vocabulary (upstream).** `concretePermissionCatalog`
  (`pkg/api/daemon/mtls_principal.go`) derives the permissions a certificate
  principal is checked for, and yields some, such as `device:read`, that the
  pinned IAM vocabulary does not define. The vocabulary belongs to go-qrdb and
  reaches the platform through the go-quicbaas SDK.
- **User lookup past the first page (upstream).** The pinned embedded
  transport's `User/List` drops the page size. In a tenant with more than 100
  users the fallback lookup refuses a user it did not see with `ErrTruncated`
  (`pkg/auth/iamuser/iamuser.go`).
- **Policy decisions for other tenants (upstream).** The SDK cannot bind a
  tenant for the engine's role lookup. `policyEnginePEP`
  (`pkg/api/daemon/iam_policy_engine_pep.go`) therefore decides only for the
  system tenant and refuses every other one.
- **SDK seams for `pkg/iam` and `pkg/service` (upstream).** The policy
  enforcement point, the KMS route tenant binding
  (`restScopeAuthorization.bindTenant`, `pkg/api/daemon/rest_scope.go`) and the
  test fixture `pkg/auth/iamuser/iamusertest` import go-quicbaas packages
  outside `sdk/go`. The KMS binding is an interim departure the owner approved
  until go-quicbaas #2987 ships; `rest_scope_tenant_seam_test.go` fails when
  the pinned SDK gains the setter.
- **A policy decision for each request.** The decision is made for the whole
  catalogue when the certificate is resolved, and the principal is reused for
  30 seconds. The transports then compare scopes locally.
- **Session revocation at the backbone.** `POST /api/v1/logout` records the
  revocation in the platform's own store ([api.md](api.md) §3). The
  [plan](../plans/646.md) has the backbone revoke its own bearer instead.

## 6d. Where access is decided and where a tenant is read

The tenant of a certificate caller is the first `OU` of the certificate
subject. The tenant of a token caller is the token's `tenant_id` claim. No
transport takes the caller's tenant from a header or from a request field.

### Access decisions

| # | Where | What it decides |
|---|---|---|
| A1 | `mtlsPeerAuthenticator.AuthenticatePeer`, `MTLSUnaryInterceptor` and `MTLSStreamInterceptor` (`pkg/api/daemon`) | On QUIC, REST and MCP a verified client certificate acts as the active IAM user it names in its tenant (`mtls_principal.go`): that user's roles, and only the scopes the IAM policy enforcement point allows. It is refused when IAM holds no active principal for it or cannot answer. gRPC admits it without a scope check for each method. |
| A2 | `AuthMiddleware.AuthorizeRequest` (`pkg/api/quic/auth.go`) | The scope of a QUIC operation. An operation with no permission, or a request with no decision point, is refused. |
| A3 | `buildGRPCMethodPermissions` and `preAuthMethods` (`pkg/api/grpc/method_permissions.go`) | The permission of each gRPC method. A method in neither is refused. |
| A4 | `opcodePermissions` and `categoryPermissions` (`pkg/api/quic/opcode_permissions.go`) | The permission of each QUIC operation |
| A5 | `declaredToolPermissions` (`pkg/api/mcp/authz.go`), with the table in `pkg/api/mcp/tool_permissions.go` | The permission of each MCP tool. A tool that is not in the table is refused. |
| A6 | `AuthFactorHandlers.callerAuthorized` (`pkg/api/rest/auth_factor_handlers.go`) | Who may issue an mTLS factor certificate: `IAMPEPClient.Check` decides. The names in the client certificate grant nothing. |
| A7 | `UnixRootOnlyUnaryInterceptor` (`pkg/api/daemon/unix_root_methods.go`), `AuthorizeSignCSR` (`pkg/api/grpc/ca_service.go`) | On the Unix socket the socket permissions admit the caller. The CA lifecycle methods, CSR signing and `Shutdown` also need a root peer. |
| A8 | `Router.gated` and `SessionGuard` (§6c) | The role and tenant rules of the web API |
| A9 | `ScopeGuard` (`pkg/api/rest/route_scope.go`) | The scope of each daemon REST route |
| A10 | `CheckPermission` (`pkg/api/mcp/dragondb_auth.go`) | An MCP permission through the IAM policy enforcement point. A token that names no tenant is refused. |
| A11 | `AuthorizeTenantAccess`, `AuthorizeCrossTenant` and `AuthorizeNameLookup` (`pkg/tenant/access.go`), `authorizeIAMTenant` (`pkg/api/daemon/iam_tenant_authz.go`) | Whether a caller may act on the tenant a request names. IAM, VPN, EAB and invitation requests are held to the caller's own tenant, with the system tenant's rights stated by each service. |
| A12 | `pkg/policy/opa` | Evidence questions: attestation, image and container admission, VPN posture and proxy routes. It is not a second role model. |

### Tenant sources

| # | Where | Source of the tenant |
|---|---|---|
| T1 | `MTLSAdapter.ExtractTenant` (`pkg/auth/mtls.go`) | First subject `OU`. A certificate without one is refused with `ErrTenantNotFound`. Used by the daemon's gRPC, QUIC, REST and MCP listeners and by `gatewayd`. |
| T2 | `X509PolicyExtractor.ExtractTenantID` (`pkg/sdn/policy/certificate.go`) | First subject `OU`. A certificate without one gets no port policy (`ErrMissingTenantID`). |
| T3 | `callerTenant` (`pkg/api/daemon/iam_tenant_authz.go`) | The verified platform token, client certificate or IAM session, in that order |
| T4 | `pkg/webservice/v1/middleware/tenant/context.go` | The `tenant_id` claim of the web session |
| T5 | `pkg/webservice/v1/adminclaim/proof.go` | The tenant segment of the SPIFFE URI SAN, compared with the operating tenant (§6b.3) |
| T6 | `WebAuthnRestHandler` (`pkg/webservice/v1/webauthn/webauthn.go`) | The operating tenant, set on every ceremony call |

## 7. What this feature deliberately does not do

- **It does not store identities.** Users, groups, roles and enrolments are in
  [`docs/iam/`](../iam/architecture.md).
- **`pkg/auth` does not make authorization decisions.** It turns a certificate
  into an identity. §6d lists where the decisions are made.
- **It does not issue or revoke certificates.** See
  [`docs/ca/`](../ca/architecture.md).
- **`pkg/auth` does not mint tokens.** The web login does (§5).
- **It does not implement WebAuthn, FIDO2 or PIV.** It uses them through the
  SDK. The WebAuthn REST handler sets the platform's operating tenant on every
  ceremony call and cannot be built without one.
- **It does not manage invitations.** See
  [`docs/tenant/architecture.md`](../tenant/architecture.md).
- **It does not enforce IDevID inside `Authenticate`.** See §6.
- **`pkg/auth` has no API surface of its own.** It is a library. See
  [api.md](api.md).

## 8. Related

- [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md)
- [`docs/web/engineering.md`](../web/engineering.md) — the `jwt` and `webauthn` configuration keys
- [`docs/iam/`](../iam/architecture.md) — identity, roles, policies
- [`docs/daemon/api.md`](../daemon/api.md) — transports and the authorization catalogs
- [`docs/ca/`](../ca/architecture.md) — certificate issuance and revocation
- [`docs/proxy/`](../proxy/architecture.md) — the edge authentication chain
- [`docs/attestation/`](../attestation/architecture.md) — what IDevID and IAK evidence is used for
