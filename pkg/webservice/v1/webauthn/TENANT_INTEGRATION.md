# WebAuthn Tenant Integration

This document describes how the WebAuthn registration flow uses the TenantUserService to register users in a multi-tenant platform.

## Overview

The WebAuthn handler (`webauthn.go`) registers users with WebAuthn/FIDO2 credentials. The SDK's FIDO2 client runs the ceremony. The handler:

1. Accepts an optional invitation token during registration
2. Uses TenantUserService to create the user in a tenant
3. Issues a JWT with tenant claims

The routes are under `/api/v1`:

| Route | Handler method |
|---|---|
| `/webauthn/registration/begin` | `BeginRegistration` |
| `/webauthn/registration/finish` | `FinishRegistration` |
| `/webauthn/registration/status` (GET) | `RegistrationStatus` |
| `/webauthn/login/begin` | `BeginLogin` |
| `/webauthn/login/finish` | `FinishLogin` |

The routes are registered only when the relying party ID and at least one origin are configured, and the SDK FIDO2 client, the login driver and the tenant user service are available.

## Registration Flow

### 1. BeginRegistration

`BeginRegistration` takes the email address and an optional invitation token:

```go
type BeginRegistrationRequest struct {
    Email           string `json:"email"`
    InvitationToken string `json:"invitation_token,omitempty"`
}
```

It works in this order:
- Check that the email address is present and valid (400)
- Without an invitation token, answer 403 unless `quicbaas.self-service-registration.enabled` is `true`. The default is `false`
- With an invitation token, check the invitation
- Answer 409 when the user already exists
- Start the ceremony through the SDK
- Store the pending registration with the email address and the invitation token
- Return the creation options (`publicKey`) and a `session_id`

### 2. Registration Entity

`entities.Registration` holds the pending registration. This flow fills three of its fields:

- `ID` - a digest of the WebAuthn user handle (`publicKey.user.id`)
- `Email` - the email address from the begin request
- `InvitationToken` - the invitation token, empty when there is none

The ceremony state stays in the SDK. The platform does not store it.

### 3. FinishRegistration

The browser sends the WebAuthn credential JSON as the request body (at most 64 KB) and two headers:

- `X-User-Id` - `publicKey.user.id` from the begin response, base64url encoded
- `X-Session-Id` - the `session_id` from the begin response

`FinishRegistration` works in this order:
1. Read the pending registration (404 when there is none)
2. Without an invitation token, check again that self-service registration is on (403)
3. Complete the ceremony through the SDK (400 on failure)
4. Call `RegisterInvitedUser` when the registration holds an invitation token, otherwise `RegisterNewUser`
5. Delete the pending registration
6. Issue the JWT with `TenantUserService.IssueToken`. The answer is 403 when the user has no tenant or belongs to the platform's operating tenant

The payload of a successful response is:

```go
type FinishRegistrationResponse struct {
    Token    string `json:"token"`
    TenantID string `json:"tenant_id"`
}
```

### 4. ServiceParams

`ServiceParams` holds the handler's dependencies:

```go
type ServiceParams struct {
    Config                    *Config
    Debug                     bool
    Logger                    *logging.Logger
    RegistrationService       service.RegistrationServicer
    ResponseWriter            response.HttpWriter
    SessionService            service.WebAuthnSessionServicer
    PublicRegistrationEnabled bool // self-service registration
    UserService               service.UserServicer
    TenantUserService         service.TenantUserServicer // required: sessions land in the user's workspace
    InvitationService         service.InvitationServicer
    FIDO2Client               quicbaassdk.FIDO2Client // required
    LoginDriver               *login.Driver           // required
    TenantID                  string                  // required: the platform's operating tenant
}
```

`NewHandler` also requires a `Config` with the relying party ID and at least one origin.

### 5. TenantUserService Interface

`TenantUserServicer` is in `pkg/platform/service/tenant_user.go`. The registration flow uses these methods:

```go
type TenantUserServicer interface {
    // RegisterNewUser creates a new tenant and sets the user as owner
    RegisterNewUser(ctx context.Context, user *entities.User) (*RegisterResult, error)

    // RegisterInvitedUser validates the invitation and joins the user to its tenant
    RegisterInvitedUser(ctx context.Context, user *entities.User, invitationToken string) (*RegisterResult, error)

    // IssueToken generates a JWT with tenant claims
    IssueToken(ctx context.Context, user *entities.User) (string, error)

    // ... further methods
}

type RegisterResult struct {
    User        *entities.User
    Tenant      *tenant.TenantEntity
    IsNewTenant bool
    Token       string // optional, may be empty
}
```

`RegisterNewUser` names the new tenant with a random UUID and records the email address in the tenant label `owner_email`. The user becomes the tenant owner with the role `admin`. `RegisterInvitedUser` takes the tenant, the role and the ownership from the invitation. Both also create the user in the IAM tenant when the IAM client is available. When a step fails, the service tries to undo what it saved. One case differs: when only the last step, accepting the invitation, fails, the user is kept, and a later login with the same passkey completes it.

### 6. JWT Claims

The JWT carries the tenant claims (`pkg/webservice/v1/jwt/service.go`):

```go
type TokenClaims struct {
    Services      []uint64 `json:"svcs"`
    UID           string   `json:"uid,omitempty"`
    UserIDStr     string   `json:"user_id"`
    Email         string   `json:"email,omitempty"`
    TenantID      string   `json:"tenant_id,omitempty"`
    IsTenantOwner bool     `json:"is_tenant_owner,omitempty"`
    Roles         []string `json:"roles,omitempty"`
    jwt.RegisteredClaims
}
```

`uid` and `user_id` are strings, because a user ID can be larger than a JSON number holds exactly.

## Error Handling

The errors of the registration flow and the HTTP status of each:

- `ErrInvitationNotFound` (404) - Invitation token is invalid
- `ErrInvitationExpired` (400) - Invitation has expired
- `ErrInvitationAlreadyAccepted` (400) - Invitation was already accepted
- `ErrInvitationRevoked` (400) - Invitation was revoked
- `ErrInvitationEmailMismatch` (400) - Registration email doesn't match invitation email
- `ErrPublicRegistrationDisabled` (403) - No invitation token and self-service registration is off
- `ErrOperatingTenant` (403) - The user has no tenant, or the tenant is the platform's operating tenant
- `ErrUserAlreadyExists` (409) - The email address is already registered
- `ErrInvitationRedemptionInProgress` (409) - Another registration of the same email address is running
- `ErrTenantCreationFailed` (500, with a generic message) - Failed to create tenant for new user

## Security Considerations

- Invitation tokens should be single-use and expire after a reasonable time (e.g., 7 days)
- Email verification should match the invitation email
- Rate limiting should be applied to prevent invitation enumeration
- Invitation tokens should be cryptographically secure random values
- Failed registration attempts should not leak whether an invitation exists
