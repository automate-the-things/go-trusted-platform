// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package daemon

import (
	"context"
	"log/slog"
	"strconv"
	"strings"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"

	"github.com/jeremyhahn/go-trusted-platform/pkg/auth"
)

// tokenPrincipal is the caller a validated token names — the IAM subject a
// permission check is decided for.
type tokenPrincipal struct {
	Subject  string
	TenantID string
	Roles    []string
	// Groups and Attributes are the stored user's group IDs and ABAC
	// attributes; the certificate path fills them from the IAM user so the
	// PEP sees the same subject the REST session middleware builds.
	Groups     []string
	Attributes map[string]interface{}
}

// principalResolver validates a bearer token and returns the principal it
// names. grpcTokenValidator is the production implementation.
type principalResolver interface {
	ResolvePrincipal(ctx context.Context, token string) (*tokenPrincipal, error)
}

// ResolvePrincipal validates token exactly as ValidateToken does and returns
// the principal it names. A platform JWT carries subject, tenant and roles; a
// QuicBaaS-minted token carries no tenant, so its principal has an empty
// TenantID.
func (v *grpcTokenValidator) ResolvePrincipal(ctx context.Context, token string) (*tokenPrincipal, error) {
	if claims, err := v.platformJWTClaims(token); err == nil {
		return &tokenPrincipal{Subject: platformJWTSubject(claims), TenantID: claims.TenantID, Roles: claims.Roles}, nil
	}
	resp, err := v.validateWithQuicBaaS(ctx, token)
	if err != nil {
		return nil, err
	}
	if !resp.Valid {
		return nil, ErrTokenValidationFailed{}
	}
	return &tokenPrincipal{Subject: resp.UserID, Roles: resp.Roles}, nil
}

// TokenPrincipal implements grpc.PrincipalTokenValidator: the gRPC
// interceptor's legacy path binds the principal and tenant a local token names,
// so tenant-scoped RPCs see the caller (SPEC row 109).
func (v *grpcTokenValidator) TokenPrincipal(ctx context.Context, token string) (*platformtoken.AuthorizedContext, error) {
	p, err := v.ResolvePrincipal(ctx, token)
	if err != nil {
		return nil, err
	}
	return p.authorizedContext(), nil
}

// authorizedContext is the principal as handlers read it, without scopes.
func (p *tokenPrincipal) authorizedContext() *platformtoken.AuthorizedContext {
	return &platformtoken.AuthorizedContext{Subject: p.Subject, TenantID: p.TenantID, Roles: p.Roles}
}

// iamTokenAuthorizer is the QUIC AuthorizationChecker for tokens that carry no
// scope claims — the local validator used when platform tokens are off. It
// asks the IAM policy enforcement point whether the token's principal may
// perform the operation's action on its resource, the same decision
// IAMGRPCService.CheckPermission makes.
//
// It fails closed: a principal without a subject or a tenant is denied,
// because the PEP decides per tenant. QuicBaaS-minted tokens carry no tenant,
// so they cannot reach a classified QUIC operation through this path.
type iamTokenAuthorizer struct {
	principals principalResolver
	pep        quicbaassdk.IAMPEPClient
	// iam resolves a certificate principal's stored role grants; the
	// token path never uses it (its roles come from the token).
	iam quicbaassdk.IAMClient
}

// CheckPeerPermission implements quic.PeerAuthorizationChecker: a QUIC
// caller authenticated by its client certificate is decided by the IAM PEP
// for the certificate's stored IAM user in its tenant, never by a wildcard
// scope (#2016). The mTLS adapter sets the subject to the certificate's
// email SAN, else its CN, which the store does not take as a user ID, so the
// subject is first resolved to its stored user (PR #2082 review) with the
// IAM List lookup: the pinned SDK serves neither GetByEmail nor
// FindByUsername on its gRPC or REST/HTTP3 transports, and List is the user
// lookup it carries end to end. That user's canonical ID and roles go to the
// PEP, whose RBAC chain decides from the roles it is given and resolves no
// permission from none. A missing subject or tenant, a missing IAM client,
// an unknown or ambiguous subject, a user of another tenant or a lookup
// error is a denial; an error is never allow. With the pinned SDK only the
// first List page is read (its transports return no next-page token), so a
// caller past the first page of its tenant's users is denied (fail closed);
// certificateUser follows a page token as soon as the SDK returns one.
func (a *iamTokenAuthorizer) CheckPeerPermission(ctx context.Context, authCtx *platformtoken.AuthorizedContext, resource, action string) (bool, error) {
	if authCtx == nil || authCtx.Subject == "" || authCtx.TenantID == "" {
		return false, nil
	}
	// The peer's Subject is the IAM user ID mtlsPeerAuthenticator resolved
	// from the certificate; the handlers read the same Subject
	// (resolveCallerUserID), so the PEP decides on the subject they act as.
	// The user is read again here so a user disabled since the handshake
	// loses access at once.
	user, ok := a.certificateUser(ctx, authCtx.TenantID, authCtx.Subject)
	if !ok {
		return false, nil
	}
	return checkPrincipalPermission(ctx, a.pep, &tokenPrincipal{
		Subject:    authCtx.Subject,
		TenantID:   authCtx.TenantID,
		Roles:      user.Roles,
		Groups:     user.Groups,
		Attributes: certificateUserAttributes(user),
	}, resource, action)
}

// certificateUserListPageSize is the page size certificateUser asks List
// for: the pinned server's limit cap.
const certificateUserListPageSize = 1000

// certificateUserMaxPages bounds the certificate principal lookup: a tenant
// listed past this many pages (or a server that never ends its list) is a
// denial, never an unbounded loop.
const certificateUserMaxPages = 1000

// certificateUser resolves a certificate subject to the IAM user stored in
// tenantID: an email SAN subject by its email, any other subject (the CN) by
// its username. An email subject is matched after normalizeCertificateEmail,
// the IAM store's own email normalization; the username is matched as is.
// The pinned go-quicbaas SDK serves neither GetByEmail nor
// FindByUsername on its gRPC or REST/HTTP3 transports (gRPC answers
// Unimplemented; REST maps both to the users list and leaves the user
// empty), so the subject is matched in the tenant's List page, the one user
// lookup the SDK carries end to end. List is paged by NextPageToken, but
// the pinned SDK (v0.12.0-alpha) returns no next-page token on any
// transport, so only the first page is read: a caller beyond it is denied
// (fail closed). When the SDK returns a token the loop follows it, bounded
// by certificateUserMaxPages and a repeated-token check. ok is false when there is no IAM client,
// the lookup fails, no user or more than one user matches, the matched user
// has no ID or belongs to another tenant: the caller denies, and the cause
// is not passed on.
func (a *iamTokenAuthorizer) certificateUser(ctx context.Context, tenantID, userID string) (*sdkiam.User, bool) {
	return lookupCertificateUser(ctx, a.iam, tenantID, func(candidate *sdkiam.User) bool {
		return candidate.ID == userID
	})
}

// certificateSubjectIsEmail reports whether the certificate identity's
// subject came from its SAN email. Only then is the subject looked up by
// email: a CN that holds an '@' is a username (#2082 review).
func certificateSubjectIsEmail(identity *auth.Identity) bool {
	return identity != nil && identity.Email != "" && identity.ID == identity.Email
}

// certificateUserMatcher matches a stored user to a certificate subject: by
// normalized email for a SAN email subject, else by exact username.
func certificateUserMatcher(subject string, fromEmail bool) func(*sdkiam.User) bool {
	if fromEmail {
		normalized := normalizeCertificateEmail(subject)
		return func(candidate *sdkiam.User) bool {
			return normalizeCertificateEmail(candidate.Email) == normalized
		}
	}
	return func(candidate *sdkiam.User) bool { return candidate.Username == subject }
}

// certificateUserActive reports whether the stored user may act: its
// lifecycle is active (or, from a transport that fills only the SDK status,
// the status is active). Any other or unknown state is refused.
func certificateUserActive(user *sdkiam.User) bool {
	if user.Lifecycle != "" {
		return user.Lifecycle == "active"
	}
	return user.Status == sdkiam.UserStatusActive
}

// ErrCertificateUserNoLifecycle refuses a certificate peer whose stored
// user carries neither a lifecycle nor a status: it is not active (fail
// closed), and the error names the missing fields so an operator can see
// why (#2016).
type ErrCertificateUserNoLifecycle struct {
	User string
}

func (e ErrCertificateUserNoLifecycle) Error() string {
	return "iam user " + strconv.Quote(e.User) + " has no lifecycle or status: refused as not active"
}

// ErrCertificateUserInactive refuses a certificate peer whose stored user's
// lifecycle (or, without one, status) is set but not active.
type ErrCertificateUserInactive struct {
	User      string
	Lifecycle string
}

func (e ErrCertificateUserInactive) Error() string {
	return "iam user " + strconv.Quote(e.User) + " is " + e.Lifecycle + ": refused as not active"
}

// certificateUserRefusal is nil for an active stored user and otherwise the
// error naming why it is refused. It decides as certificateUserActive does.
func certificateUserRefusal(user *sdkiam.User) error {
	if certificateUserActive(user) {
		return nil
	}
	name := user.Username
	if name == "" {
		name = user.Email
	}
	if name == "" {
		name = user.ID
	}
	state := user.Lifecycle
	if state == "" && user.Status != sdkiam.UserStatusUnspecified {
		state = strings.ToLower(user.Status.String())
	}
	if state == "" {
		return ErrCertificateUserNoLifecycle{User: name}
	}
	return ErrCertificateUserInactive{User: name, Lifecycle: state}
}

// lookupCertificateUser lists the tenant's users to the last page (the
// pinned SDK serves no lookup by email, username or ID over every transport;
// go-quicbaas #2709 pages ListUsers) and returns the one match. It fails
// closed: no IAM client, a list error, a page that says HasMore but names no
// next page, a repeated token, more than certificateUserMaxPages pages, no
// match, more than one match, a match in another tenant, or a user that is
// not active.
func lookupCertificateUser(ctx context.Context, iam quicbaassdk.IAMClient, tenantID string, match func(*sdkiam.User) bool) (*sdkiam.User, bool) {
	if iam == nil {
		return nil, false
	}
	users := iam.User()
	if users == nil {
		return nil, false
	}
	lookupCtx, cancel := context.WithTimeout(ctx, iamRequestTimeout)
	defer cancel()
	var found *sdkiam.User
	seenTokens := map[string]bool{}
	pageToken := ""
	read := 0
	for {
		resp, err := users.List(lookupCtx, tenantID, &sdkiam.ListUsersRequest{
			PageSize:  certificateUserListPageSize,
			PageToken: pageToken,
		})
		if err != nil || resp == nil {
			return nil, false
		}
		read += len(resp.Users)
		for i := range resp.Users {
			candidate := &resp.Users[i]
			if !match(candidate) {
				continue
			}
			if found != nil {
				// An ambiguous subject is refused.
				return nil, false
			}
			found = candidate
		}
		next := resp.Pagination.NextPageToken
		if next == "" {
			if resp.Pagination.HasMore || resp.Pagination.TotalCount > read {
				// More users exist but cannot be read: a later
				// duplicate could not be ruled out.
				return nil, false
			}
			break
		}
		if seenTokens[next] || len(seenTokens) >= certificateUserMaxPages {
			// A repeating token or an unbounded list fails closed.
			return nil, false
		}
		seenTokens[next] = true
		pageToken = next
	}
	if found == nil || found.ID == "" || found.TenantID != tenantID {
		return nil, false
	}
	if err := certificateUserRefusal(found); err != nil {
		// Logged so an operator can see why the peer was refused (#2016).
		slog.Warn("certificate peer refused", "tenant", tenantID, "user_id", found.ID, "error", err)
		return nil, false
	}
	return found, true
}

// ErrCertificateUserNotResolved is returned when a verified client
// certificate maps to no single active IAM user in its tenant.
type ErrCertificateUserNotResolved struct{}

func (ErrCertificateUserNotResolved) Error() string {
	return "the client certificate maps to no single active IAM user"
}

// normalizeCertificateEmail mirrors the IAM store's NormalizeEmail
// (lowercase and trim), which canonicalizes every stored email key, so a
// certificate's email SAN is compared with stored emails in the same form.
func normalizeCertificateEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

// certificateUserAttributes builds the PEP subject attributes of a stored
// user the way the REST session middleware does
// (pkg/webservice/v1/middleware/iam/session.go): each Metadata entry is an
// attribute. Nil when the user has none.
func certificateUserAttributes(user *sdkiam.User) map[string]interface{} {
	if user == nil || user.Metadata == nil {
		return nil
	}
	attrs := make(map[string]interface{}, len(user.Metadata))
	for k, v := range user.Metadata {
		attrs[k] = v
	}
	return attrs
}

// newIAMTokenAuthorizer returns an authorizer backed by pep. Both arguments
// are required; without a PEP there is no decision to delegate to.
func newIAMTokenAuthorizer(principals principalResolver, pep quicbaassdk.IAMPEPClient) (*iamTokenAuthorizer, error) {
	if principals == nil {
		return nil, ErrInvalidConfig{Reason: "IAM token authorizer requires a token validator"}
	}
	if pep == nil {
		return nil, ErrPEPClientNotAvailable{}
	}
	return &iamTokenAuthorizer{principals: principals, pep: pep}, nil
}

// CheckPermission implements quic.AuthorizationChecker.
func (a *iamTokenAuthorizer) CheckPermission(ctx context.Context, token, resource, action string) (bool, error) {
	_, allowed, err := a.AuthorizePrincipal(ctx, token, resource, action)
	return allowed, err
}

// AuthorizePrincipal implements quic.PrincipalAuthorizationChecker: it returns
// the principal the PEP decided on, and none for a refusal.
func (a *iamTokenAuthorizer) AuthorizePrincipal(ctx context.Context, token, resource, action string) (*platformtoken.AuthorizedContext, bool, error) {
	principal, err := a.principals.ResolvePrincipal(ctx, token)
	if err != nil {
		return nil, false, err
	}
	allowed, err := checkPrincipalPermission(ctx, a.pep, principal, resource, action)
	if err != nil || !allowed {
		return nil, false, err
	}
	return principal.authorizedContext(), true, nil
}

// checkPrincipalPermission asks the IAM policy enforcement point whether
// principal may perform action on resource. An empty resource or action is
// refused before the PEP is asked: no permission names nothing (#926). A
// principal without a subject or tenant is denied, and a PEP that cannot
// answer fails the check closed. The principal's tenant goes to the PEP both
// as the subject's tenant and as the request's TenantID, the tenant context
// docs/SPEC.md requires (PR #2082 Codex round 3).
func checkPrincipalPermission(ctx context.Context, pep quicbaassdk.IAMPEPClient, principal *tokenPrincipal, resource, action string) (bool, error) {
	if strings.TrimSpace(resource) == "" || strings.TrimSpace(action) == "" {
		return false, ErrEmptyPermission{Resource: resource, Action: action}
	}
	if pep == nil {
		return false, ErrPEPClientNotAvailable{}
	}
	if principal == nil || principal.Subject == "" || principal.TenantID == "" {
		return false, nil
	}

	checkCtx, cancel := context.WithTimeout(ctx, iamRequestTimeout)
	defer cancel()

	resp, err := pep.Check(checkCtx, &sdkiam.CheckRequest{
		Subject: sdkiam.CheckSubject{
			ID:         principal.Subject,
			TenantID:   principal.TenantID,
			Roles:      principal.Roles,
			Groups:     principal.Groups,
			Attributes: principal.Attributes,
		},
		TenantID: principal.TenantID,
		Action:   action,
		Resource: resource,
	})
	if err != nil {
		return false, ErrIAMPermissionCheckFailed{Cause: err}
	}
	return resp != nil && resp.Allowed, nil
}

// ErrPEPClientNotAvailable is returned when the PEP client is nil.
type ErrPEPClientNotAvailable struct{}

func (e ErrPEPClientNotAvailable) Error() string {
	return "PEP client is not available"
}

// ErrEmptyPermission is returned when a permission check names no resource or
// no action. It is a denial, never an allow (#926).
type ErrEmptyPermission struct {
	Resource string
	Action   string
}

func (e ErrEmptyPermission) Error() string {
	return "permission check refused: resource " + strconv.Quote(e.Resource) + " and action " + strconv.Quote(e.Action) + " must both be named"
}
