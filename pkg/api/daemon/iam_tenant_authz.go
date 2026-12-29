package daemon

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"os"
	"slices"
	"strconv"
	"strings"

	grpcapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/grpc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/mcp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/quic"
	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/channelbind"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util/peercred"
	webiam "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware/iam"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// callerTenant reports the tenant the authenticated caller is bound to. The
// second result is false when the caller carries no tenant-bound identity:
// the Unix-socket operator, authenticated by peer credentials, and a caller of
// a daemon run with SkipIAMValidation. Only the first is admitted, and only
// when its peer UID is the daemon's service account or root, see
// admitUnboundCaller.
//
// The sources mirror the REST session: a validated platform token (gRPC,
// QUIC or MCP) carries its tenant_id claim, an mTLS client certificate carries
// the tenant the certificate authenticator extracted from it, and a REST
// caller that reaches these servers with its request context carries the
// verified platform token or IAM session the webservice middleware stored,
// in the order callerPrincipal reads them.
func callerTenant(ctx context.Context) (string, bool) {
	if authCtx, ok := grpcapi.AuthorizedContextFromContext(ctx); ok && authCtx != nil {
		return authCtx.TenantID, true
	}
	if authCtx, ok := quic.AuthorizedContextFromContext(ctx); ok && authCtx != nil {
		return authCtx.TenantID, true
	}
	if authCtx, ok := mcp.AuthorizedContextFromContext(ctx); ok && authCtx != nil {
		return authCtx.TenantID, true
	}
	if identity := IdentityFromContext(ctx); identity != nil {
		return identity.TenantID, true
	}
	if authCtx, ok := webiam.AuthorizedContextFromContext(ctx); ok && authCtx != nil {
		return authCtx.TenantID, true
	}
	if session, ok := webiam.GetSessionFromContext(ctx); ok && session != nil {
		return session.TenantID(), true
	}
	return "", false
}

// tokenCaller classifies a caller for a rule that binds platform-token
// callers only (the BMC account toggles' system-tenant rule). isToken is
// true for a caller that presented a platform bearer token on any
// transport; tenantKnown reports whether that token's tenant was verified
// and carried on ctx. A token caller on a legacy (bool-only) validation
// path has no verified tenant: it reports isToken true and tenantKnown
// false, and the rule refuses it. A caller authenticated by its transport
// alone (an operator client certificate on QUIC, MCP or gRPC, the
// Unix-socket operator, the embedded host) carries no token and reports
// isToken false, even when a peer grant with the certificate's tenant is on
// ctx.
func tokenCaller(ctx context.Context) (tenantID string, isToken, tenantKnown bool) {
	if token, _ := grpcapi.TokenFromContext(ctx); token != "" {
		if authCtx, ok := grpcapi.AuthorizedContextFromContext(ctx); ok && authCtx != nil {
			return authCtx.TenantID, true, true
		}
		return "", true, false
	}
	if token, _ := quic.TokenFromContext(ctx); token != "" {
		if authCtx, ok := quic.AuthorizedContextFromContext(ctx); ok && authCtx != nil {
			return authCtx.TenantID, true, true
		}
		return "", true, false
	}
	if mcp.TokenFromContext(ctx) != "" {
		if authCtx, ok := mcp.AuthorizedContextFromContext(ctx); ok && authCtx != nil {
			return authCtx.TenantID, true, true
		}
		if tenantID, ok := mcp.PEPTenantFromContext(ctx); ok {
			return tenantID, true, true
		}
		return "", true, false
	}
	// A gRPC grant with no token on ctx: the interceptor binds a grant only
	// for a token, so it is treated as one.
	if authCtx, ok := grpcapi.AuthorizedContextFromContext(ctx); ok && authCtx != nil {
		return authCtx.TenantID, true, true
	}
	if authCtx, ok := webiam.AuthorizedContextFromContext(ctx); ok && authCtx != nil {
		return authCtx.TenantID, true, true
	}
	if session, ok := webiam.GetSessionFromContext(ctx); ok && session != nil {
		return session.TenantID(), true, true
	}
	return "", false, false
}

// restCertificateKey is the request context key of the client certificate that
// authenticated a daemon REST request without a bearer token.
type restCertificateKey struct{}

// certificateCaller returns the name in the client certificate of a caller
// authenticated by it alone, whichever transport carried it: the email SAN, or
// else the common name (certificateName). subject is empty when the
// certificate has neither, and the caller must be refused.
// mtlsPeerAuthenticator grants every such caller the same scope and role, so a
// rule about the holder's own roles resolves the subject instead
// (lookupCertificateUser).
func certificateCaller(ctx context.Context) (subject string, fromEmail, ok bool) {
	if identity := IdentityFromContext(ctx); identity != nil {
		if _, isToken, _ := tokenCaller(ctx); isToken {
			return "", false, false
		}
		subject, fromEmail = certificateName(identity.Email, identity.Name)
		return subject, fromEmail, true
	}
	if cert, isREST := ctx.Value(restCertificateKey{}).(*x509.Certificate); isREST {
		subject, fromEmail = leafName(cert)
		return subject, fromEmail, true
	}
	if authCtx, isQUIC := quic.AuthorizedContextFromContext(ctx); isQUIC && authCtx != nil {
		if token, _ := quic.TokenFromContext(ctx); token == "" {
			subject, fromEmail = leafName(leafCertificate(quic.ConnectionTLS(ctx)))
			return subject, fromEmail, true
		}
	}
	if authCtx, isMCP := mcp.AuthorizedContextFromContext(ctx); isMCP && authCtx != nil && mcp.TokenFromContext(ctx) == "" {
		state, _, _ := channelbind.ConnectionTLS(ctx)
		subject, fromEmail = leafName(leafCertificate(state))
		return subject, fromEmail, true
	}
	return "", false, false
}

// certificateName is the name a certificate gives its holder: its email SAN,
// or else its common name. The identity's subject is not used, because the
// certificate authenticator falls back to a serial number or a DNS name, and
// neither names a user. Both absent is the empty name.
func certificateName(email, commonName string) (name string, fromEmail bool) {
	if strings.TrimSpace(email) != "" {
		return email, true
	}
	if strings.TrimSpace(commonName) != "" {
		return commonName, false
	}
	return "", false
}

// leafName is certificateName of cert; a missing certificate has no name.
func leafName(cert *x509.Certificate) (name string, fromEmail bool) {
	if cert == nil {
		return "", false
	}
	email := ""
	if len(cert.EmailAddresses) > 0 {
		email = cert.EmailAddresses[0]
	}
	return certificateName(email, cert.Subject.CommonName)
}

// leafCertificate is the verified client certificate of a connection, or nil.
func leafCertificate(state *tls.ConnectionState) *x509.Certificate {
	if state == nil || len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
		return nil
	}
	return state.VerifiedChains[0][0]
}

// admitUnboundCaller decides a caller with no tenant-bound identity. It is
// admitted only with kernel-verified Unix peer credentials whose UID is the
// daemon's service account (its own effective UID, as the embedded host
// presents) or root; a peer with any other UID is refused with
// codes.PermissionDenied and ErrUnboundCallerUID, so the socket file mode is
// not the only gate. Any other unbound caller, such as one of a daemon run
// with SkipIAMValidation, is refused with codes.PermissionDenied.
func admitUnboundCaller(ctx context.Context) error {
	if creds, ok := peercred.UnixCredentialsFromContext(ctx); ok {
		// Effective UIDs are 32-bit kernel values, so the conversion is exact.
		if creds.UID == 0 || creds.UID == uint32(os.Geteuid()) {
			return nil
		}
		return status.Error(codes.PermissionDenied, ErrUnboundCallerUID{UID: creds.UID}.Error())
	}
	return status.Error(codes.PermissionDenied, ErrUnboundCaller{}.Error())
}

// callerUserID returns the authenticated caller's numeric user id: the
// subject of a platform token (gRPC, QUIC or MCP) or the IAM user id an mTLS
// identity resolved to. It reports false when the caller has none, or when
// the id is not a positive decimal integer.
func callerUserID(ctx context.Context) (uint64, bool) {
	id, err := strconv.ParseUint(callerSubject(ctx), 10, 64)
	if err != nil || id == 0 {
		return 0, false
	}
	return id, true
}

// callerSubject returns the verified caller's raw subject: a decimal IAM
// user id, or a login name or email that has to be resolved to one.
func callerSubject(ctx context.Context) string {
	subject, _ := callerPrincipal(ctx)
	return subject
}

// callerPrincipal returns the verified caller's raw subject and, from the
// same credential, the other names it carries (the mTLS certificate email
// and common name, or the IAM session email).
func callerPrincipal(ctx context.Context) (string, []string) {
	if authCtx, ok := grpcapi.AuthorizedContextFromContext(ctx); ok && authCtx != nil {
		return authCtx.Subject, nil
	} else if authCtx, ok := quic.AuthorizedContextFromContext(ctx); ok && authCtx != nil {
		return authCtx.Subject, nil
	} else if authCtx, ok := mcp.AuthorizedContextFromContext(ctx); ok && authCtx != nil {
		return authCtx.Subject, nil
	} else if identity := IdentityFromContext(ctx); identity != nil {
		return identity.UserID, []string{identity.Email, identity.Name}
	} else if authCtx, ok := webiam.AuthorizedContextFromContext(ctx); ok && authCtx != nil {
		// The webservice REST path stores the verified platform token here.
		return authCtx.Subject, nil
	} else if session, ok := webiam.GetSessionFromContext(ctx); ok && session != nil {
		// The webservice REST path stores a verified IAM session here.
		return session.UserID(), []string{session.Email()}
	}
	return "", nil
}

// callerEmails returns the verified caller's login names or emails, in
// order and without blanks or repeats, for resolution to a stored IAM user.
func callerEmails(ctx context.Context) []string {
	subject, aliases := callerPrincipal(ctx)
	var out []string
	for _, v := range append([]string{subject}, aliases...) {
		if v == "" || slices.Contains(out, v) {
			continue
		}
		out = append(out, v)
	}
	return out
}

// authorizeIAMTenant refuses an IAM request that names a tenant other than
// the caller's own, with codes.PermissionDenied — the same refusal the REST
// IAM tree gives with 403 from RequireOwnTenant, so no transport answers a
// tenant-bound caller from another tenant.
func authorizeIAMTenant(ctx context.Context, requested string) error {
	caller, bound := callerTenant(ctx)
	if !bound {
		return admitUnboundCaller(ctx)
	}
	if err := iamTenantDecision(caller, requested); err != nil {
		return status.Error(codes.PermissionDenied, err.Error())
	}
	return nil
}

// iamTenantDecision is the own-tenant rule every transport applies to a
// bound caller: the request may name only the caller's tenant. gRPC, QUIC
// and MCP reach it through authorizeIAMTenant; REST calls it directly with
// the tenant of the authenticated caller. A bound caller with no tenant is
// never admitted, even when the request names no tenant either.
func iamTenantDecision(caller, requested string) error {
	if caller == "" {
		return ErrIAMTenantForbidden{Requested: requested}
	}
	if caller == requested {
		return nil
	}
	return ErrIAMTenantForbidden{Requested: requested}
}

// authorizeSystemCaller refuses a cross-tenant request — creating or listing
// tenants — from any tenant-bound caller but the system tenant
// (tenant.AuthorizeCrossTenant), with codes.PermissionDenied. It is the rule
// the REST trees enforce with RequireSystemTenant; a caller with no
// tenant-bound identity is admitted only with Unix peer credentials (a
// SkipIAMValidation caller without them is refused, see admitUnboundCaller),
// and an unset
// systemTenantID admits no tenant-bound caller.
func authorizeSystemCaller(ctx context.Context, systemTenantID, method string) error {
	caller, bound := callerTenant(ctx)
	if !bound {
		return admitUnboundCaller(ctx)
	}
	if err := systemCallerDecision(systemTenantID, caller, method); err != nil {
		return status.Error(codes.PermissionDenied, err.Error())
	}
	return nil
}

// systemCallerDecision is the system-tenant rule every transport applies to
// a bound caller: only the system tenant may run a cross-tenant method.
func systemCallerDecision(systemTenantID, caller, method string) error {
	return tenant.AuthorizeCrossTenant(tenant.IsSystemTenant(systemTenantID, caller), method)
}
