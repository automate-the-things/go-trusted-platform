package daemon

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"os"
	"slices"
	"strconv"

	"github.com/jeremyhahn/go-trusted-platform/internal/guardedcredential"
	grpcapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/grpc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/mcp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/quic"
	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/channelbind"
	platformservice "github.com/jeremyhahn/go-trusted-platform/pkg/platform/service"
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
// QUIC or MCP) carries its tenant_id claim, or on MCP's older token path the
// tenant the decision point admitted it in, an mTLS client certificate carries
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
	if tenantID, ok := mcp.PEPTenantFromContext(ctx); ok {
		return tenantID, true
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

// tokenCallerTenant returns the tenant of a platform-token caller (gRPC,
// QUIC, MCP or web session). Unlike callerTenant it ignores an mTLS
// identity: callers authenticated by the transport alone (an operator
// client certificate, the Unix-socket operator, the embedded host) carry
// no token and report false.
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

// callerTransport names the transport an authenticated caller arrived on.
type callerTransport string

const (
	callerTransportGRPC callerTransport = "grpc"
	callerTransportREST callerTransport = "rest"
	callerTransportQUIC callerTransport = "quic"
	callerTransportMCP  callerTransport = "mcp"
)

// callerCredential names what an authenticated caller proved its identity
// with.
type callerCredential string

const (
	callerCredentialToken       callerCredential = "token"
	callerCredentialCertificate callerCredential = "certificate"
	callerCredentialSession     callerCredential = "session"
)

// authenticatedCaller is the verified caller of a request: the transport it
// came over, the credential it proved itself with, and the names that
// credential binds it to.
type authenticatedCaller struct {
	Transport  callerTransport
	Credential callerCredential
	// Subject is a token's or session's subject: a decimal IAM user id, or
	// an e-mail that has to be resolved to one. A certificate has none: its
	// common name, and an ID derived from it, never name an IAM user.
	Subject string
	// Emails are the e-mail addresses the credential binds the caller to: a
	// certificate's one SAN e-mail address, or an IAM session's e-mail.
	Emails []string
	// SANEmails is the number of SAN e-mail addresses of a certificate.
	// Only a certificate with exactly one names a user; one with several
	// is refused (#3359).
	SANEmails int
}

// names returns the names that may resolve to the caller's IAM user, in
// order and without duplicates.
func (c authenticatedCaller) names() []string {
	var out []string
	for _, v := range append([]string{c.Subject}, c.Emails...) {
		if v == "" || slices.Contains(out, v) {
			continue
		}
		out = append(out, v)
	}
	return out
}

// bearerCaller is a caller authenticated by a token whose subject is subject.
func bearerCaller(transport callerTransport, subject string) authenticatedCaller {
	return authenticatedCaller{Transport: transport, Credential: callerCredentialToken, Subject: subject}
}

// certificateCaller is a caller authenticated by a verified client
// certificate whose SAN e-mail addresses are emails. It is the one rule of
// every transport: the certificate names a user only through exactly one
// SAN e-mail address; with none it names nobody, and with several it is
// refused, since no address is more the holder's than another (#3359).
func certificateCaller(transport callerTransport, emails []string) authenticatedCaller {
	c := authenticatedCaller{Transport: transport, Credential: callerCredentialCertificate, SANEmails: len(emails)}
	if len(emails) == 1 {
		c.Emails = []string{emails[0]}
	}
	return c
}

// leafEmails returns the SAN e-mail addresses of leaf, or none for nil.
func leafEmails(leaf *x509.Certificate) []string {
	if leaf == nil {
		return nil
	}
	return leaf.EmailAddresses
}

// verifiedLeaf returns the leaf of the first verified chain of state, or nil.
func verifiedLeaf(state *tls.ConnectionState) *x509.Certificate {
	if state == nil || len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
		return nil
	}
	return state.VerifiedChains[0][0]
}

// authenticatedCallerFromContext returns the verified caller of ctx on every
// transport. The boolean is false for a caller with no identity, such as the
// Unix-socket operator.
//
// A REST caller is the one the route's scope guard admitted, with its bearer
// token or verified client certificate. A gRPC grant is bound only for a
// token; a gRPC client certificate is the mTLS interceptor's identity. A
// QUIC or MCP grant with no token on ctx is the connection's verified client
// certificate. The webservice middleware stores a REST token or IAM session.
func authenticatedCallerFromContext(ctx context.Context) (authenticatedCaller, bool) {
	if credential, ok := guardedcredential.FromContext(ctx); ok {
		if credential.Certificate != nil {
			return certificateCaller(callerTransportREST, leafEmails(credential.Certificate)), true
		}
		if authCtx, ok := grpcapi.AuthorizedContextFromContext(ctx); ok && authCtx != nil {
			return bearerCaller(callerTransportREST, authCtx.Subject), true
		}
	}
	if authCtx, ok := grpcapi.AuthorizedContextFromContext(ctx); ok && authCtx != nil {
		return bearerCaller(callerTransportGRPC, authCtx.Subject), true
	}
	if authCtx, ok := quic.AuthorizedContextFromContext(ctx); ok && authCtx != nil {
		if token, _ := quic.TokenFromContext(ctx); token != "" {
			return bearerCaller(callerTransportQUIC, authCtx.Subject), true
		}
		return certificateCaller(callerTransportQUIC, leafEmails(verifiedLeaf(quic.ConnectionTLS(ctx)))), true
	}
	if authCtx, ok := mcp.AuthorizedContextFromContext(ctx); ok && authCtx != nil {
		if mcp.TokenFromContext(ctx) != "" {
			return bearerCaller(callerTransportMCP, authCtx.Subject), true
		}
		state, _, _ := channelbind.ConnectionTLS(ctx)
		return certificateCaller(callerTransportMCP, leafEmails(verifiedLeaf(state))), true
	}
	if identity := IdentityFromContext(ctx); identity != nil {
		// Emails are the certificate's SAN e-mail addresses; ID and UserID
		// come from the common name or another field the issuer did not
		// bind to an account, so they never name an IAM user (#3359).
		emails := identity.Emails
		if emails == nil && identity.Email != "" {
			emails = []string{identity.Email}
		}
		return certificateCaller(callerTransportGRPC, emails), true
	}
	if authCtx, ok := webiam.AuthorizedContextFromContext(ctx); ok && authCtx != nil {
		return bearerCaller(callerTransportREST, authCtx.Subject), true
	}
	if session, ok := webiam.GetSessionFromContext(ctx); ok && session != nil {
		c := authenticatedCaller{Transport: callerTransportREST, Credential: callerCredentialSession, Subject: session.UserID()}
		if email := session.Email(); email != "" {
			c.Emails = []string{email}
		}
		return c, true
	}
	return authenticatedCaller{}, false
}

// callerIAMUser decides the IAM user the caller of ctx acts as, the same way
// on gRPC, REST, QUIC and MCP. A token or session names its user by a
// decimal subject, or else by a name resolver finds by e-mail. A certificate
// names its user only through its one SAN e-mail address, if that resolves
// to a stored user; a certificate with several is
// ErrCertificateEmailsAmbiguous. A caller with no identity is ErrCallerNotSignedIn.
func callerIAMUser(ctx context.Context, resolver inviterResolver, logger *slog.Logger) (uint64, error) {
	caller, _ := authenticatedCallerFromContext(ctx)
	if caller.Credential != callerCredentialCertificate {
		if id, err := strconv.ParseUint(caller.Subject, 10, 64); err == nil && id != 0 {
			return id, nil
		}
	}
	if caller.Credential == callerCredentialCertificate && caller.SANEmails > 1 {
		return 0, ErrCertificateEmailsAmbiguous{Count: caller.SANEmails}
	}
	if resolver == nil {
		return 0, status.Error(codes.FailedPrecondition, "the caller has no user id to record as the inviter")
	}
	names := caller.names()
	if len(names) == 0 {
		// No identity at all (the Unix-socket operator), or a certificate
		// with no SAN e-mail: question 5.
		return 0, ErrCallerNotSignedIn{}
	}
	for _, name := range names {
		user, err := resolver.GetByEmail(ctx, name)
		if err != nil {
			var notFound platformservice.ErrUserNotFound
			if errors.As(err, &notFound) {
				continue
			}
			var unusable ErrInviterIDNotUsable
			if errors.As(err, &unusable) {
				return 0, status.Error(codes.FailedPrecondition, unusable.Error())
			}
			if logger != nil {
				logger.Error("failed to resolve the inviter", "error", err)
			}
			return 0, status.Error(codes.Internal, "failed to resolve the inviter")
		}
		if user != nil && user.ID != 0 {
			return user.ID, nil
		}
	}
	return 0, ErrCallerNotSignedIn{Name: names[0]}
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

// authorizeIAMAccounts decides a request on a tenant's users, roles, policies
// or invitations, on every transport: they are administered from inside the
// tenant they belong to, so the request may name only the tenant the caller
// acts in. A bound caller acts in its own tenant, a caller of the system
// tenant included. The local operator (admitUnboundCaller) acts in the system
// tenant, systemTenantID, and is refused where none is configured. The refusal
// is codes.PermissionDenied with ErrIAMTenantForbidden.
func authorizeIAMAccounts(ctx context.Context, systemTenantID, requested string) error {
	caller, bound := callerTenant(ctx)
	if !bound {
		if err := admitUnboundCaller(ctx); err != nil {
			return err
		}
		caller = systemTenantID
	}
	if err := iamTenantDecision(caller, requested); err != nil {
		return status.Error(codes.PermissionDenied, err.Error())
	}
	return nil
}

// iamTenantDecision is the own-tenant rule every transport applies to a
// bound caller: the request may name only the caller's tenant. gRPC, QUIC
// and MCP reach it through authorizeIAMTenant and authorizeIAMAccounts; REST
// calls it directly with the tenant of the authenticated caller. A bound
// caller with no tenant is never admitted, even when the request names no
// tenant either.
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
