package daemon

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"
	grpcapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/grpc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/mcp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/quic"
	restapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/channelbind"
	"github.com/jeremyhahn/go-trusted-platform/pkg/auth"
	platformservice "github.com/jeremyhahn/go-trusted-platform/pkg/platform/service"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	callerVictimEmail = "victim@acme.example"
	callerVictimID    = uint64(41)
	callerHolderEmail = "holder@acme.example"
	callerHolderID    = uint64(42)
)

// emailUsers resolves the stored users by e-mail.
type emailUsers map[string]uint64

func (u emailUsers) GetByEmail(_ context.Context, email string) (*entities.User, error) {
	if id, ok := u[email]; ok {
		return &entities.User{ID: id, Email: email}, nil
	}
	return nil, platformservice.ErrUserNotFound{Email: email}
}

// peerAs admits every verified certificate as subject, as the daemon's
// certificate authenticator does with the field it extracts (the common
// name, or an ID derived from the certificate).
type peerAs struct{ subject string }

func (p peerAs) AuthenticatePeer(context.Context, []*x509.Certificate) (*platformtoken.AuthorizedContext, error) {
	return &platformtoken.AuthorizedContext{Subject: p.subject, Scopes: []string{"*:*"}}, nil
}

// clientCert is the presented certificate: its common name, its SAN e-mail
// (empty for none), any further SAN e-mails, and the subject the
// certificate authenticator derives.
type clientCert struct {
	cn, san, subject string
	moreSANs         []string
}

func (c clientCert) emails() []string {
	var out []string
	if c.san != "" {
		out = append(out, c.san)
	}
	return append(out, c.moreSANs...)
}

func (c clientCert) leaf() *x509.Certificate {
	return &x509.Certificate{Subject: pkix.Name{CommonName: c.cn}, EmailAddresses: c.emails()}
}

func (c clientCert) state() *tls.ConnectionState {
	return &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{c.leaf()}}}
}

// certContext builds the context each transport hands the servers for a
// caller authenticated by c.
func certContext(t *testing.T, transport callerTransport, c clientCert) context.Context {
	t.Helper()
	authCtx := &platformtoken.AuthorizedContext{Subject: c.subject, Scopes: []string{"*:*"}}
	switch transport {
	case callerTransportGRPC:
		// As auth.MTLSAdapter.ExtractIdentity builds it: Email is the
		// first SAN e-mail, Emails every one.
		identity := &auth.Identity{ID: c.subject, UserID: c.subject, Name: c.cn, Email: c.san, Emails: c.emails()}
		return context.WithValue(context.Background(), ContextKeyIdentity, identity)
	case callerTransportREST:
		return restGuardContext(t, restapi.NewScopeGuard(nil, peerAs{subject: c.subject}, nil), func(r *http.Request) {
			r.TLS = c.state()
		})
	case callerTransportQUIC:
		return quic.ContextWithAuthorizedContext(quic.WithConnectionTLS(context.Background(), c.state()), authCtx)
	case callerTransportMCP:
		ctx := channelbind.WithConnectionTLS(context.Background(), channelbind.TransportMCP, c.state())
		return mcp.ContextWithAuthorizedContext(ctx, authCtx)
	}
	t.Fatalf("unknown transport %q", transport)
	return nil
}

// tokenContext builds the context each transport hands the servers for a
// caller authenticated by a token naming subject.
func tokenContext(t *testing.T, transport callerTransport, subject string) context.Context {
	t.Helper()
	authCtx := &platformtoken.AuthorizedContext{Subject: subject, Scopes: []string{"*:*"}}
	switch transport {
	case callerTransportGRPC:
		return grpcapi.ContextWithToken(grpcapi.ContextWithAuthorizedContext(context.Background(), authCtx), "tok")
	case callerTransportREST:
		return restGuardContext(t, restapi.NewScopeGuard(tokenAs{authCtx: authCtx}, nil, nil), func(r *http.Request) {
			r.Header.Set("Authorization", "Bearer tok")
		})
	case callerTransportQUIC:
		return quic.ContextWithAuthorizedContext(quic.ContextWithToken(context.Background(), "tok"), authCtx)
	case callerTransportMCP:
		return mcp.ContextWithAuthorizedContext(mcp.ContextWithToken(context.Background(), "tok"), authCtx)
	}
	t.Fatalf("unknown transport %q", transport)
	return nil
}

type tokenAs struct {
	authCtx *platformtoken.AuthorizedContext
}

func (a tokenAs) AuthorizeToken(context.Context, string, string, string, string, string) (*platformtoken.AuthorizedContext, error) {
	return a.authCtx, nil
}

// restGuardContext runs a request through guard, as the daemon's REST
// routes do, and returns the context the route hands the servers.
func restGuardContext(t *testing.T, guard *restapi.ScopeGuard, prepare func(*http.Request)) context.Context {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/tenants/t1/invitations", nil)
	prepare(r)
	var ctx context.Context
	guard.Authenticate(func(_ http.ResponseWriter, r *http.Request, caller *platformtoken.AuthorizedContext) {
		ctx = grpcapi.ContextWithAuthorizedContext(r.Context(), caller)
	})(httptest.NewRecorder(), r)
	require.NotNil(t, ctx, "the guard admitted the caller")
	return ctx
}

// TestCallerIAMUser_CertificateNamesUserOnlyBySANEmail: on every transport a
// certificate maps to an IAM user only through its SAN e-mail. A common name
// that reads as another user's e-mail, or an ID derived from the
// certificate, never names one (#3359). A token on the same transport still
// names its user by its subject.
func TestCallerIAMUser_CertificateNamesUserOnlyBySANEmail(t *testing.T) {
	users := emailUsers{callerVictimEmail: callerVictimID, callerHolderEmail: callerHolderID}
	certs := []struct {
		name string
		cert clientCert
		want uint64
	}{
		{"SAN e-mail", clientCert{cn: "holder", san: callerHolderEmail, subject: "holder"}, callerHolderID},
		{"common name is another user's e-mail", clientCert{cn: callerVictimEmail, subject: callerVictimEmail}, 0},
		{"neither, subject a derived user id", clientCert{cn: "operator", subject: "41"}, 0},
	}
	for _, transport := range []callerTransport{callerTransportGRPC, callerTransportREST, callerTransportQUIC, callerTransportMCP} {
		for _, tc := range certs {
			t.Run(string(transport)+"/"+tc.name, func(t *testing.T) {
				ctx := certContext(t, transport, tc.cert)
				caller, ok := authenticatedCallerFromContext(ctx)
				require.True(t, ok)
				require.Equal(t, transport, caller.Transport)
				require.Equal(t, callerCredentialCertificate, caller.Credential)

				id, err := callerIAMUser(ctx, users, nil)
				if tc.want == 0 {
					var notSignedIn ErrCallerNotSignedIn
					require.ErrorAs(t, err, &notSignedIn)
					require.Zero(t, id)
					return
				}
				require.NoError(t, err)
				require.Equal(t, tc.want, id)
			})
		}
		t.Run(string(transport)+"/token", func(t *testing.T) {
			ctx := tokenContext(t, transport, "41")
			caller, ok := authenticatedCallerFromContext(ctx)
			require.True(t, ok)
			require.Equal(t, transport, caller.Transport)
			require.Equal(t, callerCredentialToken, caller.Credential)
			id, err := callerIAMUser(ctx, users, nil)
			require.NoError(t, err)
			require.Equal(t, callerVictimID, id)
		})
	}
}

// TestCallerIAMUser_CertificateWithSeveralSANEmailsIsRefused: one rule on
// gRPC, REST, QUIC and MCP: a certificate with two SAN e-mail addresses
// names no user and is refused, whichever of them is a stored user, and
// whichever comes first (#3359).
func TestCallerIAMUser_CertificateWithSeveralSANEmailsIsRefused(t *testing.T) {
	users := emailUsers{callerVictimEmail: callerVictimID, callerHolderEmail: callerHolderID}
	certs := []struct {
		name string
		cert clientCert
	}{
		{"both stored users", clientCert{cn: "holder", san: callerHolderEmail, moreSANs: []string{callerVictimEmail}, subject: "holder"}},
		{"victim first", clientCert{cn: "holder", san: callerVictimEmail, moreSANs: []string{callerHolderEmail}, subject: "holder"}},
		{"only the second stored", clientCert{cn: "holder", san: "nobody@acme.example", moreSANs: []string{callerHolderEmail}, subject: "holder"}},
		{"the same address twice", clientCert{cn: "holder", san: callerHolderEmail, moreSANs: []string{callerHolderEmail}, subject: "holder"}},
	}
	for _, transport := range []callerTransport{callerTransportGRPC, callerTransportREST, callerTransportQUIC, callerTransportMCP} {
		for _, tc := range certs {
			t.Run(string(transport)+"/"+tc.name, func(t *testing.T) {
				ctx := certContext(t, transport, tc.cert)
				caller, ok := authenticatedCallerFromContext(ctx)
				require.True(t, ok)
				require.Equal(t, transport, caller.Transport)
				require.Equal(t, callerCredentialCertificate, caller.Credential)
				require.Empty(t, caller.names(), "a certificate with two SAN e-mails names someone")

				id, err := callerIAMUser(ctx, users, nil)
				var ambiguous ErrCertificateEmailsAmbiguous
				require.ErrorAs(t, err, &ambiguous)
				require.Equal(t, 2, ambiguous.Count)
				require.Equal(t, codes.PermissionDenied, status.Code(err))
				require.Zero(t, id)
			})
		}
	}
}
