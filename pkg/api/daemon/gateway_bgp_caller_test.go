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
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/local"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/mcp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/quic"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/channelbind"
	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util/peercred"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// bgpServiceVerbs calls every BGP verb of svc with the context a listener
// handed over.
func bgpServiceVerbs(ctx context.Context, svc *GatewayService) map[string]codes.Code {
	out := map[string]codes.Code{}
	record := func(verb string, err error) { out[verb] = status.Code(err) }
	_, err := svc.GetBGPStatus(ctx, &platformv1.GetBGPStatusRequest{})
	record("status", err)
	_, err = svc.ListBGPPeers(ctx, &platformv1.ListBGPPeersRequest{})
	record("peers", err)
	_, err = svc.ListAnnouncedPrefixes(ctx, &platformv1.ListAnnouncedPrefixesRequest{})
	record("prefixes", err)
	_, err = svc.AnnouncePrefix(ctx, &platformv1.AnnouncePrefixRequest{Prefix: routedPrefix})
	record("announce", err)
	_, err = svc.WithdrawPrefix(ctx, &platformv1.WithdrawPrefixRequest{Prefix: routedPrefix})
	record("withdraw", err)
	return out
}

// allBGPVerbs is what bgpServiceVerbs returns when every verb answers code.
func allBGPVerbs(code codes.Code) map[string]codes.Code {
	return map[string]codes.Code{"status": code, "peers": code, "prefixes": code, "announce": code, "withdraw": code}
}

// restBGPVerbs calls every BGP route of svc over REST with the client
// certificate of state.
func restBGPVerbs(t *testing.T, svc *GatewayService, peers mtlsPeerAuthenticator, state *tls.ConnectionState) map[string]codes.Code {
	t.Helper()
	server := newTestRESTServerForPhase35(t)
	require.NoError(t, server.SetGatewayIPAMService(nil, nil, rest.NewScopeGuard(nil, peers, nil)))
	require.NoError(t, server.SetGatewayBGPService(svc))
	out := map[string]codes.Code{}
	for i, verb := range []string{"status", "peers", "prefixes", "announce", "withdraw"} {
		body, err := json.Marshal(bgpRESTRoutes[i].body)
		require.NoError(t, err)
		req := httptest.NewRequest(bgpRESTRoutes[i].method, bgpRESTRoutes[i].path, bytes.NewReader(body))
		req.TLS = state
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)
		switch {
		case rec.Code < http.StatusMultipleChoices:
			out[verb] = codes.OK
		case rec.Code == http.StatusForbidden:
			out[verb] = codes.PermissionDenied
		default:
			t.Errorf("%s: HTTP %d: %s", verb, rec.Code, rec.Body)
		}
	}
	return out
}

// sdnPEP is an IAM decision point that grants the stored user "7" the given
// actions on sdn when it is asked with that user's stored roles, and nothing
// else.
func sdnPEP(actions ...string) *mockSDKPEPClient {
	return &mockSDKPEPClient{checkFunc: func(_ context.Context, req *sdkiam.CheckRequest) (*sdkiam.CheckResponse, error) {
		return &sdkiam.CheckResponse{Allowed: req.Resource == "sdn" && slices.Contains(actions, req.Action) &&
			req.TenantID != "" && req.Subject.TenantID == req.TenantID &&
			req.Subject.ID != "" && slices.Contains(req.Subject.Roles, storedAdminRoleID)}, nil
	}}
}

// certificateTransports calls every BGP verb as the holder of leaf, a client
// certificate pool verifies, over each transport that takes one. grant is what
// the certificate authenticator makes of it.
func certificateTransports(t *testing.T, leaf, ca *x509.Certificate, pool *x509.CertPool) (
	calls map[string]func(*testing.T, *GatewayService) map[string]codes.Code, grant *platformtoken.AuthorizedContext,
) {
	t.Helper()
	state := &tls.ConnectionState{
		HandshakeComplete: true,
		VerifiedChains:    [][]*x509.Certificate{{leaf, ca}},
	}
	peers := newTestMTLSPeerAuthenticator(t, pool)
	grant, err := peers.AuthenticatePeer(context.Background(), state.VerifiedChains[0])
	require.NoError(t, err)

	overGRPC := func(t *testing.T, svc *GatewayService) map[string]codes.Code {
		ctx := peer.NewContext(context.Background(), &peer.Peer{AuthInfo: credentials.TLSInfo{State: *state}})
		var out map[string]codes.Code
		_, err := MTLSUnaryInterceptor(&MTLSInterceptorConfig{Authenticator: peers.authenticator})(ctx, nil,
			&grpc.UnaryServerInfo{FullMethod: platformv1.GatewayService_GetBGPStatus_FullMethodName},
			func(ctx context.Context, _ any) (any, error) {
				out = bgpServiceVerbs(ctx, svc)
				return nil, nil
			})
		require.NoError(t, err)
		return out
	}
	overQUIC := func(t *testing.T, svc *GatewayService) map[string]codes.Code {
		config := failClosedConfig()
		config.EnableMTLS = true
		mw, _, err := selectQUICAuth(config, nil, nil, pool, logging.DefaultLogger())
		require.NoError(t, err)
		ctx, refused := mw.GuardRequest(quic.WithConnectionTLS(context.Background(), state),
			bgpStatusRequest(""))
		require.Nil(t, refused)
		return bgpServiceVerbs(ctx, svc)
	}
	overMCP := func(_ *testing.T, svc *GatewayService) map[string]codes.Code {
		ctx := channelbind.WithConnectionTLS(context.Background(), channelbind.TransportMCP, state)
		return bgpServiceVerbs(mcp.ContextWithAuthorizedContext(ctx, grant), svc)
	}
	overREST := func(t *testing.T, svc *GatewayService) map[string]codes.Code {
		return restBGPVerbs(t, svc, peers, state)
	}
	return map[string]func(*testing.T, *GatewayService) map[string]codes.Code{
		"gRPC": overGRPC, "QUIC": overQUIC, "MCP": overMCP, "REST": overREST,
	}, grant
}

// A client certificate of the system tenant proves the tenant, not the role:
// its holder needs the admin role on the stored user, on every transport.
func TestGatewayBGP_ACertificateHolderNeedsTheAdminRole(t *testing.T) {
	bundle := testutil.GenerateTestTLSBundle(t)
	calls, grant := certificateTransports(t, leafOf(t, bundle.ClientCert), bundle.CACert, bundle.CAPool)

	holder := func(roles ...string) quicbaassdk.IAMClient {
		return &storedUsersIAM{users: []*sdkiam.User{{
			ID: "7", TenantID: grant.TenantID, Username: grant.Subject, Email: grant.Subject, Roles: roles,
		}}}
	}
	administrator := func(change func(*storedUsersIAM)) quicbaassdk.IAMClient {
		iam := holder(storedAdminRoleID).(*storedUsersIAM)
		change(iam)
		return iam
	}
	for name, tc := range map[string]struct {
		users quicbaassdk.IAMClient
		want  codes.Code
	}{
		"an administrator":         {holder(storedAdminRoleID), codes.OK},
		"a user and administrator": {holder(storedUserRoleID, storedAdminRoleID), codes.OK},
		"a user":                   {holder(storedUserRoleID), codes.PermissionDenied},
		"no roles":                 {holder(), codes.PermissionDenied},
		// The name is no role ID: a stored "admin" is not the admin role.
		"a role ID that reads admin": {holder(common.ROLE_ADMIN), codes.PermissionDenied},
		"admin in every other field": {&storedUsersIAM{users: []*sdkiam.User{{
			ID: "7", TenantID: grant.TenantID, Username: grant.Subject, Email: grant.Subject,
			DisplayName: common.ROLE_ADMIN, Groups: []string{common.ROLE_ADMIN, storedAdminRoleID},
			Metadata: map[string]string{"role": common.ROLE_ADMIN, "roles": storedAdminRoleID},
			Roles:    []string{storedUserRoleID},
		}}}, codes.PermissionDenied},
		"the role list fails": {administrator(func(iam *storedUsersIAM) { iam.rolesErr = assert.AnError }), codes.PermissionDenied},
		"the tenant has no admin role": {administrator(func(iam *storedUsersIAM) {
			iam.roles = []sdkiam.Role{{ID: storedUserRoleID, Name: "user"}}
		}), codes.PermissionDenied},
		"the admin role has no ID": {administrator(func(iam *storedUsersIAM) {
			iam.roles = []sdkiam.Role{{Name: common.ROLE_ADMIN}}
			iam.users[0].Roles = []string{""}
		}), codes.PermissionDenied},
		"no stored user":          {&storedUsersIAM{}, codes.PermissionDenied},
		"roles cannot be read":    {&storedUsersIAM{getErr: assert.AnError}, codes.PermissionDenied},
		"no IAM client is wired":  {nil, codes.PermissionDenied},
		"the user is not enabled": {disabledHolder(grant), codes.PermissionDenied},
	} {
		for transport, call := range calls {
			t.Run(name+" over "+transport, func(t *testing.T) {
				routing := &fakeRouting{}
				svc := NewGatewayService(WithBGP(routing), WithGatewaySystemTenant(grant.TenantID),
					WithGatewayCertificateUsers(tc.users), WithGatewayPermissions(sdnPEP("read", "write")))
				assert.Equal(t, allBGPVerbs(tc.want), call(t, svc))
				if tc.want == codes.OK {
					assert.Equal(t, int32(5), routing.calls.Load())
				} else {
					assert.Zero(t, routing.calls.Load(), "a refused caller reached the routing process")
				}
			})
		}
	}
}

// The admin role alone changes no route: IAM decides sdn:read or sdn:write for
// the certificate's stored user on every transport, and a decision that is
// missing or fails is a refusal.
func TestGatewayBGP_ACertificateHolderNeedsTheVerbsPermission(t *testing.T) {
	bundle := testutil.GenerateTestTLSBundle(t)
	calls, grant := certificateTransports(t, leafOf(t, bundle.ClientCert), bundle.CACert, bundle.CAPool)
	users := &storedUsersIAM{users: []*sdkiam.User{{
		ID: "7", TenantID: grant.TenantID, Username: grant.Subject, Email: grant.Subject, Roles: []string{storedAdminRoleID},
	}}}
	reads, writes := []string{"status", "peers", "prefixes"}, []string{"announce", "withdraw"}
	for name, tc := range map[string]struct {
		pep     quicbaassdk.IAMPEPClient
		allowed []string
	}{
		"read and write":            {sdnPEP("read", "write"), append(slices.Clone(reads), writes...)},
		"read only":                 {sdnPEP("read"), reads},
		"write only":                {sdnPEP("write"), writes},
		"nothing":                   {sdnPEP(), nil},
		"no decision point":         {nil, nil},
		"the decision point fails":  {&mockSDKPEPClient{checkFunc: func(context.Context, *sdkiam.CheckRequest) (*sdkiam.CheckResponse, error) { return nil, assert.AnError }}, nil},
		"the decision is not given": {&mockSDKPEPClient{checkFunc: func(context.Context, *sdkiam.CheckRequest) (*sdkiam.CheckResponse, error) { return nil, nil }}, nil},
	} {
		want := allBGPVerbs(codes.PermissionDenied)
		for _, verb := range tc.allowed {
			want[verb] = codes.OK
		}
		for transport, call := range calls {
			t.Run(name+" over "+transport, func(t *testing.T) {
				routing := &fakeRouting{}
				svc := NewGatewayService(WithBGP(routing), WithGatewaySystemTenant(grant.TenantID),
					WithGatewayCertificateUsers(users), WithGatewayPermissions(tc.pep))
				assert.Equal(t, want, call(t, svc))
				assert.Equal(t, int32(len(tc.allowed)), routing.calls.Load(), "a refused verb reached the routing process")
			})
		}
	}
}

// Without an email SAN or a common name the certificate authenticator falls
// back to the subject's serial number or a DNS name. Neither names a user, even
// one whose username reads the same, on any transport.
// embeddedIAMDaemon builds a daemon with New on a started embedded quicbaas
// service whose system tenant stores two active users: root-admin, an
// administrator, and root-user, who has every other role the store seeded. change alters the
// configuration between the start of that service and New.
func embeddedIAMDaemon(t *testing.T, change func(*app.App)) *Daemon {
	t.Helper()
	a := &app.App{
		Logger:         logging.DefaultLogger(),
		Hostname:       "harness",
		Domain:         "example.internal",
		PlatformDir:    t.TempDir(),
		QuicBaaSConfig: quicbaas.MemoryTestConfig(t),
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		assert.NoError(t, a.Close(ctx))
	})
	_, err := a.ServiceRegistry()
	require.NoError(t, err)
	change(a)

	config := testConfig(filepath.Join(t.TempDir(), "daemon.sock"))
	config.App = a
	config.SkipIAMValidation = false
	config.EnableMTLS = true
	config.MTLSClientCAPool = newGatePKI(t).pool
	config.PlatformTenantID = iamRESTSystemTenant
	d, err := New(config)
	require.NoError(t, err)
	t.Cleanup(func() {
		if err := d.Stop(context.Background()); err != nil {
			assert.ErrorIs(t, err, ErrDaemonNotRunning{})
		}
	})

	iam := d.iamService.Client()
	roles, err := iam.Role().List(t.Context(), iamRESTSystemTenant, &sdkiam.ListRolesRequest{})
	require.NoError(t, err)
	var admin, others []string
	for i := range roles.Roles {
		if roles.Roles[i].Name == common.ROLE_ADMIN {
			admin = append(admin, roles.Roles[i].ID)
		} else {
			others = append(others, roles.Roles[i].ID)
		}
	}
	require.Len(t, admin, 1)
	require.NotEmpty(t, others)
	for name, held := range map[string][]string{"root-admin": admin, "root-user": others} {
		user, err := iam.User().Create(t.Context(), iamRESTSystemTenant, &sdkiam.CreateUserRequest{
			Username: name, Email: name + "@example.com", Roles: held,
		})
		require.NoError(t, err)
		// A created user is pending, which refuses its certificate whatever
		// roles it has.
		_, err = iam.User().Update(t.Context(), iamRESTSystemTenant, user.ID, &sdkiam.UpdateUserRequest{Lifecycle: "active"})
		require.NoError(t, err)
	}
	return d
}

// The embedded IAM has no decision point, so the stored admin role decides
// alone there, and only when the service is told that its IAM is embedded: one
// that is not told refuses, with no decision point and with the embedded one,
// which decides nothing.
func TestGatewayBGP_TheEmbeddedIAMDecidesByTheStoredAdminRole(t *testing.T) {
	iam := embeddedIAMDaemon(t, func(*app.App) {}).iamService.Client()
	_, err := iam.PEP().Check(t.Context(), &sdkiam.CheckRequest{
		Subject:  sdkiam.CheckSubject{ID: "7", TenantID: iamRESTSystemTenant},
		TenantID: iamRESTSystemTenant, Action: bgpActionRead, Resource: bgpResource,
	})
	require.Error(t, err, "the embedded IAM decides now: ask it")

	ca, caKey, pool := newTestClientCA(t)
	for name, tc := range map[string]struct {
		holder string
		opts   []GatewayServiceOption
		want   codes.Code
	}{
		"an administrator":                {"root-admin", []GatewayServiceOption{WithGatewayEmbeddedIAM()}, codes.OK},
		"the first boot's administrator":  {"admin", []GatewayServiceOption{WithGatewayEmbeddedIAM()}, codes.OK},
		"every role but admin":            {"root-user", []GatewayServiceOption{WithGatewayEmbeddedIAM()}, codes.PermissionDenied},
		"no stored user":                  {"stranger", []GatewayServiceOption{WithGatewayEmbeddedIAM()}, codes.PermissionDenied},
		"neither option":                  {"root-admin", nil, codes.PermissionDenied},
		"the embedded IAM's own decision": {"root-admin", []GatewayServiceOption{WithGatewayPermissions(iam.PEP())}, codes.PermissionDenied},
	} {
		calls, _ := certificateTransports(t, issueTestClientCert(t, ca, caKey, pkix.Name{
			CommonName: tc.holder, OrganizationalUnit: []string{iamRESTSystemTenant},
		}, nil), ca, pool)
		for transport, call := range calls {
			t.Run(name+" over "+transport, func(t *testing.T) {
				routing := &fakeRouting{}
				svc := NewGatewayService(append([]GatewayServiceOption{WithBGP(routing),
					WithGatewaySystemTenant(iamRESTSystemTenant), WithGatewayCertificateUsers(iam)}, tc.opts...)...)
				assert.Equal(t, allBGPVerbs(tc.want), call(t, svc))
				if tc.want == codes.OK {
					assert.Equal(t, int32(5), routing.calls.Load())
				} else {
					assert.Zero(t, routing.calls.Load(), "a refused caller reached the routing process")
				}
			})
		}
	}
}

// New chooses the check from the configured quicbaas transport and from nothing
// else: with a remote one the same IAM client, whose decision point decides
// nothing, admits nobody. The daemon has no speaker, so an admitted caller is
// answered Unavailable.
func TestNew_ChoosesTheBGPCheckFromTheConfiguration(t *testing.T) {
	ca, caKey, pool := newTestClientCA(t)
	codesOf := func(t *testing.T, d *Daemon, holder string) map[string]codes.Code {
		calls, _ := certificateTransports(t, issueTestClientCert(t, ca, caKey, pkix.Name{
			CommonName: holder, OrganizationalUnit: []string{iamRESTSystemTenant},
		}, nil), ca, pool)
		return calls["gRPC"](t, d.gatewayGRPCService)
	}
	for name, tc := range map[string]struct {
		change func(*app.App)
		want   codes.Code
	}{
		"embedded":            {func(*app.App) {}, codes.Unavailable},
		"no quicbaas section": {func(a *app.App) { a.QuicBaaSConfig = nil }, codes.Unavailable},
		"remote": {func(a *app.App) {
			a.QuicBaaSConfig = &quicbaas.Config{Transport: quicbaas.TransportGRPC}
		}, codes.PermissionDenied},
	} {
		t.Run(name, func(t *testing.T) {
			d := embeddedIAMDaemon(t, tc.change)
			assert.Equal(t, allBGPVerbs(tc.want), codesOf(t, d, "root-admin"))
			assert.Equal(t, allBGPVerbs(codes.PermissionDenied), codesOf(t, d, "root-user"))
		})
	}

	t.Run("a remote decision point is handed over", func(t *testing.T) {
		remote := &Config{App: &app.App{QuicBaaSConfig: &quicbaas.Config{Transport: quicbaas.TransportGRPC}}}
		pep := sdnPEP("read")
		svc := NewGatewayService(gatewayPermissionOption(remote, pep))
		assert.Same(t, pep, svc.permissions)
		assert.False(t, svc.embeddedIAM)
		assert.False(t, NewGatewayService(gatewayPermissionOption(&Config{}, nil)).embeddedIAM, "a daemon without an App has no IAM")
	})
}

func TestGatewayBGP_ACertificateWithoutANameIsRefused(t *testing.T) {
	const fallback = "ops-7"
	ca, caKey, pool := newTestClientCA(t)
	for name, tc := range map[string]struct {
		subject pkix.Name
		dns     []string
		want    codes.Code
	}{
		"a serial number": {pkix.Name{SerialNumber: fallback}, nil, codes.PermissionDenied},
		"a DNS name":      {pkix.Name{}, []string{fallback}, codes.PermissionDenied},
		"a blank name":    {pkix.Name{CommonName: " "}, []string{fallback}, codes.PermissionDenied},
		"a common name":   {pkix.Name{CommonName: fallback, SerialNumber: "other"}, []string{"other"}, codes.OK},
	} {
		tc.subject.OrganizationalUnit = []string{iamRESTSystemTenant}
		calls, _ := certificateTransports(t, issueTestClientCert(t, ca, caKey, tc.subject, tc.dns), ca, pool)
		for transport, call := range calls {
			t.Run(name+" over "+transport, func(t *testing.T) {
				routing := &fakeRouting{}
				svc := NewGatewayService(WithBGP(routing), WithGatewaySystemTenant(iamRESTSystemTenant),
					WithGatewayPermissions(sdnPEP("read", "write")),
					WithGatewayCertificateUsers(&storedUsersIAM{users: []*sdkiam.User{
						{ID: "7", TenantID: iamRESTSystemTenant, Username: fallback, Roles: []string{storedAdminRoleID}},
						{ID: "8", TenantID: iamRESTSystemTenant, Roles: []string{storedAdminRoleID}},
					}}))
				assert.Equal(t, allBGPVerbs(tc.want), call(t, svc))
				if tc.want != codes.OK {
					assert.Zero(t, routing.calls.Load(), "a refused caller reached the routing process")
				}
			})
		}
	}
}

// newTestClientCA is a CA for client certificates with chosen names.
func newTestClientCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "client CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	ca, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return ca, key, pool
}

// issueTestClientCert is a client certificate of ca for subject and dns.
func issueTestClientCert(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, subject pkix.Name, dns []string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: subject, DNSNames: dns,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, ca, key.Public(), caKey)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

// Over QUIC the role comes before the prefix, as on every other transport: a
// malformed prefix is named to an administrator only.
func TestGatewayBGP_QUICAsksForTheRoleBeforeThePrefix(t *testing.T) {
	bundle := testutil.GenerateTestTLSBundle(t)
	leaf := leafOf(t, bundle.ClientCert)
	chain := []*x509.Certificate{leaf, bundle.CACert}
	grant, err := newTestMTLSPeerAuthenticator(t, bundle.CAPool).AuthenticatePeer(context.Background(), chain)
	require.NoError(t, err)
	ctx := quic.WithConnectionTLS(context.Background(), &tls.ConnectionState{
		HandshakeComplete: true, PeerCertificates: chain, VerifiedChains: [][]*x509.Certificate{chain},
	})

	for name, tc := range map[string]struct {
		role string
		want byte
	}{
		"an administrator": {storedAdminRoleID, quicwire.StatusInvalidArgument},
		"a user":           {storedUserRoleID, quicwire.StatusPermissionDenied},
	} {
		for _, prefix := range []string{"", "not-a-prefix"} {
			routing := &fakeRouting{}
			svc := NewGatewayService(WithBGP(routing), WithGatewaySystemTenant(grant.TenantID),
				WithGatewayPermissions(sdnPEP("read", "write")),
				WithGatewayCertificateUsers(&storedUsersIAM{users: []*sdkiam.User{{
					ID: "7", TenantID: grant.TenantID, Username: grant.Subject, Email: grant.Subject, Roles: []string{tc.role},
				}}}))
			logger := logging.DefaultLogger()
			handler := newTestQUICServiceHandler(logger, mtlsQUICAuth(t, bundle), WithQUICGatewayHandler(
				quic.NewGatewayHandler(logger, newFullGatewayQUICAdapter(nil, nil, nil, nil, svc, nil))))
			for subOpcode, body := range map[byte]any{
				quicwire.OpGatewayAnnouncePrefix: quic.GatewayAnnouncePrefixRequest{Prefix: prefix},
				quicwire.OpGatewayWithdrawPrefix: quic.GatewayWithdrawPrefixRequest{Prefix: prefix},
			} {
				encoded, err := quicwire.EncodePayload(body)
				require.NoError(t, err)
				resp := handler.HandleRequest(ctx, &quicwire.Request{
					Opcode: quicwire.OpGatewayCategory, Payload: append([]byte{subOpcode}, encoded...),
				})
				assert.Equal(t, tc.want, resp.Status, "%s, opcode %#x, prefix %q: %s", name, subOpcode, prefix, resp.Payload)
			}
			assert.Zero(t, routing.calls.Load(), "a refused request reached the routing process")
		}
	}
}

// TestGatewayBGP_TheUnixSocketOperatorReachesTheSpeakerCheck calls every BGP
// verb over a real socket served with the daemon's own options, from a client
// that sends neither a token nor a certificate. Its UID is the daemon's, so its
// peer credentials admit it and a node without a speaker answers as such.
func TestGatewayBGP_TheUnixSocketOperatorReachesTheSpeakerCheck(t *testing.T) {
	// A short directory: sun_path is 108 bytes and t.TempDir() can exceed it.
	dir, err := os.MkdirTemp("", "s4160")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "d.sock")

	srv := grpc.NewServer(unixGRPCServerOptions(nil)...)
	platformv1.RegisterGatewayServiceServer(srv, NewGatewayService(
		WithGatewaySystemTenant(iamRESTSystemTenant), WithGatewayCertificateUsers(&storedUsersIAM{})))
	lis, err := net.Listen("unix", sock)
	require.NoError(t, err)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	conn, err := grpc.NewClient("unix://"+sock, grpc.WithTransportCredentials(local.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	client := platformv1.NewGatewayServiceClient(conn)

	calls := map[string]func(context.Context) error{
		"status": func(ctx context.Context) error {
			_, err := client.GetBGPStatus(ctx, &platformv1.GetBGPStatusRequest{})
			return err
		},
		"peers": func(ctx context.Context) error {
			_, err := client.ListBGPPeers(ctx, &platformv1.ListBGPPeersRequest{})
			return err
		},
		"prefixes": func(ctx context.Context) error {
			_, err := client.ListAnnouncedPrefixes(ctx, &platformv1.ListAnnouncedPrefixesRequest{})
			return err
		},
		"announce": func(ctx context.Context) error {
			_, err := client.AnnouncePrefix(ctx, &platformv1.AnnouncePrefixRequest{Prefix: "192.0.2.0/24"})
			return err
		},
		"withdraw": func(ctx context.Context) error {
			_, err := client.WithdrawPrefix(ctx, &platformv1.WithdrawPrefixRequest{Prefix: "192.0.2.0/24"})
			return err
		},
	}
	for verb, call := range calls {
		t.Run(verb, func(t *testing.T) {
			err := call(t.Context())
			assert.Equal(t, codes.Unavailable, status.Code(err), "err = %v", err)
			assert.Contains(t, status.Convert(err).Message(), "BGP speaker not configured on this node")
		})
	}
}

// disabledHolder stores the holder of grant as a disabled administrator.
func disabledHolder(grant *platformtoken.AuthorizedContext) quicbaassdk.IAMClient {
	return &storedUsersIAM{users: []*sdkiam.User{{
		ID: "7", TenantID: grant.TenantID, Username: grant.Subject, Email: grant.Subject,
		Roles: []string{storedAdminRoleID}, Lifecycle: "disabled",
	}}}
}

// The holder of a certificate with an email address is the stored user of that
// address; another user's username that reads the same does not count.
func TestCertificateCaller_TellsAnEmailFromACommonName(t *testing.T) {
	const subject = "ops@example.com"
	callerOver := func(cert *x509.Certificate) (string, bool) {
		ctx := quic.WithConnectionTLS(context.Background(), &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}})
		got, fromEmail, ok := certificateCaller(quic.ContextWithAuthorizedContext(ctx, &platformtoken.AuthorizedContext{Subject: subject}))
		require.True(t, ok)
		return got, fromEmail
	}
	got, fromEmail := callerOver(&x509.Certificate{EmailAddresses: []string{subject}})
	assert.Equal(t, subject, got)
	assert.True(t, fromEmail)
	got, fromEmail = callerOver(&x509.Certificate{Subject: pkix.Name{CommonName: subject}})
	assert.Equal(t, subject, got)
	assert.False(t, fromEmail)

	got, _ = callerOver(&x509.Certificate{Subject: pkix.Name{SerialNumber: subject}, DNSNames: []string{subject}})
	assert.Empty(t, got, "a serial number or a DNS name was used as the user's name")

	_, _, ok := certificateCaller(asQUICToken(&platformtoken.AuthorizedContext{Subject: subject}))
	assert.False(t, ok, "a token caller is not a certificate caller")
	_, _, ok = certificateCaller(bgpOperatorContext())
	assert.False(t, ok, "the Unix-socket operator is not a certificate caller")
}

// bgpStatusRequest is the BGP status verb as a QUIC client frames it.
func bgpStatusRequest(token string) *quicwire.Request {
	return &quicwire.Request{Opcode: quicwire.OpGatewayCategory, Payload: []byte{quicwire.OpGatewayBGPStatus}, Token: token}
}

// asQUICToken is the context of a QUIC request whose bearer token has grant.
func asQUICToken(grant *platformtoken.AuthorizedContext) context.Context {
	return quic.ContextWithToken(quic.ContextWithAuthorizedContext(context.Background(), grant), "jwt")
}

// The operator on the Unix socket has no token and is served on the socket's
// own admission. A token whose tenant was not verified is refused on either
// listener: the socket it came in over is not what it was issued for.
func TestGatewayBGP_ATokenWithoutAKnownTenantIsRefused(t *testing.T) {
	unknown := quic.ContextWithToken(context.Background(), "jwt")
	for name, tc := range map[string]struct {
		ctx  context.Context
		want codes.Code
	}{
		"the operator on the Unix socket":     {bgpOperatorContext(), codes.OK},
		"an unknown tenant":                   {unknown, codes.PermissionDenied},
		"an unknown tenant, over Unix socket": {peercred.ContextWithUnixCredentials(unknown, peercred.UnixCredentials{UID: 0}), codes.PermissionDenied},
	} {
		t.Run(name, func(t *testing.T) {
			routing := &fakeRouting{}
			svc := NewGatewayService(WithBGP(routing), WithGatewaySystemTenant(iamRESTSystemTenant))
			assert.Equal(t, allBGPVerbs(tc.want), bgpServiceVerbs(tc.ctx, svc))
			if tc.want != codes.OK {
				assert.Zero(t, routing.calls.Load(), "a refused caller reached the routing process")
			}
		})
	}
}
