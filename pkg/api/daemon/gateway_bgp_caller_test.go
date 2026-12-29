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
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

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
	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/channelbind"
	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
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

// A client certificate of the system tenant proves the tenant, not the role:
// its holder needs the admin role on the stored user, on every transport.
func TestGatewayBGP_ACertificateHolderNeedsTheAdminRole(t *testing.T) {
	bundle := testutil.GenerateTestTLSBundle(t)
	state := &tls.ConnectionState{
		HandshakeComplete: true,
		VerifiedChains:    [][]*x509.Certificate{{leafOf(t, bundle.ClientCert), bundle.CACert}},
	}
	peers := newTestMTLSPeerAuthenticator(t, bundle.CAPool)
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
		mw, _, err := selectQUICAuth(config, nil, nil, bundle.CAPool, logging.DefaultLogger())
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
		for transport, call := range map[string]func(*testing.T, *GatewayService) map[string]codes.Code{
			"gRPC": overGRPC, "QUIC": overQUIC, "MCP": overMCP, "REST": overREST,
		} {
			t.Run(name+" over "+transport, func(t *testing.T) {
				routing := &fakeRouting{}
				svc := NewGatewayService(WithBGP(routing), WithGatewaySystemTenant(grant.TenantID), WithGatewayCertificateUsers(tc.users))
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
	got, fromEmail = callerOver(&x509.Certificate{})
	assert.Equal(t, subject, got)
	assert.False(t, fromEmail)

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
