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
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"

	grpcapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/grpc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/auth"
	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/bgp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/ipc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util/peercred"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// routedPrefix is the prefix the routing tests announce and withdraw.
const routedPrefix = "198.51.100.0/24"

// fakeRouting stands in for the speaker of a gatewayd process; err, when
// set, is its answer to every verb. calls counts the verbs that reached it.
type fakeRouting struct {
	err       error
	calls     atomic.Int32
	announced []netip.Prefix
	nextHops  []netip.Addr
	withdrawn []netip.Prefix
}

func (f *fakeRouting) BGPStatus(context.Context) (bgp.SpeakerStatus, error) {
	f.calls.Add(1)
	return bgp.SpeakerStatus{RouterID: netip.MustParseAddr("192.0.2.9"), ASN: 64512, Running: true, PeerCount: 1}, f.err
}

func (f *fakeRouting) BGPPeers(context.Context) ([]bgp.PeerInfo, error) {
	f.calls.Add(1)
	return []bgp.PeerInfo{{Address: netip.MustParseAddr("192.0.2.2"), ASN: 64513, State: bgp.PeerStateEstablished}}, f.err
}

func (f *fakeRouting) BGPPrefixes(context.Context) ([]bgp.Path, error) {
	f.calls.Add(1)
	return []bgp.Path{{
		Family:  bgp.AFamilyIPv4Unicast,
		Prefix:  netip.MustParsePrefix(routedPrefix),
		NextHop: netip.MustParseAddr("192.0.2.1"),
	}}, f.err
}

func (f *fakeRouting) BGPAnnounce(_ context.Context, prefix netip.Prefix, nextHop netip.Addr) error {
	f.calls.Add(1)
	f.announced, f.nextHops = append(f.announced, prefix), append(f.nextHops, nextHop)
	return f.err
}

func (f *fakeRouting) BGPWithdraw(_ context.Context, prefix netip.Prefix) error {
	f.calls.Add(1)
	f.withdrawn = append(f.withdrawn, prefix)
	return f.err
}

// serveGatewaySocket runs a real gatewayd IPC server with speaker on path.
func serveGatewaySocket(t *testing.T, path string, speaker ipc.BGP) {
	t.Helper()
	srv := ipc.NewServer(gatewayIPCNode{}, ipc.Policy{ControlUIDs: []uint32{uint32(os.Getuid())}})
	srv.SetServices(ipc.Services{BGP: speaker})
	require.NoError(t, srv.Listen(path, 0o600, -1))
	served := make(chan error, 1)
	go func() { served <- srv.Serve() }()
	t.Cleanup(func() {
		srv.Stop()
		assert.NoError(t, <-served)
	})
}

// newRoutedGatewayService is the gateway service platformd wires for a
// datapath socket. The routing process listens beside it when routing is set;
// supervisor is what gatewayd's supervisor answers about BGP.
func newRoutedGatewayService(t *testing.T, supervisor, routing *fakeRouting) *GatewayService {
	t.Helper()
	dir := shortSocketDir(t)
	if supervisor != nil {
		serveGatewaySocket(t, filepath.Join(dir, ipc.SupervisorSocket), supervisor)
	}
	if routing != nil {
		serveGatewaySocket(t, filepath.Join(dir, routingSocketName), routing)
	}
	// One process stands for all of gatewayd here, which ipc.DialRouting and
	// ipc.DialSupervised would refuse.
	routingClient, err := ipc.Dial(filepath.Join(dir, routingSocketName))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, routingClient.Close()) })
	supervisorClient, err := ipc.Dial(filepath.Join(dir, ipc.SupervisorSocket))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, supervisorClient.Close()) })
	return NewGatewayService(WithBGP(ipc.NewRoutingClient(routingClient, supervisorClient)), WithGatewaySystemTenant(iamRESTSystemTenant))
}

// The backends platformd runs with refuse a routing.sock served by another
// process of the supervisor's user ID, which is how this test serves it, and
// still take the supervisor's word on whether BGP is configured.
func TestGatewayBackendOptions_AnImpostorOfTheRoutingProcessIsNotCalled(t *testing.T) {
	for name, tc := range map[string]struct {
		supervisor error
		reason     string
	}{
		"bgp configured":     {&gateway.ErrServiceNotActive{Service: gateway.ServiceTransit}, response.ReasonBGPRoutingUnreachable},
		"bgp not configured": {&gateway.ErrBGPNotConfigured{}, response.ReasonServiceNotConfigured},
	} {
		t.Run(name, func(t *testing.T) {
			dir := shortSocketDir(t)
			impostor, supervisor := &fakeRouting{}, &fakeRouting{err: tc.supervisor}
			serveGatewaySocket(t, filepath.Join(dir, routingSocketName), impostor)
			serveGatewaySocket(t, filepath.Join(dir, ipc.SupervisorSocket), supervisor)
			opts, clients, err := gatewayBackends(filepath.Join(dir, "datapath.sock"), nil, ipc.Dial)
			require.NoError(t, err)
			t.Cleanup(func() { assert.NoError(t, clients.Close()) })
			svc := NewGatewayService(append(opts, WithGatewaySystemTenant(iamRESTSystemTenant))...)

			for verb, err := range bgpVerbs(asCaller(bgpAdminToken), serveBGPOverGRPC(t, svc)) {
				assert.Equal(t, codes.Unavailable, status.Code(err), "%s: %v", verb, err)
				details := status.Convert(err).Details()
				if assert.Len(t, details, 1, verb) {
					assert.Equal(t, tc.reason, details[0].(*errdetails.ErrorInfo).GetReason(), verb)
				}
			}
			assert.Zero(t, impostor.calls.Load(), "the impostor was called")
			assert.Equal(t, int32(5), supervisor.calls.Load())
		})
	}
}

// The supervisor's socket is not believed either when its listener is not a
// supervisor, which this test's process is only with root's capabilities.
func TestGatewayBackendOptions_AnImpostorOfTheSupervisorIsNotCalled(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root holds the supervisor's capability")
	}
	dir := shortSocketDir(t)
	impostor := &fakeRouting{err: &gateway.ErrBGPNotConfigured{}}
	serveGatewaySocket(t, filepath.Join(dir, ipc.SupervisorSocket), impostor)
	opts, clients, err := gatewayBackendOptions(filepath.Join(dir, "datapath.sock"), nil)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, clients.Close()) })
	svc := NewGatewayService(append(opts, WithGatewaySystemTenant(iamRESTSystemTenant))...)

	for verb, err := range bgpVerbs(asCaller(bgpAdminToken), serveBGPOverGRPC(t, svc)) {
		assert.Equal(t, codes.Unavailable, status.Code(err), "%s: %v", verb, err)
	}
	assert.Zero(t, impostor.calls.Load(), "the impostor was called")
}

// bgpVerbs calls every BGP verb of a gateway service client.
func bgpVerbs(ctx context.Context, client platformv1.GatewayServiceClient) map[string]error {
	out := map[string]error{}
	_, out["status"] = client.GetBGPStatus(ctx, &platformv1.GetBGPStatusRequest{})
	_, out["peers"] = client.ListBGPPeers(ctx, &platformv1.ListBGPPeersRequest{})
	_, out["prefixes"] = client.ListAnnouncedPrefixes(ctx, &platformv1.ListAnnouncedPrefixesRequest{})
	_, out["announce"] = client.AnnouncePrefix(ctx, &platformv1.AnnouncePrefixRequest{Prefix: routedPrefix})
	_, out["withdraw"] = client.WithdrawPrefix(ctx, &platformv1.WithdrawPrefixRequest{Prefix: routedPrefix})
	return out
}

// bgpRESTRoutes are the daemon's REST routes of the BGP verbs.
var bgpRESTRoutes = []struct {
	method, path, scope string
	body                any
}{
	{http.MethodGet, "/api/v1/sdn/gateway/bgp/status", "sdn:read", nil},
	{http.MethodGet, "/api/v1/sdn/gateway/bgp/peers", "sdn:read", nil},
	{http.MethodGet, "/api/v1/sdn/gateway/bgp/prefixes", "sdn:read", nil},
	{http.MethodPost, "/api/v1/sdn/gateway/bgp/prefixes", "sdn:write", rest.AnnouncePrefixRequest{Prefix: routedPrefix}},
	{http.MethodDelete, "/api/v1/sdn/gateway/bgp/prefixes/" + url.PathEscape(routedPrefix), "sdn:write", nil},
}

// The administrators of the system tenant: one that holds every scope, and
// two whose tokens are limited to one of the sdn scopes.
const (
	bgpAdminToken      = "system-admin"
	bgpReadAdminToken  = "system-admin-sdn-read"
	bgpWriteAdminToken = "system-admin-sdn-write"
)

// bgpOperatorContext is a call from the operator's own shell: root on the
// platform's Unix socket, with no token.
func bgpOperatorContext() context.Context {
	return peercred.ContextWithUnixCredentials(context.Background(), peercred.UnixCredentials{UID: 0})
}

// bgpCallers is s6RESTCallers with the administrators of the system tenant,
// and with callers that hold every scope and lack the tenant or the role.
func bgpCallers() iamRESTTokens {
	callers := s6RESTCallers()
	for token, scopes := range map[string][]string{
		bgpAdminToken: s6Scopes, bgpReadAdminToken: {"sdn:read"}, bgpWriteAdminToken: {"sdn:write"},
	} {
		callers[token] = platformtoken.AuthorizedContext{
			Subject: token, TenantID: iamRESTSystemTenant, Scopes: scopes, Roles: []string{common.ROLE_ADMIN},
		}
	}
	callers["system-user"] = platformtoken.AuthorizedContext{
		Subject: "system-user", TenantID: iamRESTSystemTenant, Scopes: s6Scopes, Roles: []string{"user"},
	}
	callers["tenant-admin"] = platformtoken.AuthorizedContext{
		Subject: "tenant-admin", TenantID: iamRESTTenantA, Scopes: s6Scopes, Roles: []string{common.ROLE_ADMIN},
	}
	return callers
}

// scopedCallers is bgpCallers with the scope check the platform token
// validator makes: a caller without the scope the listener asks for is
// refused. QUIC asks for none here and checks the scope itself.
type scopedCallers struct{ iamRESTTokens }

func (c scopedCallers) AuthorizeToken(ctx context.Context, token, scope, proof, method, uri string) (*platformtoken.AuthorizedContext, error) {
	caller, err := c.iamRESTTokens.AuthorizeToken(ctx, token, scope, proof, method, uri)
	if err != nil {
		return nil, err
	}
	if scope != "" && !slices.Contains(caller.Scopes, scope) {
		return nil, &platformtoken.ScopeDeniedError{Required: scope}
	}
	return caller, nil
}

// ValidateToken implements grpcapi.TokenValidator; AuthorizeToken decides.
func (c scopedCallers) ValidateToken(context.Context, string) (bool, error) { return false, nil }

// serveBGPOverGRPC serves svc behind the token interceptor of the daemon's
// gRPC listener.
func serveBGPOverGRPC(t *testing.T, svc *GatewayService) platformv1.GatewayServiceClient {
	t.Helper()
	listener := bufconn.Listen(1 << 16)
	serverTLS, clientTLS := testGRPCTLSCredentials(t)
	srv := grpc.NewServer(grpc.Creds(serverTLS), grpc.UnaryInterceptor(grpcapi.OIDCUnaryInterceptor(
		grpcapi.WithTokenValidator(scopedCallers{bgpCallers()}))))
	platformv1.RegisterGatewayServiceServer(srv, svc)
	served := make(chan error, 1)
	go func() { served <- srv.Serve(listener) }()
	t.Cleanup(func() {
		srv.Stop()
		assert.NoError(t, <-served)
	})
	conn, err := grpc.NewClient("passthrough:///bgp",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return listener.DialContext(ctx) }),
		grpc.WithTransportCredentials(clientTLS))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, conn.Close()) })
	return platformv1.NewGatewayServiceClient(conn)
}

// serveBGPOverREST mounts svc behind the scope guard of the daemon's REST
// listener.
func serveBGPOverREST(t *testing.T, svc *GatewayService) *RESTServer {
	t.Helper()
	s := newTestRESTServerForPhase35(t)
	require.NoError(t, s.SetGatewayIPAMService(nil, nil, rest.NewScopeGuard(bgpCallers(), nil, nil)))
	require.NoError(t, s.SetGatewayBGPService(svc))
	return s
}

// asCaller is a context that carries token as the bearer credential.
func asCaller(token string) context.Context {
	return metadata.AppendToOutgoingContext(context.Background(), "authorization", "Bearer "+token)
}

// The verbs answer from the routing process, which listens beside the
// datapath process, and never from the supervisor.
func TestGatewayBGP_AnswersFromTheRoutingProcess(t *testing.T) {
	supervisor, routing := &fakeRouting{}, &fakeRouting{}
	svc := newRoutedGatewayService(t, supervisor, routing)
	client, ctx := serveBGPOverGRPC(t, svc), asCaller(bgpAdminToken)

	st, err := client.GetBGPStatus(ctx, &platformv1.GetBGPStatusRequest{})
	require.NoError(t, err)
	assert.Equal(t, uint32(64512), st.GetStatus().GetLocalAsn())
	assert.True(t, st.GetStatus().GetRunning())

	peers, err := client.ListBGPPeers(ctx, &platformv1.ListBGPPeersRequest{})
	require.NoError(t, err)
	require.Len(t, peers.GetPeers(), 1)
	assert.Equal(t, "192.0.2.2", peers.GetPeers()[0].GetAddress())

	prefixes, err := client.ListAnnouncedPrefixes(ctx, &platformv1.ListAnnouncedPrefixesRequest{})
	require.NoError(t, err)
	require.Len(t, prefixes.GetPrefixes(), 1)
	assert.Equal(t, routedPrefix, prefixes.GetPrefixes()[0].GetPrefix())

	_, err = client.AnnouncePrefix(ctx, &platformv1.AnnouncePrefixRequest{Prefix: routedPrefix, NextHop: "192.0.2.1"})
	require.NoError(t, err)
	_, err = client.WithdrawPrefix(ctx, &platformv1.WithdrawPrefixRequest{Prefix: routedPrefix})
	require.NoError(t, err)
	want := []netip.Prefix{netip.MustParsePrefix(routedPrefix)}
	assert.Equal(t, want, routing.announced)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("192.0.2.1")}, routing.nextHops)
	assert.Equal(t, want, routing.withdrawn)

	restServer := serveBGPOverREST(t, svc)
	for _, route := range bgpRESTRoutes {
		code, body := doJSONAs(t, restServer, bgpAdminToken, route.method, route.path, route.body)
		assert.Less(t, code, http.StatusMultipleChoices, "%s %s: %s", route.method, route.path, body)
	}
	assert.Equal(t, int32(10), routing.calls.Load())
	assert.Zero(t, supervisor.calls.Load())
}

// bgpRefusal is one reason the BGP verbs do not answer, with the ErrorInfo
// reason and the text that tell it from the other two.
type bgpRefusal struct {
	supervisor, routing *fakeRouting
	reason, text        string
}

// assertBGPRefusal checks every BGP verb on gRPC and REST against want.
func assertBGPRefusal(t *testing.T, want bgpRefusal) {
	t.Helper()
	svc := newRoutedGatewayService(t, want.supervisor, want.routing)

	for verb, err := range bgpVerbs(asCaller(bgpAdminToken), serveBGPOverGRPC(t, svc)) {
		st := status.Convert(err)
		assert.Equal(t, codes.Unavailable, st.Code(), "%s: %v", verb, err)
		assert.Contains(t, st.Message(), want.text, verb)
		require.Len(t, st.Details(), 1, verb)
		info, ok := st.Details()[0].(*errdetails.ErrorInfo)
		require.True(t, ok, verb)
		assert.Equal(t, want.reason, info.GetReason(), verb)
		assert.Equal(t, response.ErrorInfoDomain, info.GetDomain(), verb)
	}

	restText := want.text
	if want.reason == response.ReasonServiceNotConfigured {
		restText = "not configured: bgp"
	}
	restServer := serveBGPOverREST(t, svc)
	for _, route := range bgpRESTRoutes {
		code, body := doJSONAs(t, restServer, bgpAdminToken, route.method, route.path, route.body)
		assert.Equal(t, http.StatusServiceUnavailable, code, "%s %s", route.method, route.path)
		assert.Contains(t, string(body), restText, "%s %s", route.method, route.path)
	}
}

// A gateway without a bgp: section runs no routing process; gatewayd's
// supervisor says so.
func TestGatewayBGP_NotConfigured(t *testing.T) {
	assertBGPRefusal(t, bgpRefusal{
		supervisor: &fakeRouting{err: &gateway.ErrBGPNotConfigured{}},
		reason:     response.ReasonServiceNotConfigured,
		text:       "not configured",
	})
}

func TestGatewayBGP_ConfiguredAndStopped(t *testing.T) {
	assertBGPRefusal(t, bgpRefusal{
		supervisor: &fakeRouting{},
		routing:    &fakeRouting{err: &gateway.ErrBGPSpeakerStopped{Reason: "port in use"}},
		reason:     response.ReasonBGPSpeakerStopped,
		text:       "the configured BGP speaker is not running: port in use",
	})
}

func TestGatewayBGP_RoutingProcessUnreachable(t *testing.T) {
	configured := &fakeRouting{err: &gateway.ErrServiceNotActive{Service: gateway.ServiceTransit}}
	for name, supervisor := range map[string]*fakeRouting{"routing process only": configured, "all of gatewayd": nil} {
		t.Run(name, func(t *testing.T) {
			assertBGPRefusal(t, bgpRefusal{
				supervisor: supervisor,
				reason:     response.ReasonBGPRoutingUnreachable,
				text:       "routing process did not answer",
			})
		})
	}
}

// A caller without the scope of a verb is refused before the routing process
// is asked anything.
func TestGatewayBGP_ARefusedCallerCausesNoCall(t *testing.T) {
	supervisor, routing := &fakeRouting{}, &fakeRouting{}
	svc := newRoutedGatewayService(t, supervisor, routing)

	client := serveBGPOverGRPC(t, svc)
	for verb, err := range bgpVerbs(asCaller("dns-reader"), client) {
		assert.Equal(t, codes.PermissionDenied, status.Code(err), "%s: %v", verb, err)
	}

	restServer := serveBGPOverREST(t, svc)
	for _, route := range bgpRESTRoutes {
		for _, token := range []string{"dns-reader", "except:" + route.scope} {
			code, body := doJSONAs(t, restServer, token, route.method, route.path, route.body)
			assert.Equal(t, http.StatusForbidden, code, "%s %s as %s: %s", route.method, route.path, token, body)
		}
	}
	assert.Zero(t, routing.calls.Load())
	assert.Zero(t, supervisor.calls.Load())
}

// The routes belong to the whole deployment: holding both sdn scopes is not
// enough on either listener without the admin role in the system tenant.
func TestGatewayBGP_OnlyASystemTenantAdminIsAdmitted(t *testing.T) {
	routing := &fakeRouting{}
	svc := newRoutedGatewayService(t, nil, routing)
	client, restServer := serveBGPOverGRPC(t, svc), serveBGPOverREST(t, svc)
	for _, token := range []string{s6OperatorToken, "tenant-admin", "system-user"} {
		for verb, err := range bgpVerbs(asCaller(token), client) {
			assert.Equal(t, codes.PermissionDenied, status.Code(err), "%s as %s: %v", verb, token, err)
		}
		for _, route := range bgpRESTRoutes {
			code, body := doJSONAs(t, restServer, token, route.method, route.path, route.body)
			assert.Equal(t, http.StatusForbidden, code, "%s %s as %s: %s", route.method, route.path, token, body)
		}
	}
	assert.Zero(t, routing.calls.Load())
}

// The service decides itself, whatever carried the call.
func TestGatewayBGP_CallersWithoutATokenNeedTheOperatorsIdentity(t *testing.T) {
	speaker := &fakeRouting{}
	users := &storedUsersIAM{users: []*sdkiam.User{
		{ID: "1", TenantID: iamRESTSystemTenant, Username: "root-admin", Roles: []string{storedAdminRoleID}},
		{ID: "2", TenantID: iamRESTTenantA, Username: "root-admin", Roles: []string{storedAdminRoleID}},
	}}
	statusFor := func(ctx context.Context, tenant string) codes.Code {
		svc := NewGatewayService(WithBGP(speaker), WithGatewaySystemTenant(tenant),
			WithGatewayCertificateUsers(users), WithGatewayPermissions(sdnPEP("read")))
		_, err := svc.GetBGPStatus(ctx, &platformv1.GetBGPStatusRequest{})
		return status.Code(err)
	}
	cert := func(tenant string) context.Context {
		return context.WithValue(context.Background(), ContextKeyIdentity, &auth.Identity{ID: "root-admin", Name: "root-admin", TenantID: tenant})
	}
	peer := func(uid uint32) context.Context {
		return peercred.ContextWithUnixCredentials(context.Background(), peercred.UnixCredentials{UID: uid})
	}
	assert.Equal(t, codes.PermissionDenied, statusFor(context.Background(), iamRESTSystemTenant), "no identity")
	assert.Equal(t, codes.PermissionDenied, statusFor(cert(iamRESTTenantA), iamRESTSystemTenant))
	assert.Equal(t, codes.PermissionDenied, statusFor(cert(""), ""), "no system tenant configured")
	assert.Equal(t, codes.PermissionDenied, statusFor(peer(uint32(os.Geteuid())+1), iamRESTSystemTenant))
	require.Zero(t, speaker.calls.Load())
	assert.Equal(t, codes.OK, statusFor(cert(iamRESTSystemTenant), iamRESTSystemTenant))
	assert.Equal(t, codes.OK, statusFor(peer(0), iamRESTSystemTenant))
}

// A list longer than platformd takes is a resource limit, not a failure.
func TestGatewayBGP_AnOversizedListIsAResourceLimit(t *testing.T) {
	tooLarge := &ipc.ErrListTooLarge{Limit: 1 << 20}
	svc := NewGatewayService(WithBGP(&fakeRouting{err: tooLarge}), WithGatewaySystemTenant(iamRESTSystemTenant))

	verbs := bgpVerbs(asCaller(bgpAdminToken), serveBGPOverGRPC(t, svc))
	for _, verb := range []string{"peers", "prefixes"} {
		require.Contains(t, verbs, verb)
		assert.Equal(t, codes.ResourceExhausted, status.Code(verbs[verb]), "%s: %v", verb, verbs[verb])
		assert.Equal(t, tooLarge.Error(), status.Convert(verbs[verb]).Message(), verb)
	}
	restServer := serveBGPOverREST(t, svc)
	for _, route := range bgpRESTRoutes {
		if route.method != http.MethodGet || strings.HasSuffix(route.path, "/status") {
			continue
		}
		code, body := doJSONAs(t, restServer, bgpAdminToken, route.method, route.path, route.body)
		assert.Equal(t, http.StatusTooManyRequests, code, "%s %s: %s", route.method, route.path, body)
	}
}

// The anycast prefix is refused as a conflict, not as a missing speaker.
func TestGatewayBGP_TheAnycastPrefixIsReserved(t *testing.T) {
	routing := &fakeRouting{err: &gateway.ErrBGPPrefixReserved{Prefix: routedPrefix, Anycast: routedPrefix}}
	svc := newRoutedGatewayService(t, nil, routing)

	verbs := bgpVerbs(asCaller(bgpAdminToken), serveBGPOverGRPC(t, svc))
	for _, verb := range []string{"announce", "withdraw"} {
		assert.Equal(t, codes.FailedPrecondition, status.Code(verbs[verb]), "%s: %v", verb, verbs[verb])
		assert.Contains(t, status.Convert(verbs[verb]).Message(), routedPrefix, verb)
	}
	restServer := serveBGPOverREST(t, svc)
	for _, route := range bgpRESTRoutes {
		if route.method == http.MethodGet {
			continue
		}
		code, body := doJSONAs(t, restServer, bgpAdminToken, route.method, route.path, route.body)
		assert.Equal(t, http.StatusConflict, code, "%s %s: %s", route.method, route.path, body)
	}
}
