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

//go:build codec_msgpack

package daemon

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	grpcapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/grpc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/mcp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/quic"
	apirest "github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil"
	webiam "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware/iam"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	sdnrest "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/sdn"
	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	sdksdn "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/sdn"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/embedded"
	sdkgrpc "github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/grpc"
	sdkrest "github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/rest"
	sdkunix "github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/unix"
)

// newTopologyParityService is host 7 of a cluster of two, whose host 8 wrote
// its record an hour ago. Each host has a patch and an end of the tunnel
// between them, and a tunnel port whose far end no host has.
func newTopologyParityService(t *testing.T) *SDNService {
	t.Helper()
	c := newTopologyTestCluster(t, 7, 8)
	seven, eight := c.service(7, "192.0.2.1", "192.0.2.2"), c.service(8, "192.0.2.2", "192.0.2.1")
	for _, svc := range []*SDNService{seven, eight} {
		mock, ok := svc.ovsClient.(*ConfigurableMockOVSClient)
		require.True(t, ok)
		getInterface, getOptions := mock.getInterfaceFunc, mock.getInterfaceOptionsFunc
		mock.getInterfaceFunc = func(ctx context.Context, name string) (*ovs.Interface, error) {
			iface, err := getInterface(ctx, name)
			if name == "hand0" {
				iface.Type = "gre"
			}
			return iface, err
		}
		mock.getInterfaceOptionsFunc = func(ctx context.Context, name string) (map[string]string, error) {
			if name == "hand0" {
				return map[string]string{"remote_ip": "192.0.2.9", "key": "5"}, nil
			}
			return getOptions(ctx, name)
		}
	}
	c.publish(t, eight)
	c.now = topologyTestStart.Add(time.Hour)
	return seven
}

// topologySDKTransports connect the SDK to svc as a caller of tenant with
// the scope sdn:read, one for each transport and, for REST, each server.
var topologySDKTransports = map[string]func(t *testing.T, svc *SDNService, tenant string) grpc.ClientConnInterface{
	"gRPC":            topologyOverGRPC,
	"Unix":            topologyOverUnix,
	"Embedded":        topologyOverEmbedded,
	"REST webservice": topologyOverWebservice,
	"REST daemon":     topologyOverDaemonREST,
	"QUIC":            topologyOverQUIC,
	"MCP":             topologyOverMCP,
}

// topologyToken is the bearer name the REST servers know the caller by.
const topologyToken = "topology-reader"

// topologyTokens validates a webservice request as a caller of tenant.
type topologyTokens struct{ tenant string }

func (v topologyTokens) Validate(context.Context, string, string, string, string) (*platformtoken.AuthorizedContext, error) {
	return topologyGrant(v.tenant), nil
}

// serveTopologyGRPC serves svc on lis to the caller the interceptor names.
func serveTopologyGRPC(t *testing.T, svc *SDNService, tenant string, lis net.Listener, opts ...grpc.ServerOption) {
	t.Helper()
	caller := func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
		return next(grpcapi.ContextWithAuthorizedContext(ctx, topologyGrant(tenant)), req)
	}
	serveGRPCServices(t, lis, func(srv grpc.ServiceRegistrar) { platformv1.RegisterSDNServiceServer(srv, svc) },
		append(opts, grpc.UnaryInterceptor(caller))...)
}

func topologyOverGRPC(t *testing.T, svc *SDNService, tenant string) grpc.ClientConnInterface {
	t.Helper()
	bundle := testutil.GenerateTestTLSBundle(t)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	serveTopologyGRPC(t, svc, tenant, lis, grpc.Creds(credentials.NewTLS(bundle.ServerTLSConfig())))
	adapter, err := sdkgrpc.Connect(context.Background(), platform.NewOptions(
		platform.WithGRPCAddr(lis.Addr().String()), platform.WithTLSConfig(bundle.ClientTLSConfig())))
	return connection(t, adapter, err)
}

func topologyOverUnix(t *testing.T, svc *SDNService, tenant string) grpc.ClientConnInterface {
	t.Helper()
	// A unix socket path must fit in 108 bytes; t.TempDir can exceed it.
	dir, err := os.MkdirTemp("", "topology")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, os.RemoveAll(dir)) })
	socket := filepath.Join(dir, "platformd.sock")
	lis, err := net.Listen("unix", socket)
	require.NoError(t, err)
	serveTopologyGRPC(t, svc, tenant, lis)
	adapter, err := sdkunix.Connect(context.Background(), platform.NewOptions(platform.WithUnixSocket(socket)))
	return connection(t, adapter, err)
}

// embeddedCaller is the embedded client of a host that has authenticated its
// caller itself.
type embeddedCaller struct {
	grpc.ClientConnInterface
	tenant string
}

func (c embeddedCaller) Invoke(ctx context.Context, method string, args, reply any, opts ...grpc.CallOption) error {
	return c.ClientConnInterface.Invoke(
		grpcapi.ContextWithAuthorizedContext(ctx, topologyGrant(c.tenant)), method, args, reply, opts...)
}

func topologyOverEmbedded(t *testing.T, svc *SDNService, tenant string) grpc.ClientConnInterface {
	t.Helper()
	adapter, err := embedded.New(&embedded.ServiceRegistry{SDN: svc})
	return embeddedCaller{connection(t, adapter, err), tenant}
}

func topologyOverWebservice(t *testing.T, svc *SDNService, tenant string) grpc.ClientConnInterface {
	t.Helper()
	return topologyOverREST(t, webserviceTopologyRoutes(t, svc, tenant))
}

func webserviceTopologyRoutes(t *testing.T, svc *SDNService, tenant string) func(*mux.Router) {
	t.Helper()
	return func(router *mux.Router) {
		logger := logging.DefaultLogger()
		writer := response.NewResponseWriter(logger, nil)
		scopes, err := webiam.NewPlatformTokenMiddleware(logger, writer, topologyTokens{tenant}, webiam.PlatformTokenConfig{AllowBearer: true})
		require.NoError(t, err)
		routes := sdnrest.NewSDNRouter(logger, svc, writer)
		routes.SetScopeAuthorizer(scopes)
		guarded := router.PathPrefix("/api/v1").Subrouter()
		guarded.Use(scopes.Handler)
		routes.RegisterTopologyRoutes(guarded)
	}
}

func topologyOverDaemonREST(t *testing.T, svc *SDNService, tenant string) grpc.ClientConnInterface {
	t.Helper()
	return topologyOverREST(t, daemonTopologyRoutes(t, svc,
		apirest.NewScopeGuard(iamRESTTokens{topologyToken: *topologyGrant(tenant)}, nil, nil)))
}

func daemonTopologyRoutes(t *testing.T, svc *SDNService, guard *apirest.ScopeGuard) func(*mux.Router) {
	t.Helper()
	return func(router *mux.Router) {
		require.NoError(t, (&RESTServer{router: router, logger: slog.Default()}).SetSDNService(svc, guard))
	}
}

func topologyOverREST(t *testing.T, register func(*mux.Router)) grpc.ClientConnInterface {
	t.Helper()
	return serveTopologyREST(t, testutil.GenerateTestTLSBundle(t), register, platform.WithBearerToken(topologyToken))
}

func serveTopologyREST(t *testing.T, bundle *testutil.TestTLSBundle, register func(*mux.Router), opts ...platform.Option) grpc.ClientConnInterface {
	t.Helper()
	router := mux.NewRouter()
	router.HandleFunc("/health/live", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	register(router)
	srv := httptest.NewUnstartedServer(router)
	srv.TLS = bundle.ServerTLSConfig()
	srv.StartTLS()
	t.Cleanup(srv.Close)
	adapter, err := sdkrest.Connect(context.Background(), platform.NewOptions(append(opts,
		platform.WithRESTAddr(srv.URL), platform.WithTLSConfig(bundle.ClientTLSConfig()))...))
	return connection(t, adapter, err)
}

func topologyOverQUIC(t *testing.T, svc *SDNService, tenant string) grpc.ClientConnInterface {
	t.Helper()
	validator := &quicScopeValidator{scopes: []string{"sdn:read"}, tenant: tenant}
	handler, err := NewQUICServiceHandler(logging.DefaultLogger(), WithQUICSDNService(svc),
		WithQUICAuthMiddleware(quic.NewAuthMiddleware(quic.WithQUICTokenValidator(validator))))
	require.NoError(t, err)
	return newPhase35QUICClient(t, handler, testutil.GenerateTestTLSBundle(t),
		platform.WithBearerToken("operator-token")).Connection()
}

func topologyOverMCP(t *testing.T, svc *SDNService, tenant string) grpc.ClientConnInterface {
	t.Helper()
	config := mcp.DefaultConfig()
	config.AuthManager = tenantMCPTokens{tokenContexts{phase35MCPToken: topologyGrant(tenant)}}
	return serveMCPConfig(t, NewMCPServiceProvider(&MCPServiceProviderConfig{SDNService: svc}), config).Connection()
}

// assertTopologyOnEveryTransport asks for page as a caller of tenant on every
// transport and requires want, whole.
func assertTopologyOnEveryTransport(t *testing.T, svc *SDNService, tenant string, page *platformv1.PaginationRequest, want *platformv1.NetworkTopology) {
	t.Helper()
	for name, connect := range topologySDKTransports {
		t.Run(name, func(t *testing.T) {
			client := sdksdn.NewClientFromGRPC(platformv1.NewSDNServiceClient(connect(t, svc, tenant)))
			got, err := client.GetNetworkTopology(context.Background(), page)
			require.NoError(t, err)
			assert.True(t, proto.Equal(want, got), "want %s\ngot  %s", protojson.Format(want), protojson.Format(got))
		})
	}
}

// The SDK gives one answer on every transport: each page of a network of two
// hosts, one of them silent, with a patch, a joined tunnel and open links.
func TestNetworkTopologySDKParity_EveryTransport(t *testing.T) {
	svc := newTopologyParityService(t)
	pages := map[string]*platformv1.PaginationRequest{
		"whole":       nil,
		"first page":  {Page: 1, PageSize: 1},
		"second page": {Page: 2, PageSize: 1},
		"by name":     {Page: 1, PageSize: 1, SortBy: "name", Ascending: true},
	}
	for name, page := range pages {
		t.Run(name, func(t *testing.T) {
			assertTopologyOnEveryTransport(t, svc, "system", page, askTopology(t, svc, "system", page))
		})
	}

	// What the answers above were compared with has every part of the network.
	whole := askTopology(t, svc, "system", nil)
	require.Len(t, whole.GetHosts(), 2)
	assert.Equal(t, platformv1.TopologyHostState_TOPOLOGY_HOST_STATE_NOT_ANSWERING, whole.GetHosts()[1].GetState())
	type link struct {
		kind  platformv1.TopologyLinkKind
		state platformv1.TopologyLinkState
	}
	seen := map[link]int{}
	for _, l := range whole.GetLinks() {
		seen[link{l.GetKind(), l.GetState()}]++
	}
	assert.Equal(t, map[link]int{
		{platformv1.TopologyLinkKind_TOPOLOGY_LINK_KIND_PATCH, platformv1.TopologyLinkState_TOPOLOGY_LINK_STATE_UP}:    2,
		{platformv1.TopologyLinkKind_TOPOLOGY_LINK_KIND_OVERLAY, platformv1.TopologyLinkState_TOPOLOGY_LINK_STATE_UP}:  1,
		{platformv1.TopologyLinkKind_TOPOLOGY_LINK_KIND_TUNNEL, platformv1.TopologyLinkState_TOPOLOGY_LINK_STATE_OPEN}: 2,
	}, seen)
	assert.Len(t, askTopology(t, svc, "system", pages["first page"]).GetHosts(), 1, "a page holds fewer hosts than there are")
}

// A tenant's caller gets its own part on every transport, by the tenant its
// credential carries.
func TestNetworkTopologySDKParity_TenantCaller(t *testing.T) {
	svc := newTopologyParityService(t)
	want := askTopology(t, svc, "tenant-a", nil)
	require.Len(t, want.GetHosts(), 2)
	for _, host := range want.GetHosts() {
		assert.Empty(t, host.GetName())
		require.Len(t, host.GetBridges(), 1)
		assert.Nil(t, host.GetBridges()[0].PortCount)
		assert.Nil(t, host.GetBridges()[0].FlowCount)
		require.Len(t, host.GetBridges()[0].GetPorts(), 1)
		assert.Equal(t, "tenant-a", host.GetBridges()[0].GetPorts()[0].GetTenantId())
	}
	for _, l := range want.GetLinks() {
		assert.Empty(t, l.GetA().GetAddress())
		assert.Empty(t, l.GetB().GetAddress())
	}
	assertTopologyOnEveryTransport(t, svc, "tenant-a", nil, want)

	t.Run("a tenant with no port", func(t *testing.T) {
		none := askTopology(t, svc, "tenant-b", nil)
		require.Empty(t, none.GetHosts())
		require.Empty(t, none.GetLinks())
		assertTopologyOnEveryTransport(t, svc, "tenant-b", nil, none)
	})
}
