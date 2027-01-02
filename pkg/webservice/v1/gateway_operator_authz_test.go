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

package v1

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	grpcapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/grpc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
	gwstate "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/state"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil"
	restgateway "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/gateway"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// gatewayOperatorRoute is one operator route of the gateway: the
// GatewayService RPC it serves and the scope a caller needs. DELETE
// /gateway/state/{id} has no RPC, so its rpc is empty.
type gatewayOperatorRoute struct {
	route string
	rpc   string
	scope string
}

// call is the name the counting backends record for the route.
func (r gatewayOperatorRoute) call() string {
	if r.rpc == "" {
		return "DeleteSnapshot"
	}
	return r.rpc
}

var gatewayOperatorRouteTable = []gatewayOperatorRoute{
	{"GET /api/v1/gateway/status", "GetGatewayStatus", "sdn:read"},
	{"POST /api/v1/gateway/mode", "SetGatewayMode", "sdn:write"},
	{"GET /api/v1/gateway/bgp/status", "GetBGPStatus", "sdn:read"},
	{"GET /api/v1/gateway/bgp/peers", "ListBGPPeers", "sdn:read"},
	{"GET /api/v1/gateway/bgp/prefixes", "ListAnnouncedPrefixes", "sdn:read"},
	{"POST /api/v1/gateway/bgp/prefixes", "AnnouncePrefix", "sdn:write"},
	{"DELETE /api/v1/gateway/bgp/prefixes", "WithdrawPrefix", "sdn:write"},
	{"GET /api/v1/gateway/ipam/pools", "ListIPAMPools", "sdn:read"},
	{"GET /api/v1/gateway/ipam/allocations", "ListAllocations", "sdn:read"},
	{"POST /api/v1/gateway/ipam/allocations", "AllocateIP", "sdn:write"},
	{"DELETE /api/v1/gateway/ipam/allocations", "ReleaseIP", "sdn:write"},
	{"GET /api/v1/gateway/state", "ListGatewaySnapshots", "sdn:read"},
	{"GET /api/v1/gateway/state/{id}", "GetGatewaySnapshot", "sdn:read"},
	{"DELETE /api/v1/gateway/state/{id}", "", "sdn:delete"},
	{"POST /api/v1/sdn/gateway/ipam/pools", "CreateIPAMPool", "sdn:write"},
	{"GET /api/v1/sdn/gateway/ipam/pools", "ListIPAMPools", "sdn:read"},
	{"GET /api/v1/sdn/gateway/ipam/pools/{id}", "GetIPAMPool", "sdn:read"},
	{"PUT /api/v1/sdn/gateway/ipam/pools/{id}", "UpdateIPAMPool", "sdn:write"},
	{"DELETE /api/v1/sdn/gateway/ipam/pools/{id}", "DeleteIPAMPool", "sdn:delete"},
	{"POST /api/v1/sdn/gateway/ipam/allocations", "AllocateIP", "sdn:write"},
	{"GET /api/v1/sdn/gateway/ipam/allocations", "ListAllocations", "sdn:read"},
	{"DELETE /api/v1/sdn/gateway/ipam/allocations/{ip}", "ReleaseIP", "sdn:write"},
	{"GET /api/v1/sdn/gateway/overlay/vteps", "ListGatewayAdmittedVTEPs", "sdn:read"},
	{"GET /api/v1/sdn/gateway/overlay/vteps/{vtep}", "GetGatewayAdmittedVTEP", "sdn:read"},
}

// gatewayCertificateRoutes are the routes gatewayd calls with its client
// certificate; they are not operator routes.
var gatewayCertificateRoutes = []string{
	"POST /api/v1/gateway/telemetry",
	"GET /api/v1/gateway/desired-config/{id}",
	"PUT /api/v1/gateway/vpn-leases/{id}",
	"DELETE /api/v1/gateway/vpn-leases/{id}/{tenant}/{lease}",
}

// gatewayCalls records the backend calls of one router, in order.
// The capabilities listing asks its backends concurrently, so record locks.
type gatewayCalls struct {
	mu    sync.Mutex
	names []string
}

func (c *gatewayCalls) record(name string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.names = append(c.names, name)
	return status.Error(codes.Unimplemented, "counted")
}

// recordingGatewayServer records every operator RPC and answers
// Unimplemented.
type recordingGatewayServer struct {
	platformv1.UnimplementedGatewayServiceServer
	*gatewayCalls
}

func (s *recordingGatewayServer) GetGatewayStatus(context.Context, *platformv1.GetGatewayStatusRequest) (*platformv1.GetGatewayStatusResponse, error) {
	return nil, s.record("GetGatewayStatus")
}

func (s *recordingGatewayServer) SetGatewayMode(context.Context, *platformv1.SetGatewayModeRequest) (*platformv1.SetGatewayModeResponse, error) {
	return nil, s.record("SetGatewayMode")
}

func (s *recordingGatewayServer) GetBGPStatus(context.Context, *platformv1.GetBGPStatusRequest) (*platformv1.GetBGPStatusResponse, error) {
	return nil, s.record("GetBGPStatus")
}

func (s *recordingGatewayServer) ListBGPPeers(context.Context, *platformv1.ListBGPPeersRequest) (*platformv1.ListBGPPeersResponse, error) {
	return nil, s.record("ListBGPPeers")
}

func (s *recordingGatewayServer) ListAnnouncedPrefixes(context.Context, *platformv1.ListAnnouncedPrefixesRequest) (*platformv1.ListAnnouncedPrefixesResponse, error) {
	return nil, s.record("ListAnnouncedPrefixes")
}

func (s *recordingGatewayServer) AnnouncePrefix(context.Context, *platformv1.AnnouncePrefixRequest) (*platformv1.AnnouncePrefixResponse, error) {
	return nil, s.record("AnnouncePrefix")
}

func (s *recordingGatewayServer) WithdrawPrefix(context.Context, *platformv1.WithdrawPrefixRequest) (*platformv1.WithdrawPrefixResponse, error) {
	return nil, s.record("WithdrawPrefix")
}

func (s *recordingGatewayServer) CreateIPAMPool(context.Context, *platformv1.CreateIPAMPoolRequest) (*platformv1.CreateIPAMPoolResponse, error) {
	return nil, s.record("CreateIPAMPool")
}

func (s *recordingGatewayServer) ListIPAMPools(context.Context, *platformv1.ListIPAMPoolsRequest) (*platformv1.ListIPAMPoolsResponse, error) {
	return nil, s.record("ListIPAMPools")
}

func (s *recordingGatewayServer) GetIPAMPool(context.Context, *platformv1.GetIPAMPoolRequest) (*platformv1.GetIPAMPoolResponse, error) {
	return nil, s.record("GetIPAMPool")
}

// PatchIPAMPool is the partial update behind PUT /pools/{id}.
func (s *recordingGatewayServer) PatchIPAMPool(context.Context, string, *restgateway.IPAMPoolRequest) (*platformv1.IPAMPool, error) {
	return nil, s.record("UpdateIPAMPool")
}

func (s *recordingGatewayServer) DeleteIPAMPool(context.Context, *platformv1.DeleteIPAMPoolRequest) (*platformv1.DeleteIPAMPoolResponse, error) {
	return nil, s.record("DeleteIPAMPool")
}

func (s *recordingGatewayServer) AllocateIP(context.Context, *platformv1.AllocateIPRequest) (*platformv1.AllocateIPResponse, error) {
	return nil, s.record("AllocateIP")
}

func (s *recordingGatewayServer) ReleaseIP(context.Context, *platformv1.ReleaseIPRequest) (*platformv1.ReleaseIPResponse, error) {
	return nil, s.record("ReleaseIP")
}

func (s *recordingGatewayServer) ListAllocations(context.Context, *platformv1.ListAllocationsRequest) (*platformv1.ListAllocationsResponse, error) {
	return nil, s.record("ListAllocations")
}

func (s *recordingGatewayServer) ListGatewayAdmittedVTEPs(context.Context, *platformv1.ListGatewayAdmittedVTEPsRequest) (*platformv1.ListGatewayAdmittedVTEPsResponse, error) {
	return nil, s.record("ListGatewayAdmittedVTEPs")
}

func (s *recordingGatewayServer) GetGatewayAdmittedVTEP(context.Context, *platformv1.GetGatewayAdmittedVTEPRequest) (*platformv1.GetGatewayAdmittedVTEPResponse, error) {
	return nil, s.record("GetGatewayAdmittedVTEP")
}

// recordingGatewayStore records the snapshot reads and removals.
type recordingGatewayStore struct {
	restgateway.GatewayStateStore
	*gatewayCalls
}

func (s *recordingGatewayStore) List() ([]*gwstate.Snapshot, error) {
	return nil, s.record("ListGatewaySnapshots")
}

func (s *recordingGatewayStore) Get(string) (*gwstate.Snapshot, error) {
	return nil, s.record("GetGatewaySnapshot")
}

func (s *recordingGatewayStore) Delete(string) error {
	return s.record("DeleteSnapshot")
}

// scopeRecordingAuth is a system tenant admin whose scope check records the
// scope a route asks for and refuses.
type scopeRecordingAuth struct {
	sessionAuth
	asked []string
}

func (a *scopeRecordingAuth) RequireScope(scope string) func(http.Handler) http.Handler {
	return func(http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			a.asked = append(a.asked, scope)
			w.WriteHeader(http.StatusForbidden)
		})
	}
}

// gatewayOperatorRouter is the real router over recording backends, with
// auth as the inbound seam.
func gatewayOperatorRouter(t *testing.T, registry *testHandlerRegistry) (*mux.Router, *gatewayCalls) {
	t.Helper()
	calls := &gatewayCalls{}
	registry.gatewayService = &recordingGatewayServer{gatewayCalls: calls}
	registry.gatewayStore = &recordingGatewayStore{gatewayCalls: calls}
	return newGatedTestRouter(t, registry), calls
}

// scopedAdminRegistry is an admin of tenant holding scopes.
func scopedAdminRegistry(tenant string, scopes ...string) *testHandlerRegistry {
	return &testHandlerRegistry{tokenHandler: &scopedSessionAuth{
		sessionAuth: sessionAuth{roles: []string{common.ROLE_ADMIN}, tenantID: tenant},
		scopes:      scopes,
	}}
}

// serveGatewayOperatorRoute sends route's method to its path with an empty
// JSON object as the body. The {vtep} of a path is an address, for the route
// refuses any other value before it calls the backend.
func serveGatewayOperatorRoute(router *mux.Router, route string) int {
	method, template := splitRoute(route)
	template = strings.Replace(template, "{vtep}", "198.18.0.9", 1)
	req := httptest.NewRequest(method, testutil.ConcreteFor(template), strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	return serve(router, req)
}

// TestGatewayOperatorRoutes_ScopeIsTheRPCs compares the table with the
// routes the router registers, then checks that each route asks for the
// scope its RPC has on gRPC.
func TestGatewayOperatorRoutes_ScopeIsTheRPCs(t *testing.T) {
	auth := &scopeRecordingAuth{sessionAuth: sessionAuth{roles: []string{common.ROLE_ADMIN}, tenantID: "system"}}
	router, calls := gatewayOperatorRouter(t, &testHandlerRegistry{tokenHandler: auth})

	var registered, listed []string
	for _, route := range testutil.WalkRoutes(t, router) {
		_, path := splitRoute(route)
		if !strings.HasPrefix(path, "/api/v1/gateway/") && !strings.HasPrefix(path, "/api/v1/sdn/gateway/ipam/") &&
			!strings.HasPrefix(path, "/api/v1/sdn/gateway/overlay/") {
			continue
		}
		if !slices.Contains(gatewayCertificateRoutes, route) {
			registered = append(registered, route)
		}
	}
	for _, tc := range gatewayOperatorRouteTable {
		listed = append(listed, tc.route)
	}
	require.ElementsMatch(t, listed, registered, "the operator routes and the scope table differ")

	for _, tc := range gatewayOperatorRouteTable {
		t.Run(tc.route, func(t *testing.T) {
			if tc.rpc != "" {
				require.Equal(t, grpcapi.ScopeForMethod("/platform.v1.GatewayService/"+tc.rpc), tc.scope)
			}
			auth.asked = nil
			assert.Equal(t, http.StatusForbidden, serveGatewayOperatorRoute(router, tc.route))
			assert.Equal(t, []string{tc.scope}, auth.asked)
		})
	}
	assert.Empty(t, calls.names, "a refused request reached the backend")
}

func TestGatewayOperatorRoutes_RejectAnonymousCallers(t *testing.T) {
	router, calls := gatewayOperatorRouter(t, &testHandlerRegistry{tokenHandler: &anonymousAuth{}})
	for _, tc := range gatewayOperatorRouteTable {
		assert.Equal(t, http.StatusUnauthorized, serveGatewayOperatorRoute(router, tc.route), tc.route)
	}
	assert.Empty(t, calls.names, "an anonymous request reached the backend")
}

func TestGatewayOperatorRoutes_DenyAnAdminOfAnotherTenant(t *testing.T) {
	// Every sdn scope, so the refusal comes from the tenant guard.
	router, calls := gatewayOperatorRouter(t, scopedAdminRegistry("tenant-a", gatewaySDNScopes...))
	for _, tc := range gatewayOperatorRouteTable {
		assert.Equal(t, http.StatusForbidden, serveGatewayOperatorRoute(router, tc.route), tc.route)
	}
	assert.Empty(t, calls.names, "an admin of tenant-a reached the backend")
}

func TestGatewayOperatorRoutes_RefuseTheAdminRoleWithoutTheRPCScope(t *testing.T) {
	for _, tc := range gatewayOperatorRouteTable {
		t.Run(tc.route, func(t *testing.T) {
			others := slices.DeleteFunc(slices.Clone(gatewaySDNScopes), func(s string) bool { return s == tc.scope })
			router, calls := gatewayOperatorRouter(t, scopedAdminRegistry("system", others...))

			assert.Equal(t, http.StatusForbidden, serveGatewayOperatorRoute(router, tc.route))
			assert.Empty(t, calls.names, "a refused request reached the backend")
		})
	}
}

func TestGatewayOperatorRoutes_AdmitTheSystemTenantWithTheRPCScope(t *testing.T) {
	for _, tc := range gatewayOperatorRouteTable {
		t.Run(tc.route, func(t *testing.T) {
			router, calls := gatewayOperatorRouter(t, scopedAdminRegistry("system", tc.scope))

			code := serveGatewayOperatorRoute(router, tc.route)
			assert.Falsef(t, denied(code), "the caller with %s was refused: %d", tc.scope, code)
			assert.Equal(t, []string{tc.call()}, calls.names)
		})
	}
}

func TestGatewayOperatorRoutes_WithoutAScopeAuthorizerRefuseEveryRoute(t *testing.T) {
	// sessionAuth has no RequireScope: no scope authorizer is wired.
	router, calls := gatewayOperatorRouter(t, &testHandlerRegistry{
		tokenHandler: &sessionAuth{roles: []string{common.ROLE_ADMIN}, tenantID: "system"},
	})
	for _, tc := range gatewayOperatorRouteTable {
		assert.Equal(t, http.StatusForbidden, serveGatewayOperatorRoute(router, tc.route), tc.route)
	}
	assert.Empty(t, calls.names, "a request reached the backend with no scope authorizer")

	caps := getCapabilities(t, router)
	for _, tc := range gatewayOperatorRouteTable {
		c, found := caps[tc.route]
		require.Truef(t, found, "%s is missing from the capabilities", tc.route)
		assert.Falsef(t, c.Enabled, "%s is listed enabled although it refuses every caller", tc.route)
		assert.Equal(t, "not-configured: platform-token", c.Reason, tc.route)
	}
}
