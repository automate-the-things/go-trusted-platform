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
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	grpcapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/grpc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

func (c *countingGatewayServer) GetBGPStatus(ctx context.Context, _ *platformv1.GetBGPStatusRequest) (*platformv1.GetBGPStatusResponse, error) {
	return nil, c.answer(ctx, "bgp")
}

func (c *countingGatewayServer) ListBGPPeers(ctx context.Context, _ *platformv1.ListBGPPeersRequest) (*platformv1.ListBGPPeersResponse, error) {
	return nil, c.answer(ctx, "bgp")
}

func (c *countingGatewayServer) ListAnnouncedPrefixes(ctx context.Context, _ *platformv1.ListAnnouncedPrefixesRequest) (*platformv1.ListAnnouncedPrefixesResponse, error) {
	return nil, c.answer(ctx, "bgp")
}

func (c *countingGatewayServer) AnnouncePrefix(ctx context.Context, _ *platformv1.AnnouncePrefixRequest) (*platformv1.AnnouncePrefixResponse, error) {
	return nil, c.answer(ctx, "bgp")
}

func (c *countingGatewayServer) WithdrawPrefix(ctx context.Context, _ *platformv1.WithdrawPrefixRequest) (*platformv1.WithdrawPrefixResponse, error) {
	return nil, c.answer(ctx, "bgp")
}

// gatewayBGPProbes are the BGP routes and the GatewayService RPC behind each.
// The speaker is one for the deployment, with no tenant filter.
var gatewayBGPProbes = []struct{ name, method, path, rpc string }{
	{"bgp status", http.MethodGet, "/api/v1/gateway/bgp/status", "GetBGPStatus"},
	{"bgp peers", http.MethodGet, "/api/v1/gateway/bgp/peers", "ListBGPPeers"},
	{"bgp prefixes", http.MethodGet, "/api/v1/gateway/bgp/prefixes", "ListAnnouncedPrefixes"},
	{"bgp announce", http.MethodPost, "/api/v1/gateway/bgp/prefixes", "AnnouncePrefix"},
	{"bgp withdraw", http.MethodDelete, "/api/v1/gateway/bgp/prefixes?prefix=203.0.113.0/24", "WithdrawPrefix"},
}

func serveBGPProbe(router *mux.Router, method, path string) int {
	req := httptest.NewRequest(method, path, strings.NewReader(`{"prefix":"203.0.113.0/24"}`))
	req.Header.Set("Content-Type", "application/json")
	return serve(router, req)
}

// TestGatewayBGPRoutes_DenyAnAdminOfAnotherTenant: an admin of tenant-a
// holding every sdn scope must not read or change the shared speaker.
func TestGatewayBGPRoutes_DenyAnAdminOfAnotherTenant(t *testing.T) {
	gw := &countingGatewayServer{}
	router := newGatedTestRouter(t, &testHandlerRegistry{
		tokenHandler: &scopedSessionAuth{
			sessionAuth: sessionAuth{roles: []string{common.ROLE_ADMIN}, tenantID: "tenant-a"},
			scopes:      gatewaySDNScopes,
		},
		gatewayService: gw,
	})
	for _, tc := range gatewayBGPProbes {
		assert.Equal(t, http.StatusForbidden, serveBGPProbe(router, tc.method, tc.path), tc.name)
	}
	assert.Zero(t, gw.calls.Load(), "an admin of tenant-a reached the shared speaker")
}

// TestGatewayBGPRoutes_ReadOnlyAdminCannotChangeRoutes: a system tenant admin
// token limited to sdn:read neither announces nor withdraws.
func TestGatewayBGPRoutes_ReadOnlyAdminCannotChangeRoutes(t *testing.T) {
	gw := &countingGatewayServer{}
	router := gatewayScopedAdmin(t, gw, "sdn:read")
	for _, tc := range gatewayBGPProbes {
		if tc.method != http.MethodGet {
			assert.Equal(t, http.StatusForbidden, serveBGPProbe(router, tc.method, tc.path), tc.name)
		}
	}
	assert.Zero(t, gw.calls.Load(), "an sdn:read token reached a route change")
}

// TestGatewayBGPRoutes_NeedTheRPCScope: each route admits the scope its RPC
// needs on gRPC and refuses a caller holding every other sdn scope.
func TestGatewayBGPRoutes_NeedTheRPCScope(t *testing.T) {
	for _, tc := range gatewayBGPProbes {
		t.Run(tc.name, func(t *testing.T) {
			scope := grpcapi.ScopeForMethod("/platform.v1.GatewayService/" + tc.rpc)
			require.NotEmpty(t, scope, "%s is not in the gRPC catalog", tc.rpc)
			others := slices.DeleteFunc(slices.Clone(gatewaySDNScopes), func(s string) bool { return s == scope })
			gw := &countingGatewayServer{}

			assert.Equal(t, http.StatusForbidden, serveBGPProbe(gatewayScopedAdmin(t, gw, others...), tc.method, tc.path))
			assert.Zero(t, gw.calls.Load(), "a refused request reached the speaker")

			assert.Equal(t, http.StatusNotImplemented, serveBGPProbe(gatewayScopedAdmin(t, gw, scope), tc.method, tc.path))
			assert.EqualValues(t, 1, gw.calls.Load(), "the admitted request did not reach the speaker")
		})
	}
}

// TestGatewayBGPRoutes_WithoutAScopeAuthorizer: no scope authorizer is wired,
// so every route answers 403 and the capabilities list it unavailable.
func TestGatewayBGPRoutes_WithoutAScopeAuthorizer(t *testing.T) {
	gw := &countingGatewayServer{}
	router := newGatedTestRouter(t, &testHandlerRegistry{
		tokenHandler:   &sessionAuth{roles: []string{common.ROLE_ADMIN}, tenantID: "system"},
		gatewayService: gw,
	})
	for _, tc := range gatewayBGPProbes {
		assert.Equal(t, http.StatusForbidden, serveBGPProbe(router, tc.method, tc.path), tc.name)
	}
	assert.Zero(t, gw.calls.Load())
	caps := getCapabilities(t, router)
	announce, found := caps["POST /api/v1/gateway/bgp/prefixes"]
	require.True(t, found, "the announce route is missing from the capabilities")
	assert.False(t, announce.Enabled)
}
