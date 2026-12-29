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

package gateway

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
)

func newRouter() (*GatewayRouter, *mux.Router) {
	w := response.NewResponseWriter(logging.NewLogger(slog.LevelError, io.Discard), nil)
	r := NewGatewayRouter(logging.NewLogger(slog.LevelError, io.Discard), nil, w)
	admitOperators(r)
	parent := mux.NewRouter()
	r.RegisterRoutes(parent.PathPrefix("/api/v1").Subrouter())
	return r, parent
}

// allScopes is a scope authorizer that admits every caller.
type allScopes struct{}

func (allScopes) RequireScope(string) func(http.Handler) http.Handler { return admitAll }

// operatorRouter is a router with operator routes.
type operatorRouter interface {
	SetSystemTenantGuard(func(http.Handler) http.Handler)
	SetScopeAuthorizer(middleware.ScopeAuthorizer)
	RegisterRoutes(*mux.Router)
}

// admitOperators makes r's operator routes admit every caller, for the tests
// of the handlers behind them.
func admitOperators(r operatorRouter) {
	r.SetSystemTenantGuard(admitAll)
	r.SetScopeAuthorizer(allScopes{})
}

// assertRefusesWithoutAGuard mounts the router newRouter returns without the
// tenant guard, without the scope authorizer and without both, and checks
// that each of its want routes answers 403.
func assertRefusesWithoutAGuard(t *testing.T, newRouter func() operatorRouter, want int) {
	t.Helper()
	for name, wire := range map[string]func(operatorRouter){
		"neither":             func(operatorRouter) {},
		"no tenant guard":     func(r operatorRouter) { r.SetScopeAuthorizer(allScopes{}) },
		"no scope authorizer": func(r operatorRouter) { r.SetSystemTenantGuard(admitAll) },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRouter()
			wire(r)
			parent := mux.NewRouter()
			r.RegisterRoutes(parent.PathPrefix("/api/v1").Subrouter())
			routes := registeredControlPlanePaths(r.RegisterRoutes)
			require.Len(t, routes, want)
			for route := range routes {
				method, path, _ := strings.Cut(route, " ")
				rec := httptest.NewRecorder()
				parent.ServeHTTP(rec, httptest.NewRequest(method, testutil.ConcreteFor(path), strings.NewReader("{}")))
				assert.Equal(t, http.StatusForbidden, rec.Code, route)
			}
		})
	}
}

func TestGatewayRouter_WithoutAGuardRefusesEveryRoute(t *testing.T) {
	logger := logging.NewLogger(slog.LevelError, io.Discard)
	svc := &fakeGatewayService{}
	assertRefusesWithoutAGuard(t, func() operatorRouter {
		return NewGatewayRouter(logger, svc, response.NewResponseWriter(logger, nil))
	}, 11)
	assert.Nil(t, svc.lastReq, "a refused request reached the service")
}

func TestGatewayRouter_RoutesRegistered(t *testing.T) {
	_, parent := newRouter()
	cases := []struct{ method, path string }{
		{http.MethodGet, "/api/v1/gateway/status"},
		{http.MethodPost, "/api/v1/gateway/mode"},
		{http.MethodGet, "/api/v1/gateway/bgp/status"},
		{http.MethodGet, "/api/v1/gateway/bgp/peers"},
		{http.MethodGet, "/api/v1/gateway/bgp/prefixes"},
		{http.MethodPost, "/api/v1/gateway/bgp/prefixes"},
		{http.MethodDelete, "/api/v1/gateway/bgp/prefixes"},
		{http.MethodGet, "/api/v1/gateway/ipam/pools"},
		{http.MethodGet, "/api/v1/gateway/ipam/allocations"},
		{http.MethodPost, "/api/v1/gateway/ipam/allocations"},
		{http.MethodDelete, "/api/v1/gateway/ipam/allocations"},
	}
	for _, tc := range cases {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			var match mux.RouteMatch
			assert.True(t, parent.Match(req, &match))
		})
	}
}
