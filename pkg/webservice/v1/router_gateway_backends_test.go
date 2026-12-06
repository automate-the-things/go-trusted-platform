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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// partialGatewayServer is a GatewayService whose load balancer, NAT64
// translator and perf service are each wired or not.
type partialGatewayServer struct {
	platformv1.UnimplementedGatewayServiceServer
	lb, nat64, perf bool
}

func (s *partialGatewayServer) LoadBalancerConfigured() bool { return s.lb }
func (s *partialGatewayServer) NAT64Configured() bool        { return s.nat64 }
func (s *partialGatewayServer) PerfConfigured() bool         { return s.perf }

// gatewayBackendOf names the service registry entry a gateway LB probe's
// route belongs to.
func gatewayBackendOf(path string) string {
	switch {
	case strings.Contains(path, "/sdn/gateway/lb/"):
		return "gateway-lb"
	case strings.Contains(path, "/sdn/gateway/nat64/"):
		return "gateway-nat64"
	default:
		return "gateway-perf"
	}
}

// gatewayLBOp is the capabilities key of a gateway LB probe: the method and
// the route TEMPLATE, since the listing keys routes by template, not by the
// concrete path a probe requests.
func gatewayLBOp(method, path string) string {
	template := strings.Replace(path, "/vips/tcp/192.0.2.10/443", "/vips/{protocol}/{address}/{port}", 1)
	return method + " " + template
}

func newBackendTestRouter(t *testing.T, server platformv1.GatewayServiceServer) http.Handler {
	t.Helper()
	return newGatedTestRouter(t, &testHandlerRegistry{
		tokenHandler: &scopedSessionAuth{
			sessionAuth: sessionAuth{roles: []string{common.ROLE_ADMIN}, tenantID: "system"},
			scopes:      allSDNScopes,
		},
		tenantID:       "system",
		gatewayService: server,
	})
}

// TestGatewayBackends_NilBackendsAreNotConfigured proves a GatewayService
// with no load balancer, NAT64 translator or perf service advertises every
// route of each surface as not configured, and each route answers the
// SERVICE_NOT_CONFIGURED 503 to the system-tenant admin (#2703 Codex).
func TestGatewayBackends_NilBackendsAreNotConfigured(t *testing.T) {
	router := newBackendTestRouter(t, &partialGatewayServer{})
	caps := getCapabilities(t, router)

	for _, tc := range gatewayLBProbes {
		t.Run(tc.name, func(t *testing.T) {
			name := gatewayBackendOf(tc.path)
			op := gatewayLBOp(tc.method, tc.path)
			c, found := caps[op]
			require.Truef(t, found, "%s is missing from the capabilities", op)
			require.Falsef(t, c.Enabled, "%s is listed enabled with no backend", op)
			require.Equal(t, CapabilityReasonNotConfigured+name, c.Reason)

			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, httptest.NewRequest(tc.method, testutil.ConcreteFor(tc.path), nil))
			require.Equal(t, http.StatusServiceUnavailable, rec.Code)
			var body map[string]any
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body), rec.Body.String())
			require.Equal(t, ReasonServiceNotConfigured, body["reason"])
			require.Equal(t, name, body["service"])
		})
	}
}

// TestGatewayBackends_OnlyTheMissingBackendIsNotConfigured proves the
// availability is per backend: a gateway with a load balancer but no NAT64
// translator or perf service keeps the LB routes enabled.
func TestGatewayBackends_OnlyTheMissingBackendIsNotConfigured(t *testing.T) {
	router := newBackendTestRouter(t, &partialGatewayServer{lb: true})
	caps := getCapabilities(t, router)

	for _, tc := range gatewayLBProbes {
		t.Run(tc.name, func(t *testing.T) {
			op := gatewayLBOp(tc.method, tc.path)
			c, found := caps[op]
			require.Truef(t, found, "%s is missing from the capabilities", op)
			if gatewayBackendOf(tc.path) == "gateway-lb" {
				require.Truef(t, c.Enabled, "%s must be enabled (reason %q)", op, c.Reason)
				return
			}
			require.Falsef(t, c.Enabled, "%s is listed enabled with no backend", op)
		})
	}
}

// A wired backend is recorded configured in the service registry, so the
// status endpoint lists it and its routes name it as their owner rather than
// the broader sdn service (#2703 Codex, docs/SPEC.md web row).
func TestGatewayBackends_WiredBackendIsConfiguredAndOwnsItsRoutes(t *testing.T) {
	router := newBackendTestRouter(t, &partialGatewayServer{lb: true})
	caps := getCapabilities(t, router)

	svc, found := caps["gateway-lb"]
	require.True(t, found, "gateway-lb is missing from the service registry")
	require.Equal(t, "service", svc.Kind)
	require.Truef(t, svc.Enabled, "gateway-lb listed not configured (%s)", svc.Reason)

	for _, tc := range gatewayLBProbes {
		if gatewayBackendOf(tc.path) != "gateway-lb" {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			op := gatewayLBOp(tc.method, tc.path)
			c, found := caps[op]
			require.Truef(t, found, "%s is missing from the capabilities", op)
			require.Equalf(t, "gateway-lb", c.Service, "%s is attributed to %q", op, c.Service)
		})
	}
}

// A missing backend's 503 sits inside the same tenant and scope guards as
// the route it replaces: an admin of another tenant, or a system admin
// without the route's scope, is refused 403, and only an authorized caller
// learns the backend is missing (#2703 Codex P1).
func TestGatewayBackends_MissingBackendKeepsTheAuthorizationChain(t *testing.T) {
	callers := []struct {
		name   string
		tenant string
		scopes []string
		want   int
	}{
		{"admin of another tenant", "tenant-a", allSDNScopes, http.StatusForbidden},
		{"system admin without sdn scopes", "system", []string{"compute:read"}, http.StatusForbidden},
		{"authorized system admin", "system", allSDNScopes, http.StatusServiceUnavailable},
	}
	for _, caller := range callers {
		router := newGatedTestRouter(t, &testHandlerRegistry{
			tokenHandler: &scopedSessionAuth{
				sessionAuth: sessionAuth{roles: []string{common.ROLE_ADMIN}, tenantID: caller.tenant},
				scopes:      caller.scopes,
			},
			tenantID:       "system",
			gatewayService: &partialGatewayServer{},
		})
		for _, tc := range gatewayLBProbes {
			t.Run(caller.name+"/"+tc.name, func(t *testing.T) {
				require.Equal(t, caller.want, probe(router, tc.method, tc.path))
			})
		}
	}
}
