// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.

package v1

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
)

// ceremonyRoute is one verb and path the ceremony router mounts.
type ceremonyRoute struct{ verb, path string }

var ceremonyRouteTable = []ceremonyRoute{
	{http.MethodPost, "/api/v1/ceremony/init"},
	{http.MethodGet, "/api/v1/ceremony/status"},
	{http.MethodPost, "/api/v1/ceremony/claim-cert/begin"},
	{http.MethodPost, "/api/v1/ceremony/claim-cert/complete"},
	{http.MethodPost, "/api/v1/ceremony/claim-share/begin"},
	{http.MethodPost, "/api/v1/ceremony/claim-share/complete"},
	{http.MethodPost, "/api/v1/ceremony/sign-csr"},
}

func ceremonyServing(t *testing.T, registry *testHandlerRegistry, route ceremonyRoute) int {
	t.Helper()
	rec := httptest.NewRecorder()
	newGatedTestRouter(t, registry).ServeHTTP(rec,
		httptest.NewRequest(route.verb, route.path, strings.NewReader(`{}`)))
	return rec.Code
}

func scopedAdmin(tenant string) *testHandlerRegistry {
	return &testHandlerRegistry{
		tokenHandler: &allScopesSessionAuth{sessionAuth{roles: []string{common.ROLE_ADMIN}, tenantID: tenant}},
	}
}

// TestCeremonyRoutes_RefuseANonSystemTenantAdmin is the #2158 round 32a
// tenant finding: an acme admin holding every ceremony scope is refused 403
// on each route, as on the proxy, BMC and gateway mounts; a system admin
// passes the guard.
func TestCeremonyRoutes_RefuseANonSystemTenantAdmin(t *testing.T) {
	for _, route := range ceremonyRouteTable {
		assert.Equal(t, http.StatusForbidden, ceremonyServing(t, scopedAdmin("acme"), route),
			"%s %s as an acme admin", route.verb, route.path)
		assert.NotEqual(t, http.StatusForbidden, ceremonyServing(t, scopedAdmin("system"), route),
			"%s %s as a system admin", route.verb, route.path)
	}
}

// The guard binds to the fixed system tenant, not to the daemon's configured
// tenant: on a daemon configured for tenant acme, an acme admin still gets 403
// and only a system-tenant admin is let through (#2042, Codex round 22 #1).
func TestCeremonyRoutes_RefuseTheConfiguredNonSystemTenant(t *testing.T) {
	acme := scopedAdmin("acme")
	acme.tenantID = "acme"
	status := ceremonyRoute{verb: http.MethodGet, path: "/api/v1/ceremony/status"}
	assert.Equal(t, http.StatusForbidden, ceremonyServing(t, acme, status),
		"GET /api/v1/ceremony/status as an admin of the configured tenant acme")
	system := scopedAdmin("system")
	system.tenantID = "acme"
	assert.NotEqual(t, http.StatusForbidden, ceremonyServing(t, system, status),
		"GET /api/v1/ceremony/status as a system admin on an acme-configured daemon")
}

// TestCeremonyRoutes_WithoutAServiceAnswer503: a daemon with no ceremony
// service answers 503 on every ceremony route, not 404 (#2158 round 32a).
func TestCeremonyRoutes_WithoutAServiceAnswer503(t *testing.T) {
	for _, route := range ceremonyRouteTable {
		registry := scopedAdmin("system")
		registry.withoutCeremony = true
		assert.Equal(t, http.StatusServiceUnavailable, ceremonyServing(t, registry, route),
			"%s %s without a ceremony service", route.verb, route.path)
	}
}

// TestCeremonyRoutes_EveryRefusalIsNoStore pins that the no-store header
// covers the whole ceremony prefix: the admin gate's 401 and 403 and the
// registry's 503 for a missing service answer before any leaf handler runs,
// and each must still carry Cache-Control: no-store.
func TestCeremonyRoutes_EveryRefusalIsNoStore(t *testing.T) {
	withoutService := scopedAdmin("system")
	withoutService.withoutCeremony = true
	cases := []struct {
		name     string
		registry *testHandlerRegistry
		want     int
	}{
		{"anonymous", &testHandlerRegistry{tokenHandler: &anonymousAuth{}}, http.StatusUnauthorized},
		{"non-admin", &testHandlerRegistry{
			tokenHandler: &sessionAuth{roles: []string{"user"}, tenantID: "system"},
		}, http.StatusForbidden},
		{"no service", withoutService, http.StatusServiceUnavailable},
	}
	for _, tc := range cases {
		for _, route := range ceremonyRouteTable {
			rec := httptest.NewRecorder()
			newGatedTestRouter(t, tc.registry).ServeHTTP(rec,
				httptest.NewRequest(route.verb, route.path, strings.NewReader(`{}`)))
			assert.Equal(t, tc.want, rec.Code, "%s: %s %s", tc.name, route.verb, route.path)
			assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"),
				"%s: %s %s", tc.name, route.verb, route.path)
		}
	}
}

func ceremonyOps() []string {
	ops := make([]string, 0, len(ceremonyRouteTable))
	for _, route := range ceremonyRouteTable {
		ops = append(ops, route.verb+" "+route.path)
	}
	return ops
}

// TestCapabilities_CeremonyRoutesWithoutAScopeAuthorizerAreNotConfigured:
// with role-only auth every ceremony route answers 403, so the capabilities
// listing reports each one not configured, as for the proxy routes.
func TestCapabilities_CeremonyRoutesWithoutAScopeAuthorizerAreNotConfigured(t *testing.T) {
	router := newGatedTestRouter(t, &testHandlerRegistry{
		tokenHandler: &sessionAuth{roles: []string{common.ROLE_ADMIN}, tenantID: "system"},
	})
	caps := getCapabilities(t, router)
	for _, op := range ceremonyOps() {
		c, found := caps[op]
		require.Truef(t, found, "%s is missing from the capabilities", op)
		require.Falsef(t, c.Enabled, "%s is listed enabled although every caller gets 403", op)
		require.Equalf(t, CapabilityReasonNotConfigured+"platform-token", c.Reason, "%s reason", op)
	}
}

// TestCapabilities_CeremonyClaimShareIsGatedOff: the console route passes
// no TLS identity to the share claim, so the two claim-share routes are
// listed not configured even under a scope authorizer, and the other
// ceremony routes are enabled.
func TestCapabilities_CeremonyClaimShareIsGatedOff(t *testing.T) {
	caps := getCapabilities(t, newGatedTestRouter(t, scopedAdmin("system")))
	for _, op := range ceremonyOps() {
		c, found := caps[op]
		require.Truef(t, found, "%s is missing from the capabilities", op)
		if strings.Contains(op, "/claim-share/") {
			require.Falsef(t, c.Enabled, "%s must be gated off", op)
			require.Equalf(t, CapabilityReasonNotConfigured+ceremonyTLSIdentity, c.Reason, "%s reason", op)
			continue
		}
		require.Truef(t, c.Enabled, "%s must be enabled under a scope authorizer (reason %q)", op, c.Reason)
	}
}
