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
