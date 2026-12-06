// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.

package ceremony

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"

	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	iammw "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware/iam"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
)

const testSystemTenant = "system"

// allowTenant stands in for the system-tenant guard in the tests that
// measure the handlers or the scopes, not the tenant.
func allowTenant(next http.Handler) http.Handler { return next }

// systemTenantGuard is the real session guard's RequireTenant(system).
func systemTenantGuard() func(http.Handler) http.Handler {
	guard, err := iammw.NewSessionGuard(newTestLogger(), response.NewResponseWriter(newTestLogger(), nil))
	if err != nil {
		panic(err)
	}
	return guard.RequireTenant(testSystemTenant)
}

func adminSession(tenant string) iammw.IAMSession {
	return iammw.NewIAMSession(&iamsdk.User{ID: "u-" + tenant, TenantID: tenant, Roles: []string{"admin"}})
}

// injectSession publishes session on every request, standing in for the
// authentication middleware that verifies a token.
func injectSession(session iammw.IAMSession) mux.MiddlewareFunc {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(iammw.SetSessionInContext(r.Context(), session)))
		})
	}
}

// mountGuarded mounts the ceremony routes behind every ceremony scope and
// the real system-tenant guard, or no tenant guard when guarded is false.
func mountGuarded(server *recordingServer, session iammw.IAMSession, guarded bool) *mux.Router {
	ceremonyRouter := newTestRouter(server)
	ceremonyRouter.SetScopeAuthorizer(everyScope{})
	if guarded {
		ceremonyRouter.SetSystemTenantGuard(systemTenantGuard())
	}
	router := mux.NewRouter()
	router.Use(injectSession(session))
	ceremonyRouter.RegisterRoutes(router.PathPrefix("/api/v1").Subrouter())
	return router
}

// TestCeremonyRouterRefusesANonSystemTenantAdmin is the #2158 round 32a
// finding: the ceremony initialises the one platform CA, so an admin of
// another tenant holding every ceremony scope is refused 403 on every route
// before the service is called, and a system admin is served.
func TestCeremonyRouterRefusesANonSystemTenantAdmin(t *testing.T) {
	for _, probe := range ceremonyProbes {
		server := &recordingServer{}
		rec := serve(mountGuarded(server, adminSession("acme"), true), probe.verb, probe.path, probe.body)
		if rec.Code != http.StatusForbidden || server.last != nil {
			t.Errorf("%s as an acme admin: code = %d, service called = %v; want 403 and no call",
				probe.name, rec.Code, server.last != nil)
		}

		server = &recordingServer{}
		rec = serve(mountGuarded(server, adminSession(testSystemTenant), true), probe.verb, probe.path, probe.body)
		if rec.Code != http.StatusOK || server.last == nil {
			t.Errorf("%s as a system admin: code = %d, service called = %v; want 200 and a call",
				probe.name, rec.Code, server.last != nil)
		}
	}
}

// TestCeremonyRouterRefusesEveryRouteWithoutASystemTenantGuard: mounted
// without the tenant guard the router fails closed, as it does without a
// scope authorizer.
func TestCeremonyRouterRefusesEveryRouteWithoutASystemTenantGuard(t *testing.T) {
	for _, probe := range ceremonyProbes {
		server := &recordingServer{}
		rec := serve(mountGuarded(server, adminSession(testSystemTenant), false), probe.verb, probe.path, probe.body)
		if rec.Code != http.StatusForbidden || server.last != nil {
			t.Errorf("%s without a tenant guard: code = %d, service called = %v; want 403 and no call",
				probe.name, rec.Code, server.last != nil)
		}
	}
}

// TestCeremonyRouterKeepsAMalformedPinOutOfTheAnswer is the #2158 round 32a
// secrets finding: protojson quotes the offending value in its type error,
// so a numeric so_pin or user_pin must reach neither the 400 body nor the
// log; the answer names the field only.
func TestCeremonyRouterKeepsAMalformedPinOutOfTheAnswer(t *testing.T) {
	const pin = "987654321"
	cases := []struct {
		name, path, body, field string
	}{
		{"init so_pin", "/api/v1/ceremony/init", `{"soPin":` + pin + `,"userPin":"5678"}`, "soPin"},
		{"init user_pin", "/api/v1/ceremony/init", `{"soPin":"1234","user_pin":` + pin + `}`, "userPin"},
		{"sign csr so_pin", "/api/v1/ceremony/sign-csr", `{"username":"alice","so_pin":` + pin + `}`, "soPin"},
	}
	for _, tc := range cases {
		var buf bytes.Buffer
		logger := logging.NewLogger(slog.LevelDebug, &buf)
		server := &recordingServer{}
		r := NewRouter(logger, server, response.NewResponseWriter(logger, nil))
		r.SetScopeAuthorizer(everyScope{})
		r.SetSystemTenantGuard(allowTenant)
		rec := serve(mount(r), http.MethodPost, tc.path, tc.body)
		if rec.Code != http.StatusBadRequest || server.last != nil {
			t.Errorf("%s: code = %d, service called = %v; want 400 and no call", tc.name, rec.Code, server.last != nil)
		}
		if strings.Contains(rec.Body.String(), pin) {
			t.Errorf("%s: the 400 body carries the PIN: %s", tc.name, rec.Body)
		}
		if strings.Contains(buf.String(), pin) {
			t.Errorf("%s: the log carries the PIN:\n%s", tc.name, buf.String())
		}
		if !strings.Contains(rec.Body.String(), tc.field) {
			t.Errorf("%s: the 400 body %s does not name the field %s", tc.name, rec.Body, tc.field)
		}
	}
}

// TestCeremonyRouterRefusesAnOversizedBody: the body is read under the
// platform-config handler's 1 MiB limit, so a larger one is refused 400
// before the service is called.
func TestCeremonyRouterRefusesAnOversizedBody(t *testing.T) {
	server := &recordingServer{}
	body := `{"username":"alice","csrPem":"` + strings.Repeat("A", maxCeremonyBody) + `"}`
	rec := httptest.NewRecorder()
	mountRouter(server).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/ceremony/sign-csr", strings.NewReader(body)))
	if rec.Code != http.StatusBadRequest || server.last != nil {
		t.Errorf("oversized body: code = %d, service called = %v; want 400 and no call", rec.Code, server.last != nil)
	}
}

// TestCeremonyRouterRefusesAnUndefinedRole pins that a supplied role which
// names no defined CeremonyOfficerRole, by name or by number, is a 400
// before SignCSR runs: the decoder must not drop it to UNSPECIFIED.
func TestCeremonyRouterRefusesAnUndefinedRole(t *testing.T) {
	for name, role := range map[string]string{
		"short name": `"ROOT"`,
		"full name":  `"CEREMONY_OFFICER_ROLE_ROOT"`,
		"number":     `99`,
		"neg number": `-1`,
		"lower name": `"bogus"`,
	} {
		server := &recordingServer{}
		body := `{"username":"alice","soPin":"1234","csrPem":"CSR","role":` + role + `}`
		rec := httptest.NewRecorder()
		mountRouter(server).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/ceremony/sign-csr", strings.NewReader(body)))
		if rec.Code != http.StatusBadRequest || server.last != nil {
			t.Errorf("%s role %s: code = %d, service called = %v; want 400 and no call",
				name, role, rec.Code, server.last != nil)
		}
	}
	// A defined short name still reaches the service.
	server := &recordingServer{}
	rec := httptest.NewRecorder()
	mountRouter(server).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/ceremony/sign-csr",
		strings.NewReader(`{"username":"alice","soPin":"1234","csrPem":"CSR","role":"admin"}`)))
	if server.last == nil {
		t.Fatalf("defined role: code = %d, service not called", rec.Code)
	}
}
