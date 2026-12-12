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
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"

	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	iammw "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware/iam"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
)

// claimsValidator accepts any bearer token and projects the fixed claims, so
// a test drives the production PlatformTokenMiddleware and its session
// projection without signing tokens.
type claimsValidator struct {
	roles, scopes []string
}

func (v claimsValidator) Validate(context.Context, string, string, string, string) (*platformtoken.AuthorizedContext, error) {
	return &platformtoken.AuthorizedContext{
		Subject: "caller", TenantID: "system", Roles: v.roles, Scopes: v.scopes,
	}, nil
}

// newPlatformTokenLBMux mounts the load balancer routes as router.go does on
// the platform-token path: the middleware authenticates, the gated() role
// gate checks the projected IAMSession, then the router's own guards run.
// sessionAdmitted reports whether that session role gate let the caller by.
func newPlatformTokenLBMux(t *testing.T, claims claimsValidator, sessionAdmitted *bool) http.Handler {
	t.Helper()
	logger := logging.NewLogger(slog.LevelError, io.Discard)
	writer := response.NewResponseWriter(logger, nil)
	mw, err := iammw.NewPlatformTokenMiddleware(logger, writer, claims, iammw.PlatformTokenConfig{AllowBearer: true})
	if err != nil {
		t.Fatalf("NewPlatformTokenMiddleware: %v", err)
	}
	r := NewLBRouter(logger, newFakeSharedGateway(), writer)
	r.SetSystemTenantGuard(passGuard)
	r.SetScopeAuthorizer(mw)
	r.SetRoleAuthorizer(mw)
	mr := mux.NewRouter()
	r.RegisterRoutes(mr)
	sessionGate := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		session, ok := iammw.GetSessionFromContext(req.Context())
		if !ok || !session.HasAnyRole(common.ROLE_ADMIN) {
			*sessionAdmitted = false
			http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
			return
		}
		*sessionAdmitted = true
		mr.ServeHTTP(w, req)
	})
	return mw.Handler(sessionGate)
}

func serveBearer(h http.Handler, method, path string) int {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(method, path, strings.NewReader(addVIPBody))
	req.Header.Set(iammw.AuthorizationHeader, iammw.BearerPrefix+"t")
	h.ServeHTTP(rec, req)
	return rec.Code
}

// A token whose scopes include one named "admin" but whose roles claim does
// not is projected into a session that passes the gated() role check; the
// router's own admin check reads the roles claim and refuses it (#2703 Codex).
func TestLBRouter_RefusesAnAdminScopeWithoutTheAdminRole(t *testing.T) {
	claims := claimsValidator{scopes: []string{common.ROLE_ADMIN, "sdn:read", "sdn:write", "sdn:delete"}}
	for _, route := range lbRoutes {
		t.Run(route.method+" "+route.path, func(t *testing.T) {
			var admitted bool
			h := newPlatformTokenLBMux(t, claims, &admitted)
			if code := serveBearer(h, route.method, route.path); code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403", code)
			}
			if !admitted {
				t.Fatal("the session projection should carry the admin scope as a role; the test no longer pins the distinction")
			}
		})
	}
}

func TestLBRouter_AdmitsTheAdminRoleClaim(t *testing.T) {
	claims := claimsValidator{roles: []string{common.ROLE_ADMIN}, scopes: []string{"sdn:read", "sdn:write", "sdn:delete"}}
	for _, route := range lbRoutes {
		t.Run(route.method+" "+route.path, func(t *testing.T) {
			var admitted bool
			h := newPlatformTokenLBMux(t, claims, &admitted)
			code := serveBearer(h, route.method, route.path)
			if code == http.StatusForbidden || code == http.StatusUnauthorized {
				t.Fatalf("status = %d, want the route to be reached", code)
			}
		})
	}
}
