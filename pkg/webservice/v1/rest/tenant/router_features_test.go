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

package tenant_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	quicbaasiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/daemon"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	platformtenant "github.com/jeremyhahn/go-trusted-platform/pkg/tenant"
	iammw "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware/iam"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/tenant"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// The tenant service the daemon serves tells which features it has.
var _ tenant.FeatureReporter = (*daemon.TenantGRPCServer)(nil)

// tenants stands in for the identity service: it knows every tenant.
type tenants struct{ quicbaasiam.TenantClient }

func (tenants) Get(_ context.Context, id string) (*quicbaasiam.Tenant, error) {
	return &quicbaasiam.Tenant{ID: id}, nil
}

type roles struct{ platformtenant.RoleReconciler }

type barrierClient struct {
	platformtenant.TenantBarrierClient
}
type keyClient struct{ platformtenant.TenantDEKClient }

func newManager(t *testing.T, barrier platformtenant.TenantBarrierClient, key platformtenant.TenantDEKClient) *platformtenant.Manager {
	t.Helper()
	cfg := platformtenant.DefaultConfig()
	cfg.EnableDEKIsolation = key != nil
	m, err := platformtenant.NewManager(&platformtenant.ManagerConfig{
		IAMTenantClient:     tenants{},
		IAMRoleClient:       roles{},
		TenantBarrierClient: barrier,
		DEKClient:           key,
		Config:              cfg,
		Logger:              slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	require.NoError(t, err)
	return m
}

func mount(t *testing.T, server platformv1.TenantServiceServer) (*tenant.TenantRouter, *mux.Router) {
	t.Helper()
	pass := func(next http.Handler) http.Handler { return next }
	logger := logging.NewLogger(slog.LevelError, io.Discard)
	r, err := tenant.NewTenantRouter(logger, server, response.NewResponseWriter(logger, nil), tenant.Authorization{
		RequireOwnTenantOrSystem:     pass,
		RequireSystemTenant:          pass,
		RequireOwnTenantNameOrSystem: pass,
	})
	require.NoError(t, err)
	parent := mux.NewRouter()
	r.RegisterRoutes(parent.PathPrefix("/api/v1").Subrouter())
	return r, parent
}

// configured returns the answer of each feature.
func configured(r *tenant.TenantRouter) map[string]bool {
	got := map[string]bool{}
	for _, f := range r.Features() {
		got[f.Name] = f.Configured()
	}
	return got
}

func TestTenantRouter_FeaturesHoldTheirRoutes(t *testing.T) {
	r, _ := mount(t, daemon.NewTenantGRPCServer())
	got := map[string][]string{}
	for _, f := range r.Features() {
		for _, route := range f.Routes {
			path, err := route.GetPathTemplate()
			require.NoError(t, err)
			methods, err := route.GetMethods()
			require.NoError(t, err)
			got[f.Name] = append(got[f.Name], strings.Join(methods, ",")+" "+path)
		}
	}
	assert.Equal(t, map[string][]string{
		"tenant-key": {
			"POST /api/v1/tenants/{id}/dek/rotate",
			"GET /api/v1/tenants/{id}/dek",
		},
		"tenant-barrier": {
			"POST /api/v1/tenants/{id}/barrier/init",
			"POST /api/v1/tenants/{id}/barrier/unseal",
			"POST /api/v1/tenants/{id}/barrier/seal",
			"GET /api/v1/tenants/{id}/barrier",
		},
	}, got)
}

func TestTenantRouter_FeaturesFollowTheManager(t *testing.T) {
	server := daemon.NewTenantGRPCServer()
	r, _ := mount(t, server)
	assert.Equal(t, map[string]bool{"tenant-barrier": false, "tenant-key": false}, configured(r), "no manager")

	server.SetManager(newManager(t, barrierClient{}, nil))
	assert.Equal(t, map[string]bool{"tenant-barrier": true, "tenant-key": false}, configured(r), "barrier only")

	server.SetManager(newManager(t, nil, keyClient{}))
	assert.Equal(t, map[string]bool{"tenant-barrier": false, "tenant-key": true}, configured(r), "key only")

	r, _ = mount(t, platformv1.UnimplementedTenantServiceServer{})
	assert.Equal(t, map[string]bool{"tenant-barrier": false, "tenant-key": false}, configured(r), "a service that cannot tell")
}

// A route reported as not configured stays mounted and answers with the
// typed refusal of the tenant manager.
func TestTenantRouter_NotConfiguredRoutesKeepTheirRefusal(t *testing.T) {
	r, router := mount(t, daemon.NewTenantGRPCServer(
		daemon.WithTenantManager(newManager(t, nil, nil)),
		daemon.WithTenantLogger(slog.New(slog.NewTextHandler(io.Discard, nil)))))
	require.Equal(t, map[string]bool{"tenant-barrier": false, "tenant-key": false}, configured(r))

	noBarrier := platformtenant.ErrInvalidRequest{Reason: "tenant barrier client is not configured"}
	noKey := platformtenant.ErrInvalidRequest{Reason: "DEK isolation is not enabled"}
	for _, tc := range []struct {
		method, path, body string
		status             int
		refusal            error
	}{
		{http.MethodPost, "/barrier/init", `{}`, http.StatusBadRequest, noBarrier},
		{http.MethodPost, "/barrier/unseal", `{"key":"AAAA"}`, http.StatusBadRequest, noBarrier},
		{http.MethodPost, "/barrier/seal", ``, http.StatusInternalServerError,
			platformtenant.ErrBarrierNotSupported{Operation: "SealTenantBarrier"}},
		{http.MethodGet, "/barrier", ``, http.StatusInternalServerError,
			platformtenant.ErrBarrierNotSupported{Operation: "TenantBarrierStatus"}},
		{http.MethodPost, "/dek/rotate", ``, http.StatusBadRequest, noKey},
		{http.MethodGet, "/dek", ``, http.StatusBadRequest, noKey},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, "/api/v1/tenants/tenant-a"+tc.path, strings.NewReader(tc.body))
			session := iammw.NewIAMSession(&quicbaasiam.User{ID: "1", TenantID: "tenant-a"})
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req.WithContext(iammw.SetSessionInContext(req.Context(), session)))
			assert.Equal(t, tc.status, rec.Code, rec.Body.String())
			assert.Contains(t, rec.Body.String(), tc.refusal.Error())
		})
	}
}
