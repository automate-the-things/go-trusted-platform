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

package tenant

import (
	"context"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// noClassServer gives no isolation class: it refuses a creation that names one
// and records the name of every tenant it creates.
type noClassServer struct {
	platformv1.UnimplementedTenantServiceServer
	created []string
}

func (s *noClassServer) CreateTenant(_ context.Context, r *platformv1.CreateTenantRequest) (*platformv1.CreateTenantResponse, error) {
	if r.GetIsolationClass() != platformv1.TenantIsolationClass_TENANT_ISOLATION_CLASS_UNSPECIFIED {
		return nil, status.Error(codes.FailedPrecondition, "tenant isolation class not available")
	}
	s.created = append(s.created, r.GetName())
	return &platformv1.CreateTenantResponse{Tenant: &platformv1.Tenant{Id: "t1", Name: r.GetName()}}, nil
}

// TestCreateTenant_ClassNeverDropped checks through the router that a creation
// that names a class, known or not, is refused and creates no tenant.
func TestCreateTenant_ClassNeverDropped(t *testing.T) {
	tests := []struct {
		name, body string
		status     int
	}{
		{"dedicated-cluster", `{"name":"a","isolationClass":"dedicated-cluster"}`, http.StatusConflict},
		{"shared-network", `{"name":"a","isolation_class":"shared-network"}`, http.StatusConflict},
		{"enum name", `{"name":"a","isolationClass":"TENANT_ISOLATION_CLASS_DEDICATED_CLUSTER"}`, http.StatusConflict},
		{"key in another case", `{"name":"a","IsolationClass":"dedicated-cluster"}`, http.StatusConflict},
		{"unknown number", `{"name":"a","isolationClass":99}`, http.StatusConflict},
		{"unknown word", `{"name":"a","isolationClass":"shared"}`, http.StatusBadRequest},
		{"unknown word, proto key", `{"name":"a","isolation_class":"shared"}`, http.StatusBadRequest},
		{"not a word", `{"name":"a","isolationClass":["dedicated-cluster"]}`, http.StatusBadRequest},
		{"fraction", `{"name":"a","isolationClass":1.5}`, http.StatusBadRequest},
		{"class and then none", `{"name":"a","isolationClass":"dedicated-cluster","isolation_class":null}`, http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := &noClassServer{}
			rec := serve(newRouterWithServer(t, srv), http.MethodPost, "/api/v1/tenants", tt.body)
			assert.Equal(t, tt.status, rec.Code, rec.Body.String())
			assert.Empty(t, srv.created, "a tenant was created")
		})
	}
}

// TestCreateTenant_UnknownClassNamed checks that the refusal of an unknown word
// names it, and that the server is not asked.
func TestCreateTenant_UnknownClassNamed(t *testing.T) {
	srv := &fakeTenantServer{}
	rec := serve(newRouterWithServer(t, srv), http.MethodPost, "/api/v1/tenants", `{"name":"a","isolationClass":"shared"}`)
	require.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "invalid tenant isolation class")
	assert.Contains(t, rec.Body.String(), "shared")
	assert.Nil(t, srv.last)
}

// TestCreateTenant_ClassReachesServer checks the class the server is asked for,
// with the rest of the body kept.
func TestCreateTenant_ClassReachesServer(t *testing.T) {
	const (
		none      = platformv1.TenantIsolationClass_TENANT_ISOLATION_CLASS_UNSPECIFIED
		shared    = platformv1.TenantIsolationClass_TENANT_ISOLATION_CLASS_SHARED_NETWORK
		dedicated = platformv1.TenantIsolationClass_TENANT_ISOLATION_CLASS_DEDICATED_CLUSTER
	)
	tests := []struct {
		name, body string
		want       platformv1.TenantIsolationClass
	}{
		{"no class", `{"name":"a"}`, none},
		{"null", `{"name":"a","isolationClass":null}`, none},
		{"empty word", `{"name":"a","isolationClass":""}`, none},
		{"enum name of no class", `{"name":"a","isolationClass":"TENANT_ISOLATION_CLASS_UNSPECIFIED"}`, none},
		{"short word", `{"name":"a","isolationClass":"shared-network"}`, shared},
		{"short word, proto key", `{"name":"a","isolation_class":"dedicated-cluster"}`, dedicated},
		{"enum name", `{"name":"a","isolation_class":"TENANT_ISOLATION_CLASS_SHARED_NETWORK"}`, shared},
		{"number", `{"name":"a","isolationClass":2}`, dedicated},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := &fakeTenantServer{}
			rec := serve(newRouterWithServer(t, srv), http.MethodPost, "/api/v1/tenants", tt.body)
			require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
			req, ok := srv.last.(*platformv1.CreateTenantRequest)
			require.True(t, ok)
			assert.Equal(t, tt.want, req.GetIsolationClass())
			assert.Equal(t, "a", req.GetName())
		})
	}
}

// TestCreateTenant_BodyNotAnObject checks that a body that is not one JSON
// object is refused before the server is asked.
func TestCreateTenant_BodyNotAnObject(t *testing.T) {
	for _, body := range []string{`[]`, `null`, `{"name":`, `{"name":"a"`, `{"name" "a"}`, ` `} {
		t.Run(body, func(t *testing.T) {
			srv := &fakeTenantServer{}
			rec := serve(newRouterWithServer(t, srv), http.MethodPost, "/api/v1/tenants", body)
			assert.Equal(t, http.StatusBadRequest, rec.Code)
			assert.Nil(t, srv.last)
		})
	}
}
