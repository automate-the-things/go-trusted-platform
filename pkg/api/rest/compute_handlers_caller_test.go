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

package rest

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"

	grpcapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/grpc"
)

// tenantTokens admits each token with every scope in the tenant listed for it.
type tenantTokens map[string]string

func (a tenantTokens) AuthorizeToken(_ context.Context, token, _, _, _, _ string) (*platformtoken.AuthorizedContext, error) {
	tenant, ok := a[token]
	if !ok {
		return nil, ErrRouteUnauthenticated{Reason: "unknown token"}
	}
	return &platformtoken.AuthorizedContext{Subject: token, TenantID: tenant, Scopes: []string{"*:*"}}, nil
}

// clientCertOf is a client certificate of the tenant.
func clientCertOf(tenant string) *x509.Certificate {
	return &x509.Certificate{Subject: pkix.Name{CommonName: "operator", OrganizationalUnit: []string{tenant}}}
}

// TestComputeRoutesBindTheVerifiedCaller: every compute route hands its RPC the
// caller the guard authenticated, and a request without one reaches no RPC.
func TestComputeRoutesBindTheVerifiedCaller(t *testing.T) {
	guard := NewScopeGuard(tenantTokens{"token-a": "tenant-a", "token-b": "tenant-b"}, grantingPeers{scopes: []string{"*:*"}}, nil)
	withCert := func(tenant string) func(*http.Request) {
		return func(req *http.Request) {
			req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{clientCertOf(tenant)}}}
		}
	}
	withToken := func(token string) func(*http.Request) {
		return func(req *http.Request) { req.Header.Set("Authorization", "Bearer "+token) }
	}
	callers := []struct {
		name   string
		attach func(*http.Request)
		want   string // the tenant bound to the RPC; empty when refused
	}{
		{"client certificate", withCert("tenant-a"), "tenant-a"},
		{"client certificate of another tenant", withCert("tenant-b"), "tenant-b"},
		{"bearer token", withToken("token-a"), "tenant-a"},
		{"bearer token of another tenant", withToken("token-b"), "tenant-b"},
		{"no credential", func(*http.Request) {}, ""},
		{"certificate without a verified chain", func(req *http.Request) {
			req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{clientCertOf("tenant-a")}}
		}, ""},
	}

	for _, route := range computeRouteCases() {
		for _, caller := range callers {
			t.Run(route.route+" "+caller.name, func(t *testing.T) {
				compute := &fakeComputeService{resp: route.resp}
				router := mux.NewRouter()
				NewComputeHandlers(compute, guard, nil).RegisterRoutes(router)
				req := httptest.NewRequest(route.method, route.target, strings.NewReader(route.body))
				// What a request says about a tenant is not the caller's identity.
				req.Header.Set("X-Tenant-ID", "tenant-c")
				caller.attach(req)
				rec := httptest.NewRecorder()

				router.ServeHTTP(rec, req)

				if caller.want == "" {
					assert.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
					assert.Nil(t, compute.req, "a refused request must not reach the compute service")
					return
				}
				require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
				bound, ok := grpcapi.AuthorizedContextFromContext(compute.ctx)
				require.True(t, ok, "the RPC context must carry the caller")
				assert.Equal(t, caller.want, bound.TenantID)
			})
		}
	}
}
