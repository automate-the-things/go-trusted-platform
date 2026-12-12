// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"

	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	sdkrest "github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/rest"
)

// kmsDaemonSDKClient serves the daemon's KMS routes and returns an SDK
// REST client connected to them.
// kmsSystemTenant is the system tenant the KMS test handlers are built
// with; only it may change a key's status.
const kmsSystemTenant = "tenant-system"

func kmsDaemonSDKClient(t *testing.T, svc *mockKMSService) platformv1.KeyManagementServiceClient {
	t.Helper()
	router := mux.NewRouter()
	router.HandleFunc("/health/live", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	// The daemon listener verifies the client certificate; the guard grants
	// that verified system-tenant caller the KMS write scope the status
	// route needs.
	guard := NewScopeGuard(nil, grantingPeers{scopes: []string{kmsScopeRead, kmsScopeWrite}, tenant: kmsSystemTenant}, nil)
	NewKMSHandlers(svc, slog.Default()).WithScopeGuard(guard).WithSystemTenant(kmsSystemTenant).RegisterRoutes(router)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.TLS.VerifiedChains = [][]*x509.Certificate{{{Subject: pkix.Name{CommonName: "operator"}}}}
		router.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	trustServer := platform.WithTLSConfig(server.Client().Transport.(*http.Transport).TLSClientConfig.Clone())
	adapter, err := sdkrest.Connect(context.Background(), platform.NewOptions(platform.WithRESTAddr(server.URL), trustServer))
	require.NoError(t, err)
	t.Cleanup(func() { _ = adapter.Close() })
	return platformv1.NewKeyManagementServiceClient(adapter.Connection())
}

// The SDK REST client's ImportKey and GetKeyVersions codecs speak the
// webservice's wire (algorithm and usage names, RFC 3339 times); the daemon's
// routes take the platform.v1 numbers, so the SDK round trip of those two is
// proven against the webservice (pkg/webservice/v1/rest/kms) and this file
// keeps the daemon's scope and tenant gates on them.

// TestKMSUpdateKeyStatus_SDKRoundTripAgainstDaemon: the SDK's claimed
// The daemon serves no PUT /api/v1/kms/keys/{id}/status: that route is
// outside #1958 (Codex on #1965) and goes to its own review. A system
// caller holding kms:write reaches no UpdateKeyStatus through REST.
func TestKMSUpdateKeyStatus_DaemonServesNoStatusRoute(t *testing.T) {
	const systemTenant = "tenant-system"
	guard := NewScopeGuard(tenantTokens{
		tenants: map[string]string{"sys": systemTenant},
		scopes:  []string{kmsScopeWrite},
	}, nil, nil)
	svc := &statusCountingKMS{mockKMSService: newMockKMSService()}
	router := mux.NewRouter()
	NewKMSHandlers(svc, slog.Default()).WithScopeGuard(guard).WithSystemTenant(systemTenant).RegisterRoutes(router)
	req := httptest.NewRequest(http.MethodPut, "/api/v1/kms/keys/kek/status", strings.NewReader(`{"status":"DISABLED"}`))
	req.Header.Set("Authorization", "Bearer sys")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	require.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	require.Zero(t, svc.calls)
}

// statusCountingKMS counts the UpdateKeyStatus calls that reach the service.
type statusCountingKMS struct {
	*mockKMSService
	calls int
}

func (s *statusCountingKMS) UpdateKeyStatus(ctx context.Context, req *KMSUpdateKeyStatusServiceRequest) (*KMSUpdateKeyStatusServiceResponse, error) {
	s.calls++
	return s.mockKMSService.UpdateKeyStatus(ctx, req)
}

// tenantTokens authorizes each token as a caller of one tenant holding
// scopes.
type tenantTokens struct {
	tenants map[string]string
	scopes  []string
}

func (a tenantTokens) AuthorizeToken(_ context.Context, token, _, _, _, _ string) (*platformtoken.AuthorizedContext, error) {
	tenantID, ok := a.tenants[token]
	if !ok {
		return nil, errors.New("token invalid")
	}
	return &platformtoken.AuthorizedContext{Subject: token, TenantID: tenantID, Scopes: a.scopes}, nil
}

// TestKMSImportAndVersions_RefuseTenantCallers: key import and key versions
// act through the daemon's shared KMS client with only a key ID, which no
// key tenant bounds, so (docs/SPEC.md tenant isolation) they serve the
// system tenant alone; a tenant holding kms:read and kms:write gets 403 on
// its own key and on another tenant's, before the KMS service is reached.
func TestKMSImportAndVersions_RefuseTenantCallers(t *testing.T) {
	const systemTenant, tenantA, tenantB = "tenant-system", "tenant-a", "tenant-b"
	guard := NewScopeGuard(tenantTokens{
		tenants: map[string]string{"sys": systemTenant, "a": tenantA, "b": tenantB},
		scopes:  []string{kmsScopeRead, kmsScopeWrite},
	}, nil, nil)
	importBody := `{"name":"kek","key_spec":{"algorithm":"AES-256-GCM"},"key_material":"bWF0ZXJpYWw="}`

	for _, tc := range []struct {
		name, method, path, body, token string
		want                            int
	}{
		{"tenant A imports", http.MethodPost, "/api/v1/kms/keys/import", importBody, "a", http.StatusForbidden},
		{"tenant B imports", http.MethodPost, "/api/v1/kms/keys/import", importBody, "b", http.StatusForbidden},
		{"system tenant imports", http.MethodPost, "/api/v1/kms/keys/import", importBody, "sys", http.StatusCreated},
		{"tenant A reads its key's versions", http.MethodGet, "/api/v1/kms/keys/key-a/versions", "", "a", http.StatusForbidden},
		{"tenant A reads tenant B's key's versions", http.MethodGet, "/api/v1/kms/keys/key-b/versions", "", "a", http.StatusForbidden},
		{"system tenant reads versions", http.MethodGet, "/api/v1/kms/keys/key-b/versions", "", "sys", http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := newMockKMSService()
			router := mux.NewRouter()
			NewKMSHandlers(svc, slog.Default()).WithScopeGuard(guard).WithSystemTenant(systemTenant).RegisterRoutes(router)
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			req.Header.Set("Authorization", "Bearer "+tc.token)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			require.Equal(t, tc.want, rec.Code, rec.Body.String())
			if tc.want == http.StatusForbidden {
				require.Nil(t, svc.lastImportKeyReq, "a refused import must not reach the KMS service")
			}
		})
	}
}

// TestKMSImportAndVersions_NeedScopes: POST /keys/import needs kms:write and
// GET /keys/{id}/versions needs kms:read, as the status route does; a token
// without the scope gets 403 before the KMS service is reached.
func TestKMSImportAndVersions_NeedScopes(t *testing.T) {
	const noneToken, readToken, writeToken = "none", "kms-read", "kms-write"
	guard := NewScopeGuard(&scopedAuthorizer{scopes: map[string][]string{
		noneToken:  {"ca:read"},
		readToken:  {kmsScopeRead},
		writeToken: {kmsScopeWrite},
	}, tenant: kmsSystemTenant}, nil, nil)
	importBody := `{"name":"kek","key_spec":{"algorithm":"AES_256"},"key_material":"bWF0ZXJpYWw="}`

	for _, tc := range []struct {
		name, method, path, body, token string
		refused                         bool
	}{
		{"import without kms:write", http.MethodPost, "/api/v1/kms/keys/import", importBody, readToken, true},
		{"import with kms:write", http.MethodPost, "/api/v1/kms/keys/import", importBody, writeToken, false},
		{"versions without kms:read", http.MethodGet, "/api/v1/kms/keys/kek/versions", "", noneToken, true},
		{"versions with kms:read", http.MethodGet, "/api/v1/kms/keys/kek/versions", "", readToken, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			router := mux.NewRouter()
			NewKMSHandlers(newMockKMSService(), slog.Default()).WithScopeGuard(guard).WithSystemTenant(kmsSystemTenant).RegisterRoutes(router)
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			req.Header.Set("Authorization", "Bearer "+tc.token)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if tc.refused {
				require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
				return
			}
			require.NotEqual(t, http.StatusForbidden, rec.Code, rec.Body.String())
			require.NotEqual(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
		})
	}
}

// TestKMSBackendStatus_SDKRoundTripAgainstDaemon: the SDK's claimed
// /api/v1/kms/backend/status is served by the daemon.
func TestKMSBackendStatus_SDKRoundTripAgainstDaemon(t *testing.T) {
	svc := newMockKMSService()
	svc.backendStatusResp = &KMSBackendStatusServiceResponse{BackendType: "tpm2", Status: "healthy", Device: "tpm0"}
	client := kmsDaemonSDKClient(t, svc)

	resp, err := client.BackendStatus(context.Background(), &platformv1.BackendStatusRequest{})
	require.NoError(t, err)
	require.Equal(t, "tpm2", resp.GetBackendType())
	require.Equal(t, "healthy", resp.GetBackendStatus())
	require.Equal(t, "tpm0", resp.GetDevice())
}

// TestKMSStatusAliasesRequireKMSRead: both backend status aliases are refused
// to a caller without kms:read, and to every caller when no guard is wired,
// without asking the service.
func TestKMSStatusAliasesRequireKMSRead(t *testing.T) {
	const readToken, otherToken = "kms-read", "ca-read"
	guard := NewScopeGuard(&scopedAuthorizer{scopes: map[string][]string{
		readToken:  {kmsScopeRead},
		otherToken: {"ca:read"},
	}}, nil, nil)

	for _, path := range []string{"/api/v1/kms/status", "/api/v1/kms/backend/status"} {
		for _, tc := range []struct {
			name  string
			guard *ScopeGuard
			token string
			want  int
		}{
			{"no kms:read is refused", guard, otherToken, http.StatusForbidden},
			{"no guard is refused", nil, readToken, http.StatusForbidden},
			{"kms:read reaches the service", guard, readToken, http.StatusOK},
		} {
			t.Run(path+" "+tc.name, func(t *testing.T) {
				svc := newMockKMSService()
				router := mux.NewRouter()
				NewKMSHandlers(svc, slog.Default()).WithScopeGuard(tc.guard).WithSystemTenant(kmsSystemTenant).RegisterRoutes(router)
				req := httptest.NewRequest(http.MethodGet, path, nil)
				req.Header.Set("Authorization", "Bearer "+tc.token)
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, req)
				require.Equal(t, tc.want, rec.Code, rec.Body.String())
			})
		}
	}
}
