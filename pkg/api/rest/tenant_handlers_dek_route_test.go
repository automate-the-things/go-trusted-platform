package rest

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant"
	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	sdkrest "github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/rest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// dekSDKClient serves the daemon tenant router over TLS and returns a Go SDK
// tenant client that calls it with token over the REST transport.
func dekSDKClient(t *testing.T, mgr *mockTenantManager, token string) platformv1.TenantServiceClient {
	t.Helper()
	router := mux.NewRouter()
	router.HandleFunc("/health/live", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	newTestTenantHandlersWithMock(mgr).RegisterRoutes(router)
	server := httptest.NewTLSServer(router)
	t.Cleanup(server.Close)

	// The SDK refuses plaintext REST; trust the test server's certificate.
	trustServer := platform.WithTLSConfig(server.Client().Transport.(*http.Transport).TLSClientConfig.Clone())
	adapter, err := sdkrest.Connect(context.Background(), platform.NewOptions(
		platform.WithRESTAddr(server.URL), trustServer, platform.WithBearerToken(token)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = adapter.Close() })
	return platformv1.NewTenantServiceClient(adapter.Connection())
}

func dekRouteManager() *mockTenantManager {
	mgr := newMockTenantManager()
	mgr.tenants[tenantSystemID] = createTestTenantEntity(tenantSystemID, "system")
	mgr.tenants[tenantAID] = createTestTenantEntity(tenantAID, tenantAName)
	mgr.tenants[tenantBID] = createTestTenantEntity(tenantBID, tenantBName)
	return mgr
}

// TestTenantDEK_SDKDecodesDaemonResponse drives the Go SDK's
// GetTenantDEKStatus against the daemon REST router and checks every field
// reaches the caller through the SDK's own decoder.
func TestTenantDEK_SDKDecodesDaemonResponse(t *testing.T) {
	created := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	rotated := created.Add(48 * time.Hour)
	started := rotated.Add(time.Hour)
	eta := started.Add(30 * time.Minute)

	mgr := dekRouteManager()
	mgr.dekStatus = &tenant.DEKStatus{
		Path:           "/keys/" + tenantAID + "/dek",
		Algorithm:      "AES-256-GCM",
		Version:        4,
		Status:         "rotating",
		IsDefault:      true,
		CreatedAt:      created,
		RotatedAt:      rotated,
		UsageCount:     1000,
		BytesUsed:      2048,
		MaxUsageCount:  100000,
		MaxBytesUsed:   1 << 30,
		WarningPercent: 80,
		UsagePercent:   1.5,
		NeedsRotation:  true,
		ReencryptProgress: &tenant.ReencryptionProgress{
			InProgress:          true,
			TotalKeys:           10,
			ProcessedKeys:       4,
			FailedKeys:          1,
			StartedAt:           started,
			EstimatedCompletion: eta,
		},
	}
	client := dekSDKClient(t, mgr, tenantAToken)

	resp, err := client.GetTenantDEKStatus(context.Background(), &platformv1.GetTenantDEKStatusRequest{TenantId: tenantAID})
	require.NoError(t, err)
	want := &platformv1.TenantDEKStatus{
		TenantId:       tenantAID,
		Path:           "/keys/" + tenantAID + "/dek",
		Version:        4,
		Algorithm:      "AES-256-GCM",
		Status:         "rotating",
		IsDefault:      true,
		CreatedAt:      timestamppb.New(created),
		RotatedAt:      timestamppb.New(rotated),
		UsageCount:     1000,
		BytesUsed:      2048,
		MaxUsageCount:  100000,
		MaxBytesUsed:   1 << 30,
		WarningPercent: 80,
		UsagePercent:   1.5,
		NeedsRotation:  true,
		ReencryptProgress: &platformv1.DEKReencryptionProgress{
			InProgress:          true,
			TotalKeys:           10,
			ProcessedKeys:       4,
			FailedKeys:          1,
			StartedAt:           timestamppb.New(started),
			EstimatedCompletion: timestamppb.New(eta),
		},
	}
	require.NotNil(t, resp.GetDekStatus(), "the SDK decoded no dek_status")
	assert.True(t, proto.Equal(want, resp.GetDekStatus()), "dek_status = %v", resp.GetDekStatus())
}

// TestTenantDEK_SDKRefusedForAnotherTenant checks that the SDK call for
// another tenant's DEK is refused with PermissionDenied, not answered with
// an empty status.
func TestTenantDEK_SDKRefusedForAnotherTenant(t *testing.T) {
	client := dekSDKClient(t, dekRouteManager(), tenantAToken)

	_, err := client.GetTenantDEKStatus(context.Background(), &platformv1.GetTenantDEKStatusRequest{TenantId: tenantBID})
	require.Error(t, err)
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "err = %v", err)
}

// TestTenantRoutes_DEKStatusPaths checks that the daemon tenant router
// answers the SDK's GET /api/v1/tenants/{id}/dek with the protobuf-shaped
// {"dekStatus": {...}} body and keeps the flat body on the older
// /dek/status, both behind the same tenant guard.
func TestTenantRoutes_DEKStatusPaths(t *testing.T) {
	router := tenantAuthzRouter(t)
	flat := serveTenant(t, router, tenantAToken, http.MethodGet,
		fmt.Sprintf("/api/v1/tenants/%s/dek/status", tenantAID), nil)
	require.Equal(t, http.StatusOK, flat.Code, "dek/status: %s", flat.Body.String())
	var flatBody DEKStatusResponse
	require.NoError(t, json.Unmarshal(flat.Body.Bytes(), &flatBody))
	assert.Equal(t, tenantAID, flatBody.TenantID)
	assert.Equal(t, "AES-256-GCM", flatBody.Algorithm)

	nested := serveTenant(t, router, tenantAToken, http.MethodGet,
		fmt.Sprintf("/api/v1/tenants/%s/dek", tenantAID), nil)
	require.Equal(t, http.StatusOK, nested.Code, "dek: %s", nested.Body.String())
	var nestedBody map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(nested.Body.Bytes(), &nestedBody))
	assert.Contains(t, nestedBody, "dekStatus", "dek body: %s", nested.Body.String())
	assert.NotContains(t, nestedBody, "algorithm", "dek body is flat: %s", nested.Body.String())

	for _, path := range []string{"/api/v1/tenants/%s/dek", "/api/v1/tenants/%s/dek/status"} {
		other := serveTenant(t, router, tenantAToken, http.MethodGet, fmt.Sprintf(path, tenantBID), nil)
		assert.Equal(t, http.StatusForbidden, other.Code, "%s for another tenant: %s", path, other.Body.String())
	}
}
