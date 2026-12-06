package rest

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"

	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant"
)

// #2067: the JavaScript SDK's TenantService.checkQuota sends POST
// /api/v1/tenants/{id}/quota-check with {resource, amount} and reads the
// decision from `available` (sdk/javascript/src/services/tenant-service.ts).
// The daemon REST listener must answer that request as the webservice router
// does, and keep its own /check-quota route with its `allowed` field.
const sdkQuotaCheckBody = `{"resource":"vms","amount":1}`

// sdkCheckQuotaResponse is the JavaScript SDK's CheckQuotaResponse type.
type sdkCheckQuotaResponse struct {
	TenantID  string `json:"tenantId"`
	Resource  string `json:"resource"`
	Available *bool  `json:"available"`
	Message   string `json:"message"`
}

func serveSDKQuotaCheck(t *testing.T, mgr *mockTenantManager) *httptest.ResponseRecorder {
	t.Helper()
	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/tenants/tenant-123/quota-check", bytes.NewBufferString(sdkQuotaCheckBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tenantSystemToken)
	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)
	return rr
}

func TestHandleCheckQuota_SDKRequestAvailable(t *testing.T) {
	mgr := newMockTenantManager()
	mgr.addTenant(createTestTenantEntity("tenant-123", "test-tenant"))

	rr := serveSDKQuotaCheck(t, mgr)
	if rr.Code != http.StatusOK {
		t.Fatalf("SDK quota-check status = %d, want %d (body %s)", rr.Code, http.StatusOK, rr.Body.String())
	}
	var resp sdkCheckQuotaResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.Available == nil || !*resp.Available {
		t.Fatalf("available = %v, want true (body %s)", resp.Available, rr.Body.String())
	}
	if resp.TenantID != "tenant-123" || resp.Resource != "vms" {
		t.Fatalf("tenantId/resource = %q/%q, want tenant-123/vms", resp.TenantID, resp.Resource)
	}
}

func TestHandleCheckQuota_SDKRequestRefused(t *testing.T) {
	mgr := newMockTenantManager()
	mgr.addTenant(createTestTenantEntity("tenant-123", "test-tenant"))
	mgr.checkQuotaErr = tenant.ErrQuotaExceeded{Resource: "vms"}

	rr := serveSDKQuotaCheck(t, mgr)
	if rr.Code != http.StatusOK {
		t.Fatalf("SDK quota-check status = %d, want %d", rr.Code, http.StatusOK)
	}
	var resp sdkCheckQuotaResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.Available == nil || *resp.Available {
		t.Fatalf("available = %v, want false (body %s)", resp.Available, rr.Body.String())
	}
}

// The daemon's own route and response field stay as they were.
func TestHandleCheckQuota_DaemonRouteKeepsAllowed(t *testing.T) {
	mgr := newMockTenantManager()
	mgr.addTenant(createTestTenantEntity("tenant-123", "test-tenant"))
	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	rr := executeTenantRequest(router, http.MethodPost, "/api/v1/tenants/tenant-123/check-quota", CheckQuotaRequest{Resource: "vms", Amount: 1})
	if rr.Code != http.StatusOK {
		t.Fatalf("check-quota status = %d, want %d", rr.Code, http.StatusOK)
	}
	var resp CheckQuotaResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !resp.Allowed || resp.TenantID != "tenant-123" {
		t.Fatalf("check-quota response = %+v, want allowed for tenant-123", resp)
	}
}
