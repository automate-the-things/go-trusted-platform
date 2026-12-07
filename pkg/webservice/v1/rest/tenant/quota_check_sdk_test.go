package tenant

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// #2067: the JavaScript SDK's TenantService.checkQuota sends POST
// /api/v1/tenants/{id}/quota-check with {resource, amount} and reads the
// decision from `available`. pkg/api/rest's
// TestHandleCheckQuota_SDKRequestAvailable sends the same request to the
// daemon REST listener.
const sdkQuotaCheckBody = `{"resource":"vms","amount":1}`

type quotaAnswerServer struct {
	fakeTenantServer
	available bool
}

func (s *quotaAnswerServer) CheckQuota(_ context.Context, r *platformv1.CheckQuotaRequest) (*platformv1.CheckQuotaResponse, error) {
	return &platformv1.CheckQuotaResponse{
		TenantId:  r.GetTenantId(),
		Resource:  r.GetResource(),
		Amount:    r.GetAmount(),
		Available: s.available,
	}, nil
}

func TestCheckQuota_SDKRequestReadsAvailable(t *testing.T) {
	for _, want := range []bool{true, false} {
		router := newRouterWithServer(t, &quotaAnswerServer{available: want})
		rec := serve(router, http.MethodPost, "/api/v1/tenants/t1/quota-check", sdkQuotaCheckBody)
		if rec.Code != http.StatusOK {
			t.Fatalf("SDK quota-check status = %d, want %d (body %s)", rec.Code, http.StatusOK, rec.Body.String())
		}
		// The SDK's ApiClient unwraps the {success, payload} envelope.
		var envelope struct {
			Payload struct {
				TenantID  string `json:"tenantId"`
				Available *bool  `json:"available"`
			} `json:"payload"`
		}
		err := json.Unmarshal(rec.Body.Bytes(), &envelope)
		resp := envelope.Payload
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		if resp.TenantID != "t1" {
			t.Fatalf("tenantId = %q, want t1 (body %s)", resp.TenantID, rec.Body.String())
		}
		if resp.Available == nil || *resp.Available != want {
			t.Fatalf("available = %v, want %v (body %s)", resp.Available, want, rec.Body.String())
		}
	}
}
