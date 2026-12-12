package tenant

import (
	"context"
	"testing"

	"google.golang.org/grpc"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// initRecordingClient records InitTenantBarrier requests and accepts them,
// as the server does for main's v1 request.
type initRecordingClient struct {
	platformv1.TenantServiceClient
	reqs []*platformv1.InitTenantBarrierRequest
}

func (c *initRecordingClient) InitTenantBarrier(_ context.Context, req *platformv1.InitTenantBarrierRequest, _ ...grpc.CallOption) (*platformv1.InitTenantBarrierResponse, error) {
	c.reqs = append(c.reqs, req)
	return &platformv1.InitTenantBarrierResponse{}, nil
}

// TestInitTenantBarrier_SendsMainsRequest keeps the public Go contract at
// main's behaviour: InitTenantBarrier sends the tenant, threshold and shares,
// no passphrase, and the server accepts it.
func TestInitTenantBarrier_SendsMainsRequest(t *testing.T) {
	fake := &initRecordingClient{}
	if err := NewClientFromGRPC(fake).InitTenantBarrier(context.Background(), "t1", 0, 0); err != nil {
		t.Fatalf("InitTenantBarrier: %v", err)
	}
	if len(fake.reqs) != 1 {
		t.Fatalf("requests = %d, want 1", len(fake.reqs))
	}
	got := fake.reqs[0]
	if got.GetTenantId() != "t1" || got.GetThreshold() != 0 || got.GetShares() != 0 || got.GetPassphrase() != "" {
		t.Errorf("request = %v, want main's v1 request for t1", got)
	}
}
