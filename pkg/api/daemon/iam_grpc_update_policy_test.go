package daemon

import (
	"context"
	"log/slog"
	"testing"

	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/stretchr/testify/assert"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/auth"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// updatingPolicyClient records the Policy().Update request it is given.
type updatingPolicyClient struct {
	sdkiam.PolicyClient
	got *sdkiam.UpdatePolicyRequest
}

func (c *updatingPolicyClient) Update(_ context.Context, tenantID, name string, req *sdkiam.UpdatePolicyRequest) (*sdkiam.Policy, error) {
	c.got = req
	return &sdkiam.Policy{TenantID: tenantID, Name: name}, nil
}

// TestIAMGRPCUpdatePolicy_DocumentIsUnimplemented: the IAM SDK's update has no
// document, so a request that carries one is refused as it is over REST,
// never answered as a success that dropped it (#3538).
func TestIAMGRPCUpdatePolicy_DocumentIsUnimplemented(t *testing.T) {
	ctx := context.WithValue(context.Background(), ContextKeyIdentity, &auth.Identity{TenantID: "acme"})
	policy := &updatingPolicyClient{}
	svc := NewIAMGRPCService(slog.Default(), policyOnlyIAMClient{policy: policy}, nil)

	_, err := svc.UpdatePolicy(ctx, &platformv1.UpdateIAMPolicyRequest{
		TenantId: "acme", PolicyName: "p1", SpecYaml: []byte("rules: []"),
	})
	assert.Equal(t, codes.Unimplemented, status.Code(err), "update: %v", err)
	assert.Nil(t, policy.got, "nothing of the refused update is applied")
}
