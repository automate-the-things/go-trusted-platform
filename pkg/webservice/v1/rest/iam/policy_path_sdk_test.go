package iam

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// TestDeletePolicyOverSDKREST_DotNameReachesNoOtherRoute deletes the policies
// ".", ".." and "a/.." through the SDK's REST transport against the real router. The
// router cleans such a path and redirects to the policy list or the tenant,
// which would answer the delete with success, so the SDK refuses the name and
// neither route is called.
func TestDeletePolicyOverSDKREST_DotNameReachesNoOtherRoute(t *testing.T) {
	t.Parallel()
	for _, name := range []string{".", "..", "a/.."} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var lists, tenants, deletes atomic.Int64
			iamClient := &mockIAMClient{
				listPoliciesFn: func(context.Context, string, int32, int32) (*ListPoliciesResponse, error) {
					lists.Add(1)
					return &ListPoliciesResponse{}, nil
				},
				getTenantFn: func(_ context.Context, tenantID string) (*TenantResponse, error) {
					tenants.Add(1)
					return &TenantResponse{ID: tenantID}, nil
				},
				deletePolicyFn: func(context.Context, string, string) error {
					deletes.Add(1)
					return nil
				},
			}
			conn := sdkRESTConnection(t, adminSessionIAMServer(t, iamClient, &mockPEPClient{}))

			_, err := platformv1.NewPlatformIAMServiceClient(conn).DeletePolicy(context.Background(),
				&platformv1.DeleteIAMPolicyRequest{TenantId: "tenant-a", PolicyName: name})

			assert.Equal(t, codes.InvalidArgument, status.Code(err), "err = %v", err)
			assert.Zero(t, lists.Load(), "the policy list was requested")
			assert.Zero(t, tenants.Load(), "the tenant was requested")
			assert.Zero(t, deletes.Load(), "a policy was deleted")
		})
	}
}
