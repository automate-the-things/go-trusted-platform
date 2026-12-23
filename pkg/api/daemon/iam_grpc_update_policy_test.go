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

package daemon

import (
	"context"
	"log/slog"
	"testing"

	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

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

// TestIAMGRPCUpdatePolicy_SendsOnlySetFields: an explicit zero or empty value
// reaches the IAM SDK, and an omitted field is left out so the stored value
// stays (#3538).
func TestIAMGRPCUpdatePolicy_SendsOnlySetFields(t *testing.T) {
	ctx := context.WithValue(context.Background(), ContextKeyIdentity, &auth.Identity{TenantID: "acme"})
	empty, zero := "", 0
	cases := map[string]struct {
		req      *platformv1.UpdateIAMPolicyRequest
		wantDesc *string
		wantPrio *int
	}{
		"zero priority":     {req: &platformv1.UpdateIAMPolicyRequest{Priority: proto.Int32(0)}, wantPrio: &zero},
		"empty description": {req: &platformv1.UpdateIAMPolicyRequest{Description: proto.String("")}, wantDesc: &empty},
		"neither":           {req: &platformv1.UpdateIAMPolicyRequest{Labels: map[string]string{"tier": "1"}}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			policy := &updatingPolicyClient{}
			svc := NewIAMGRPCService(slog.Default(), policyOnlyIAMClient{policy: policy}, nil)
			tc.req.TenantId, tc.req.PolicyName = "acme", "p1"

			_, err := svc.UpdatePolicy(ctx, tc.req)
			require.NoError(t, err)
			require.NotNil(t, policy.got)
			assert.Equal(t, tc.wantDesc, policy.got.Description)
			assert.Equal(t, tc.wantPrio, policy.got.Priority)
		})
	}
}
