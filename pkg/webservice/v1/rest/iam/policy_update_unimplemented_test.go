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

package iam

import (
	"context"
	"errors"
	"testing"

	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/transport/embedded"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/internal/iamtransport"
)

// unknownMethodPolicies answers policy update the way the pinned embedded
// transport does for a verb it does not dispatch.
type unknownMethodPolicies struct {
	*cov964Policies
	err error
}

func (p *unknownMethodPolicies) Update(context.Context, string, string, *iamsdk.UpdatePolicyRequest) (*iamsdk.Policy, error) {
	if p.err != nil {
		return nil, p.err
	}
	return nil, embedded.NewUnknownMethodError("quicbaas.IAM.Policy", "Update")
}

type unknownMethodPolicyClient struct {
	*cov964Client
	policies *unknownMethodPolicies
}

func (c *unknownMethodPolicyClient) Policy() iamsdk.PolicyClient { return c.policies }

func TestUpdatePolicy_UpstreamUnknownMethodIsUnimplemented(t *testing.T) {
	t.Parallel()
	base := cov964NewClient()
	adapter := NewQuicBaaSIAMAdapter(&unknownMethodPolicyClient{
		cov964Client: base,
		policies:     &unknownMethodPolicies{cov964Policies: base.policies},
	})

	_, err := adapter.UpdatePolicy(context.Background(), "tenant-a", "read-only", &UpdatePolicyRequest{Description: "x"})
	assert.Equal(t, codes.Unimplemented, status.Code(err), "update: %v", err)

	// A document is refused as unimplemented before the upstream is asked,
	// and the update of the other fields stays supported.
	remote := NewQuicBaaSIAMAdapter(iamtransport.State(base, false))
	_, err = remote.UpdatePolicy(context.Background(), "tenant-a", "read-only", &UpdatePolicyRequest{SpecYAML: "rules: []"})
	assert.Equal(t, codes.Unimplemented, status.Code(err), "update with spec_yaml: %v", err)
	assert.Nil(t, base.policies.updated, "the SDK must not be called")
	assert.True(t, remote.supportsOperation(context.Background(), opUpdatePolicy))
}

// An upstream failure whose text merely contains "unimplemented" (a policy
// named that way) is not a missing verb: it keeps its own status, and the
// remote adapter keeps offering UpdatePolicy to every tenant. Only a typed
// refusal is cached.
func TestUpdatePolicy_UpstreamErrorTextIsNotUnimplemented(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	base := cov964NewClient()
	for _, upstream := range []error{
		status.Error(codes.NotFound, `policy "unimplemented" not found`),
		errors.New("policy unknown method not implemented: not found"),
	} {
		adapter := NewQuicBaaSIAMAdapter(iamtransport.State(&unknownMethodPolicyClient{
			cov964Client: base,
			policies:     &unknownMethodPolicies{cov964Policies: base.policies, err: upstream},
		}, false))
		_, err := adapter.UpdatePolicy(ctx, "tenant-a", "unimplemented", &UpdatePolicyRequest{Description: "x"})
		assert.NotEqual(t, codes.Unimplemented, status.Code(err), "update: %v", err)
		assert.ErrorIs(t, err, upstream)
		assert.True(t, adapter.supportsOperation(ctx, opUpdatePolicy),
			"a resource error (%v) does not disable UpdatePolicy for every tenant", upstream)
	}
	// A typed Unimplemented status from the upstream is still a 501, and
	// the remote adapter reports UpdatePolicy unsupported from then on.
	adapter := NewQuicBaaSIAMAdapter(iamtransport.State(&unknownMethodPolicyClient{
		cov964Client: base,
		policies:     &unknownMethodPolicies{cov964Policies: base.policies, err: status.Error(codes.Unimplemented, "no")},
	}, false))
	require.True(t, adapter.supportsOperation(ctx, opUpdatePolicy))
	_, err := adapter.UpdatePolicy(ctx, "tenant-a", "read-only", &UpdatePolicyRequest{Description: "x"})
	assert.Equal(t, codes.Unimplemented, status.Code(err))
	assert.False(t, adapter.supportsOperation(ctx, opUpdatePolicy), "a typed refusal is cached")
}
