//go:build raft

package iam_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/iam"
)

// TestEmbeddedPolicySpecYAMLOnThePinnedBackend pins what the pinned
// go-quicbaas sdk/go v0.12.0-alpha embedded backend does with a policy's
// spec_yaml. Create accepts it. Its replies carry neither SpecYAML nor
// Rules, so the read-back spec_yaml is empty (an upstream gap,
// docs/plans/1958.md). An update carrying spec_yaml is passed upstream as
// Rules rather than refused as a bad request, and the backend answers
// Unimplemented: it has no Policy/Update method.
func TestEmbeddedPolicySpecYAMLOnThePinnedBackend(t *testing.T) {
	const tenantID = "tenant-policy-yaml"
	adapter := newEmbeddedIAMAdapter(t, tenantID, 0)
	ctx := context.Background()

	_, err := adapter.CreatePolicy(ctx, tenantID, &iam.CreatePolicyRequest{
		Name: "readers", Description: "read everything", Priority: 10,
		SpecYAML: "spec:\n  rules:\n    - name: read-all\n      effect: allow\n      actions: [read]\n      resources: [\"*\"]\n",
	})
	require.NoError(t, err)

	got, err := adapter.GetPolicy(ctx, tenantID, "readers")
	require.NoError(t, err)
	assert.Equal(t, "readers", got.Name)
	assert.Empty(t, got.SpecYAML, "the pinned backend replies without SpecYAML or Rules")

	_, err = adapter.UpdatePolicy(ctx, tenantID, "readers", &iam.UpdatePolicyRequest{
		SpecYAML: "spec:\n  rules:\n    - name: no-writes\n      effect: deny\n      actions: [write]\n      resources: [\"devices/*\"]\n",
	})
	require.Error(t, err)
	assert.Equal(t, codes.Unimplemented, status.Code(err), "a valid spec_yaml update reaches the upstream: %v", err)
}
