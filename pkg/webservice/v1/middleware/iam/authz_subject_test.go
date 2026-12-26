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
	"testing"

	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAuthzMiddleware_SubjectNamesNoGroups: a session with groups is sent to
// the PEP by its ID, tenant and roles, for a single check and for a batch,
// and the session keeps its groups.
func TestAuthzMiddleware_SubjectNamesNoGroups(t *testing.T) {
	t.Parallel()
	pep := &mockPEPServiceClient{checkFunc: func(_ context.Context, req *sdkiam.CheckRequest) (*sdkiam.CheckResponse, error) {
		return &sdkiam.CheckResponse{Allowed: len(req.Subject.Groups) == 0}, nil
	}}
	m := &AuthzMiddleware{pepService: pep, config: AuthzConfig{DefaultDeny: true}}
	session := NewIAMSession(&sdkiam.User{ID: "7301", TenantID: "acme", Roles: []string{"kms-operator"}}, "contractors")
	want := sdkiam.CheckSubject{ID: "7301", TenantID: "acme", Roles: []string{"kms-operator"}}

	allowed, err := m.CheckResource(context.Background(), session, "delete", "kms")
	require.NoError(t, err)
	assert.True(t, allowed)
	require.Len(t, pep.checkCalls, 1)
	assert.Equal(t, want, pep.checkCalls[0].Subject)

	_, err = m.CheckBatch(context.Background(), session, "delete", []string{"kms", "ca"})
	require.NoError(t, err)
	require.Len(t, pep.checkBatchCalls, 1)
	require.Len(t, pep.checkBatchCalls[0].Requests, 2)
	for _, req := range pep.checkBatchCalls[0].Requests {
		assert.Equal(t, want, req.Subject)
	}
	assert.Equal(t, []string{"contractors"}, session.Groups())
}
