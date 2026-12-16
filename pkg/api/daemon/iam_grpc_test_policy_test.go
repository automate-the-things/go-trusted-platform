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
	"errors"
	"log/slog"
	"testing"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/auth"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// recordingPolicyClient records the Policy().Test request it is given and
// answers with resp.
type recordingPolicyClient struct {
	sdkiam.PolicyClient
	tenant string
	got    *sdkiam.TestPolicyRequest
	resp   *sdkiam.TestPolicyResponse
	err    error
}

func (c *recordingPolicyClient) Test(_ context.Context, tenantID string, req *sdkiam.TestPolicyRequest) (*sdkiam.TestPolicyResponse, error) {
	c.tenant, c.got = tenantID, req
	return c.resp, c.err
}

// policyOnlyIAMClient serves Policy() only.
type policyOnlyIAMClient struct {
	quicbaassdk.IAMClient
	policy sdkiam.PolicyClient
}

func (c policyOnlyIAMClient) Policy() sdkiam.PolicyClient { return c.policy }

// TestIAMGRPCTestPolicyKeepsPolicyTest pins main's gRPC TestPolicy: the
// simulated request goes to the IAM service's Policy().Test, never to the
// permission enforcement point, so a daemon without a PEP still answers it.
func TestIAMGRPCTestPolicyKeepsPolicyTest(t *testing.T) {
	ctx := context.WithValue(context.Background(), ContextKeyIdentity, &auth.Identity{TenantID: "acme"})
	policy := &recordingPolicyClient{resp: &sdkiam.TestPolicyResponse{Results: []sdkiam.TestCaseResult{
		{Passed: false, ActualResult: sdkiam.EffectAllow, MatchedRule: "r1", EvaluationTimeNs: 1200},
	}}}
	svc := NewIAMGRPCService(slog.Default(), policyOnlyIAMClient{policy: policy}, nil)

	resp, err := svc.TestPolicy(ctx, &platformv1.TestIAMPolicyRequest{
		TenantId: "acme", SubjectId: "alice",
		Roles: []string{"reader"}, Groups: []string{"ops"},
		Action: "read", Resource: "doc/1",
		Context:    map[string]string{"ip": "198.51.100.1"},
		Attributes: map[string]string{"dept": "eng"},
	})
	require.NoError(t, err)
	assert.True(t, resp.GetAllowed())
	assert.Equal(t, "r1", resp.GetMatchedRule())
	assert.Equal(t, int64(1200), resp.GetEvaluationTimeNs())

	require.NotNil(t, policy.got)
	assert.Equal(t, "acme", policy.tenant)
	require.Len(t, policy.got.TestCases, 1)
	tc := policy.got.TestCases[0]
	assert.Equal(t, "alice", tc.Subject.ID)
	assert.Equal(t, []string{"reader"}, tc.Subject.Roles)
	assert.Equal(t, []string{"ops"}, tc.Subject.Groups)
	assert.Equal(t, "eng", tc.Subject.Attributes["dept"])
	assert.Equal(t, "198.51.100.1", tc.Context["ip"])
	assert.Equal(t, "read", tc.Action)
	assert.Equal(t, "doc/1", tc.Resource)

	t.Run("the decision is the actual effect, not Passed", func(t *testing.T) {
		for name, tc := range map[string]struct {
			result  sdkiam.TestCaseResult
			allowed bool
		}{
			"a passing deny is denied":   {sdkiam.TestCaseResult{Passed: true, ActualResult: sdkiam.EffectDeny}, false},
			"a failing allow is allowed": {sdkiam.TestCaseResult{Passed: false, ActualResult: sdkiam.EffectAllow}, true},
			"a passing allow is allowed": {sdkiam.TestCaseResult{Passed: true, ActualResult: sdkiam.EffectAllow}, true},
			"a failing deny is denied":   {sdkiam.TestCaseResult{Passed: false, ActualResult: sdkiam.EffectDeny}, false},
		} {
			t.Run(name, func(t *testing.T) {
				pc := &recordingPolicyClient{resp: &sdkiam.TestPolicyResponse{Results: []sdkiam.TestCaseResult{tc.result}}}
				svc := NewIAMGRPCService(slog.Default(), policyOnlyIAMClient{policy: pc}, nil)
				resp, err := svc.TestPolicy(ctx, &platformv1.TestIAMPolicyRequest{TenantId: "acme", SubjectId: "alice", Action: "read", Resource: "doc/1"})
				require.NoError(t, err)
				assert.Equal(t, tc.allowed, resp.GetAllowed())
			})
		}
	})

	t.Run("a case without a decision is an error, never a deny", func(t *testing.T) {
		for name, resp := range map[string]*sdkiam.TestPolicyResponse{
			"no result":            {},
			"evaluation failed":    {Results: []sdkiam.TestCaseResult{{ActualResult: sdkiam.EffectDeny, Error: "policy compile error at /var/lib/quicbaas/policies/db.yaml"}}},
			"evaluation failed ok": {Results: []sdkiam.TestCaseResult{{ActualResult: sdkiam.EffectAllow, Error: "timeout"}}},
			"unknown effect":       {Results: []sdkiam.TestCaseResult{{ActualResult: sdkiam.Effect(7)}}},
		} {
			t.Run(name, func(t *testing.T) {
				pc := &recordingPolicyClient{resp: resp}
				svc := NewIAMGRPCService(slog.Default(), policyOnlyIAMClient{policy: pc}, nil)
				got, err := svc.TestPolicy(ctx, &platformv1.TestIAMPolicyRequest{TenantId: "acme", SubjectId: "alice", Action: "read", Resource: "doc/1"})
				require.Error(t, err)
				assert.Equal(t, codes.Internal, status.Code(err))
				assert.Nil(t, got)
				if len(resp.Results) > 0 {
					assert.Equal(t, testPolicyEvaluationFailed, status.Convert(err).Message(),
						"the upstream's evaluation detail stays out of the caller's status")
				}
			})
		}
	})

	t.Run("a Policy().Test failure is an error", func(t *testing.T) {
		failing := &recordingPolicyClient{err: errors.New("backend down")}
		svc := NewIAMGRPCService(slog.Default(), policyOnlyIAMClient{policy: failing}, nil)
		resp, err := svc.TestPolicy(ctx, &platformv1.TestIAMPolicyRequest{TenantId: "acme", SubjectId: "alice", Action: "read", Resource: "doc/1"})
		require.Error(t, err)
		assert.Nil(t, resp)
	})
}
