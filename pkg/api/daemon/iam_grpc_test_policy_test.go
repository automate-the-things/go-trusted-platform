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

// namedPolicyClient answers Policy().Test as the pinned SDK client does: a
// request without a policy name is refused before anything is sent.
type namedPolicyClient struct {
	sdkiam.PolicyClient
	calls int
}

func (c *namedPolicyClient) Test(_ context.Context, tenantID string, req *sdkiam.TestPolicyRequest) (*sdkiam.TestPolicyResponse, error) {
	c.calls++
	switch {
	case tenantID == "":
		return nil, errors.New("iam.Policy.Test: tenant ID is required")
	case req == nil:
		return nil, errors.New("iam.Policy.Test: request is required")
	case req.PolicyName == "":
		return nil, errors.New("iam.Policy.Test: policy name is required")
	case len(req.TestCases) == 0:
		return nil, errors.New("iam.Policy.Test: at least one test case is required")
	}
	return &sdkiam.TestPolicyResponse{}, nil
}

// policyOnlyIAMClient serves Policy() only.
type policyOnlyIAMClient struct {
	quicbaassdk.IAMClient
	policy sdkiam.PolicyClient
}

func (c policyOnlyIAMClient) Policy() sdkiam.PolicyClient { return c.policy }

// recordingPEPClient records the Check request it is given and answers
// with resp; like the pinned SDK client it refuses a request without a
// subject, action or resource.
type recordingPEPClient struct {
	quicbaassdk.IAMPEPClient
	got  *sdkiam.CheckRequest
	resp *sdkiam.CheckResponse
	err  error
}

func (c *recordingPEPClient) Check(_ context.Context, req *sdkiam.CheckRequest) (*sdkiam.CheckResponse, error) {
	switch {
	case req == nil:
		return nil, errors.New("iam.PEP.Check: request is required")
	case req.Subject.ID == "":
		return nil, errors.New("iam.PEP.Check: subject ID is required")
	case req.Action == "":
		return nil, errors.New("iam.PEP.Check: action is required")
	case req.Resource == "":
		return nil, errors.New("iam.PEP.Check: resource is required")
	}
	c.got = req
	return c.resp, c.err
}

// TestIAMGRPCTestPolicyTenantWide: the gRPC request names no policy, so
// the daemon answers with the PEP's tenant-wide decision; it never sends
// the pinned Policy().Test a request without a policy name.
func TestIAMGRPCTestPolicyTenantWide(t *testing.T) {
	ctx := context.WithValue(context.Background(), ContextKeyIdentity, &auth.Identity{TenantID: "acme"})
	req := &platformv1.TestIAMPolicyRequest{
		TenantId: "acme", SubjectId: "alice",
		Roles: []string{"reader"}, Groups: []string{"ops"},
		Action: "read", Resource: "doc/1",
		Context:    map[string]string{"ip": "198.51.100.1"},
		Attributes: map[string]string{"dept": "eng"},
	}

	for _, allowed := range []bool{true, false} {
		policy := &namedPolicyClient{}
		pep := &recordingPEPClient{resp: &sdkiam.CheckResponse{
			Allowed: allowed, MatchedPolicy: "docs", MatchedRule: "r1", EvaluationTimeNs: 1200,
		}}
		svc := NewIAMGRPCService(slog.Default(), policyOnlyIAMClient{policy: policy}, pep)
		resp, err := svc.TestPolicy(ctx, req)
		require.NoError(t, err)
		assert.Equal(t, allowed, resp.GetAllowed())
		assert.Equal(t, "docs", resp.GetMatchedPolicy())
		assert.Equal(t, "r1", resp.GetMatchedRule())
		assert.Equal(t, int64(1200), resp.GetEvaluationTimeNs())
		assert.Zero(t, policy.calls, "Policy().Test needs a policy name the request does not carry")

		require.NotNil(t, pep.got)
		assert.Equal(t, "alice", pep.got.Subject.ID)
		assert.Equal(t, "acme", pep.got.Subject.TenantID)
		assert.Equal(t, []string{"reader"}, pep.got.Subject.Roles)
		assert.Equal(t, []string{"ops"}, pep.got.Subject.Groups)
		assert.Equal(t, "eng", pep.got.Subject.Attributes["dept"])
		assert.Equal(t, "198.51.100.1", pep.got.Context["ip"])
		assert.Equal(t, "read", pep.got.Action)
		assert.Equal(t, "doc/1", pep.got.Resource)
	}
}

// TestIAMGRPCTestPolicyErrors: missing fields are InvalidArgument before
// the PEP is asked, a daemon without a PEP is FailedPrecondition, and a
// PEP failure is an error, never a "denied".
func TestIAMGRPCTestPolicyErrors(t *testing.T) {
	ctx := context.WithValue(context.Background(), ContextKeyIdentity, &auth.Identity{TenantID: "acme"})

	t.Run("missing subject", func(t *testing.T) {
		pep := &recordingPEPClient{resp: &sdkiam.CheckResponse{Allowed: true}}
		svc := NewIAMGRPCService(slog.Default(), policyOnlyIAMClient{policy: &namedPolicyClient{}}, pep)
		_, err := svc.TestPolicy(ctx, &platformv1.TestIAMPolicyRequest{TenantId: "acme", Action: "read", Resource: "doc/1"})
		assert.Equal(t, codes.InvalidArgument, status.Code(err))
		assert.Nil(t, pep.got)
	})

	t.Run("no PEP", func(t *testing.T) {
		svc := NewIAMGRPCService(slog.Default(), policyOnlyIAMClient{policy: &namedPolicyClient{}}, nil)
		_, err := svc.TestPolicy(ctx, &platformv1.TestIAMPolicyRequest{TenantId: "acme", SubjectId: "alice", Action: "read", Resource: "doc/1"})
		assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	})

	t.Run("PEP failure", func(t *testing.T) {
		pep := &recordingPEPClient{err: errors.New("backend down")}
		svc := NewIAMGRPCService(slog.Default(), policyOnlyIAMClient{policy: &namedPolicyClient{}}, pep)
		resp, err := svc.TestPolicy(ctx, &platformv1.TestIAMPolicyRequest{TenantId: "acme", SubjectId: "alice", Action: "read", Resource: "doc/1"})
		require.Error(t, err)
		assert.Nil(t, resp)
	})
}
