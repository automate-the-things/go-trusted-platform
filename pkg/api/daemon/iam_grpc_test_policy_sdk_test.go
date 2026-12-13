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

//go:build iam && codec_msgpack

package daemon

import (
	"errors"
	"log/slog"
	"testing"

	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestIAMGRPCTestPolicySDK: a Go SDK client's gRPC TestPolicy request
// reaches the daemon over TLS and gets the tenant-wide decision back.
func TestIAMGRPCTestPolicySDK(t *testing.T) {
	pep := &recordingPEPClient{resp: &sdkiam.CheckResponse{
		Allowed: true, MatchedRule: "allow-read", EvaluationTimeNs: 1200,
	}}
	client := iamOperatorGRPCClient(t, NewIAMGRPCService(slog.Default(), policyOnlyIAMClient{policy: &namedPolicyClient{}}, pep))

	resp, err := client.TestPolicy(operatorContext(), &platformv1.TestIAMPolicyRequest{
		TenantId: "acme", SubjectId: "alice",
		Roles: []string{"reader"}, Action: "read", Resource: "doc/1",
		Context: map[string]string{"ip": "198.51.100.1"},
	})
	require.NoError(t, err)
	assert.True(t, resp.GetAllowed())
	assert.Equal(t, "allow-read", resp.GetMatchedRule())
	require.NotNil(t, pep.got)
	assert.Equal(t, "alice", pep.got.Subject.ID)

	t.Run("a PEP failure is an error", func(t *testing.T) {
		failing := &recordingPEPClient{err: errors.New("backend down")}
		c := iamOperatorGRPCClient(t, NewIAMGRPCService(slog.Default(), policyOnlyIAMClient{policy: &namedPolicyClient{}}, failing))
		resp, err := c.TestPolicy(operatorContext(), &platformv1.TestIAMPolicyRequest{
			TenantId: "acme", SubjectId: "alice",
			Action: "read", Resource: "doc/1",
		})
		require.Error(t, err)
		assert.Nil(t, resp)
	})
}
