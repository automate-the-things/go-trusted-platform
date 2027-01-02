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
	"fmt"
	"log/slog"
	"testing"

	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/auth"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// readBackDocument is a policy document no layer may touch on a read: a
// comment line, a blank line, uneven spaces, a trailing space, a non-ASCII
// letter and no newline at the end. Tests compare its bytes, never parsed
// YAML.
const readBackDocument = "# read-back fixture: kept byte for byte\n\nspec:\n  rules:\n    -   name: café \n        effect:   allow\n        actions: [\"iam:get\"]"

// readBackOtherDocument is a second, different document, so a list shows
// that each policy keeps its own.
const readBackOtherDocument = "# other\nspec:\n   rules: []\t"

// readBackPolicies is an IAM backend that answers Get and List with the
// documents it holds, in the order given.
type readBackPolicies struct {
	sdkiam.PolicyClient
	policies []sdkiam.Policy
}

func (p *readBackPolicies) Get(_ context.Context, _, name string) (*sdkiam.Policy, error) {
	for i := range p.policies {
		if p.policies[i].Name == name {
			policy := p.policies[i]
			return &policy, nil
		}
	}
	return nil, fmt.Errorf("policy %q not found", name)
}

func (p *readBackPolicies) List(_ context.Context, _ string, _ *sdkiam.ListPoliciesRequest) (*sdkiam.ListPoliciesResponse, error) {
	return &sdkiam.ListPoliciesResponse{Policies: p.policies, TotalCount: int64(len(p.policies))}, nil
}

func readBackService(policies ...sdkiam.Policy) *IAMGRPCService {
	return NewIAMGRPCService(slog.Default(), policyOnlyIAMClient{policy: &readBackPolicies{policies: policies}}, nil)
}

// TestPolicyReadBack_GRPC holds that a policy document read over gRPC is
// byte for byte the one the IAM backend returned.
func TestPolicyReadBack_GRPC(t *testing.T) {
	t.Parallel()
	const tenant = "acme"
	ctx := context.WithValue(context.Background(), ContextKeyIdentity, &auth.Identity{TenantID: tenant})

	t.Run("get", func(t *testing.T) {
		t.Parallel()
		svc := readBackService(
			sdkiam.Policy{Name: "kept", TenantID: tenant, Enabled: true, SpecYAML: []byte(readBackDocument)},
			sdkiam.Policy{Name: "empty", TenantID: tenant, Enabled: true},
		)
		for name, want := range map[string]string{"kept": readBackDocument, "empty": ""} {
			resp, err := svc.GetPolicy(ctx, &platformv1.GetIAMPolicyRequest{TenantId: tenant, PolicyName: name})
			require.NoError(t, err, name)
			require.NotNil(t, resp.GetPolicy(), name)
			assert.Equal(t, name, resp.GetPolicy().GetName())
			assert.Equal(t, want, string(resp.GetPolicy().GetSpecYaml()), "%s: the document is the backend's, byte for byte", name)
		}
	})

	t.Run("list", func(t *testing.T) {
		t.Parallel()
		svc := readBackService(
			sdkiam.Policy{Name: "beta", TenantID: tenant, Enabled: true, SpecYAML: []byte(readBackOtherDocument)},
			sdkiam.Policy{Name: "alpha", TenantID: tenant, Enabled: true, SpecYAML: []byte(readBackDocument)},
		)
		resp, err := svc.ListPolicies(ctx, &platformv1.ListIAMPoliciesRequest{TenantId: tenant})
		require.NoError(t, err)
		got := map[string][]byte{}
		for _, p := range resp.GetPolicies() {
			got[p.GetName()] = p.GetSpecYaml()
		}
		assert.Equal(t, map[string][]byte{
			"alpha": []byte(readBackDocument),
			"beta":  []byte(readBackOtherDocument),
		}, got, "each policy keeps its own document, byte for byte")
	})
}
