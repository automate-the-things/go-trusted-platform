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
	"testing"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/mcp"
)

// fixedPrincipal resolves every token to one principal.
type fixedPrincipal struct{ principal tokenPrincipal }

func (f fixedPrincipal) ResolvePrincipal(context.Context, string) (*tokenPrincipal, error) {
	p := f.principal
	return &p, nil
}

// fixedMCPToken validates every token to one principal.
type fixedMCPToken struct{ principal tokenPrincipal }

func (f fixedMCPToken) ValidateToken(context.Context, string) (*mcp.TokenValidationResult, error) {
	return &mcp.TokenValidationResult{
		Valid:    true,
		UserID:   f.principal.Subject,
		TenantID: f.principal.TenantID,
		Roles:    f.principal.Roles,
		Groups:   f.principal.Groups,
	}, nil
}

// oneToolModule declares the permission of one MCP tool.
type oneToolModule struct{}

func (oneToolModule) MCPToolPermissions() map[string]quicbaassdk.Permission {
	return map[string]quicbaassdk.Permission{"kms_delete": "kms:delete"}
}

// TestPolicySubject_SameOnEveryTransport asks for one permission as one
// principal with groups through each transport's own checker. IAM receives
// the same subject, without groups, and gives the same answer. The REST
// session middleware has the matching test in its own package.
func TestPolicySubject_SameOnEveryTransport(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		role string
		want bool
	}{
		{name: "a role that grants the permission", role: "kms-operator", want: true},
		{name: "a role that does not", role: "viewer", want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			principal := tokenPrincipal{Subject: "7301", TenantID: "acme", Roles: []string{tc.role}, Groups: []string{"contractors"}}
			var asked []*sdkiam.CheckRequest
			// The PEP answers by role and refuses a subject that names a group.
			byRole := pepGrantingRole("kms-operator", "kms", "delete", &asked)
			pep := &mockSDKPEPClient{checkFunc: func(ctx context.Context, req *sdkiam.CheckRequest) (*sdkiam.CheckResponse, error) {
				resp, err := byRole.checkFunc(ctx, req)
				if len(req.Subject.Groups) > 0 {
					return &sdkiam.CheckResponse{Allowed: false}, nil
				}
				return resp, err
			}}
			listener, err := newIAMTokenAuthorizer(fixedPrincipal{principal}, pep)
			require.NoError(t, err)
			adapter := mcp.NewQuicBaaSAuthAdapter(&mcp.QuicBaaSAuthConfig{TokenValidator: fixedMCPToken{principal}, PEPClient: pep})
			tools := mcp.NewAuthorizationChecker(nil, adapter, mcp.WithPEPClient(pep), mcp.WithToolPermissions(oneToolModule{}))

			ctx := context.Background()
			for _, transport := range []struct {
				name  string
				check func() (bool, error)
			}{
				{"daemon listener and gRPC", func() (bool, error) { return listener.CheckPermission(ctx, "token", "kms", "delete") }},
				{"MCP adapter", func() (bool, error) { return adapter.CheckPermission(ctx, "token", "kms", "delete") }},
				{"MCP tool", func() (bool, error) { return tools.CheckToolAuthorization(ctx, "kms_delete", "token") == nil, nil }},
			} {
				asked = nil
				allowed, err := transport.check()
				require.NoError(t, err, transport.name)
				assert.Equal(t, tc.want, allowed, transport.name)
				require.Len(t, asked, 1, transport.name)
				assert.Equal(t, sdkiam.CheckSubject{ID: "7301", TenantID: "acme", Roles: []string{tc.role}}, asked[0].Subject, transport.name)
			}
		})
	}
}
