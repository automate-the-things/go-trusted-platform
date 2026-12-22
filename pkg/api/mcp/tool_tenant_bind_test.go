// Copyright (c) 2026 Automate The Things, LLC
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

package mcp

import (
	"context"
	"testing"

	"github.com/jeremyhahn/go-quicbaas/pkg/tenantctx"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/mcpwire"
)

// TestToolsCallBindsCallerTenant proves tools/call binds the tenant the PEP
// admitted the caller in before the tool's handler runs: since go-quicbaas
// v0.16.2 a KMS or secrets call with no tenant bound is refused.
func TestToolsCallBindsCallerTenant(t *testing.T) {
	var bound string
	var ok bool
	svc := newMockServiceProvider()
	svc.kmsCreateKeyFunc = func(ctx context.Context, _ *KMSCreateKeyRequest) (interface{}, error) {
		bound, ok = tenantctx.Lookup(ctx)
		return map[string]interface{}{"key_id": "key-1"}, nil
	}
	authz := &mockAuthorizationService{
		checkFunc: func(context.Context, string, string, string) (bool, error) { return true, nil },
	}
	server := NewServer(svc, &Config{AuthorizationService: authz, AuthManager: tokenSubject(), PEPClient: servicePEP{authz}}, newTestLogger())

	resp := server.handleRequest(context.Background(), &mcpwire.JSONRPCRequest{
		JSONRPC: "2.0",
		ID:      1,
		Method:  "tools/call",
		Params: map[string]interface{}{
			"name":      "kms_generate_key",
			"arguments": map[string]interface{}{"name": "k", "algorithm": "AES-256-GCM", "usage": []interface{}{"ENCRYPT"}},
			"_token":    "caller-token",
		},
	})
	require.Nil(t, resp.Error)
	require.True(t, ok, "the handler must see a bound tenant")
	assert.Equal(t, "tenant-1", bound)
}

// TestBindCallerTenant covers each source of the caller's tenant.
func TestBindCallerTenant(t *testing.T) {
	lookup := func(ctx context.Context) string {
		got, _ := tenantctx.Lookup(ctx)
		return got
	}

	t.Run("authorized context", func(t *testing.T) {
		ctx := ContextWithAuthorizedContext(context.Background(), &platformtoken.AuthorizedContext{TenantID: "tenant-a"})
		assert.Equal(t, "tenant-a", lookup(bindCallerTenant(ctx)))
	})

	t.Run("pep tenant", func(t *testing.T) {
		ctx := ContextWithPEPTenant(context.Background(), "tenant-b")
		assert.Equal(t, "tenant-b", lookup(bindCallerTenant(ctx)))
	})

	t.Run("already bound is kept", func(t *testing.T) {
		ctx := tenantctx.WithTenant(context.Background(), "tenant-c")
		ctx = ContextWithPEPTenant(ctx, "tenant-b")
		assert.Equal(t, "tenant-c", lookup(bindCallerTenant(ctx)))
	})

	t.Run("no verified tenant binds nothing", func(t *testing.T) {
		_, ok := tenantctx.Lookup(bindCallerTenant(context.Background()))
		assert.False(t, ok, "an absent tenant must not become the system tenant")
	})
}
