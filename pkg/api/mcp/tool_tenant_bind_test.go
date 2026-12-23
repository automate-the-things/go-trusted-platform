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
	"errors"
	"testing"

	quicbaasauth "github.com/jeremyhahn/go-quicbaas/pkg/auth"
	"github.com/jeremyhahn/go-quicbaas/pkg/interfaces"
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

// TestToolsCallBindsCallerSubject proves tools/call binds the caller the
// token verified as the authenticated quicbaas Subject: the in-process KMS
// service authorizes each key against it and refuses a call without one.
func TestToolsCallBindsCallerSubject(t *testing.T) {
	call := func(server *Server) *mcpwire.JSONRPCResponse {
		return server.handleRequest(context.Background(), &mcpwire.JSONRPCRequest{
			JSONRPC: "2.0",
			ID:      1,
			Method:  "tools/call",
			Params: map[string]interface{}{
				"name":      "kms_generate_key",
				"arguments": map[string]interface{}{"name": "k", "algorithm": "AES-256-GCM", "usage": []interface{}{"ENCRYPT"}},
				"_token":    "caller-token",
			},
		})
	}

	t.Run("verified caller", func(t *testing.T) {
		var subject interfaces.Subject
		svc := newMockServiceProvider()
		svc.kmsCreateKeyFunc = func(ctx context.Context, _ *KMSCreateKeyRequest) (interface{}, error) {
			subject, _ = quicbaasauth.SubjectFromContext(ctx)
			return map[string]interface{}{"key_id": "key-1"}, nil
		}
		mgr := &claimsAuthManagerStub{authCtx: &platformtoken.AuthorizedContext{
			Subject: "alice", UserID: 7, TenantID: "tenant-1", Scopes: []string{"*:*"},
		}}
		resp := call(NewServer(svc, &Config{AuthManager: mgr}, newTestLogger()))
		require.Nil(t, resp.Error)
		assert.True(t, subject.Authenticated, "the handler must see the authenticated caller")
		assert.Equal(t, "alice", subject.ID)
		assert.Equal(t, uint64(7), subject.UserID)
		assert.Equal(t, "tenant-1", subject.TenantID)
	})

	t.Run("unverified caller is refused", func(t *testing.T) {
		reached := false
		svc := newMockServiceProvider()
		svc.kmsCreateKeyFunc = func(context.Context, *KMSCreateKeyRequest) (interface{}, error) {
			reached = true
			return map[string]interface{}{"key_id": "key-1"}, nil
		}
		mgr := &claimsAuthManagerStub{err: errors.New("token rejected")}
		resp := call(NewServer(svc, &Config{AuthManager: mgr}, newTestLogger()))
		require.NotNil(t, resp.Error, "a caller authentication did not verify must be refused")
		assert.False(t, reached, "the handler must not run for an unverified caller")
	})
}

// TestBindCallerSubject covers the verified caller becoming the quicbaas
// Subject, and every case that must leave the request unauthenticated.
func TestBindCallerSubject(t *testing.T) {
	t.Run("verified caller", func(t *testing.T) {
		ctx := ContextWithAuthorizedContext(context.Background(), &platformtoken.AuthorizedContext{
			Subject: "alice", Username: "Alice", UserID: 42, TenantID: "tenant-a", Roles: []string{"kms-admin"},
		})
		got, ok := quicbaasauth.SubjectFromContext(bindCallerTenant(ctx))
		require.True(t, ok)
		assert.Equal(t, interfaces.Subject{
			ID: "alice", Username: "Alice", TenantID: "tenant-a", Roles: []string{"kms-admin"},
			Authenticated: true, IDKind: interfaces.SubjectIDUsername, UserID: 42,
		}, got)
	})

	t.Run("username defaults to the subject", func(t *testing.T) {
		ctx := ContextWithAuthorizedContext(context.Background(), &platformtoken.AuthorizedContext{Subject: "bob@example.com"})
		got, _ := quicbaasauth.SubjectFromContext(bindCallerTenant(ctx))
		assert.Equal(t, "bob@example.com", got.Username)
		assert.Equal(t, quicbaasauth.SubjectIDKindOf("bob@example.com"), got.IDKind)
	})

	t.Run("bound subject is kept", func(t *testing.T) {
		ctx := quicbaasauth.SubjectIntoContext(context.Background(), interfaces.Subject{ID: "first", Authenticated: true})
		ctx = ContextWithAuthorizedContext(ctx, &platformtoken.AuthorizedContext{Subject: "second"})
		got, _ := quicbaasauth.SubjectFromContext(bindCallerTenant(ctx))
		assert.Equal(t, "first", got.ID)
	})

	for name, ctx := range map[string]context.Context{
		"no verified caller":         context.Background(),
		"nil authorized context":     ContextWithAuthorizedContext(context.Background(), nil),
		"authorized context, no sub": ContextWithAuthorizedContext(context.Background(), &platformtoken.AuthorizedContext{TenantID: "tenant-a"}),
		"pep tenant only":            ContextWithPEPTenant(context.Background(), "tenant-b"),
	} {
		t.Run(name, func(t *testing.T) {
			got, _ := quicbaasauth.SubjectFromContext(bindCallerTenant(ctx))
			assert.False(t, got.Authenticated, "a caller authentication did not verify must not become a principal")
			assert.Empty(t, got.ID)
		})
	}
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
