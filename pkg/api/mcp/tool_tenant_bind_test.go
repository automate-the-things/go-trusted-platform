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

	"github.com/jeremyhahn/go-trusted-platform/pkg/tenantbind"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/mcpwire"
)

func mustBindToolCaller(t *testing.T, ctx context.Context, permission string) context.Context {
	t.Helper()
	bound, err := bindToolCaller(ctx, permission)
	require.NoError(t, err)
	return bound
}

func mustBindCallerTenant(t *testing.T, ctx context.Context) context.Context {
	t.Helper()
	bound, err := bindCallerTenant(ctx)
	require.NoError(t, err)
	return bound
}

// TestToolsCallRefusesAnotherBoundTenant proves tools/call answers
// PermissionDenied, without running the tool, when the request is already
// bound to another tenant than its caller's.
func TestToolsCallRefusesAnotherBoundTenant(t *testing.T) {
	reached := false
	svc := newMockServiceProvider()
	svc.kmsCreateKeyFunc = func(context.Context, *KMSCreateKeyRequest) (interface{}, error) {
		reached = true
		return map[string]interface{}{"key_id": "key-1"}, nil
	}
	mgr := &claimsAuthManagerStub{authCtx: &platformtoken.AuthorizedContext{
		Subject: "alice", TenantID: "tenant-1", Scopes: []string{"*:*"},
	}}
	server := NewServer(svc, &Config{AuthManager: mgr}, newTestLogger())

	resp := server.handleRequest(tenantctx.WithTenant(context.Background(), "tenant-2"), &mcpwire.JSONRPCRequest{
		JSONRPC: "2.0",
		ID:      1,
		Method:  "tools/call",
		Params: map[string]interface{}{
			"name":      "kms_generate_key",
			"arguments": map[string]interface{}{"name": "k", "algorithm": "AES-256-GCM", "usage": []interface{}{"ENCRYPT"}},
			"_token":    "caller-token",
		},
	})
	require.NotNil(t, resp.Error)
	assert.Equal(t, mcpwire.PermissionDenied, resp.Error.Code)
	assert.False(t, reached, "the tool must not run for either tenant")
}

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
		got, ok := quicbaasauth.SubjectFromContext(mustBindToolCaller(t, ctx, kmsToolPermission))
		require.True(t, ok)
		assert.Equal(t, interfaces.Subject{
			ID: "alice", Username: "Alice", TenantID: "tenant-a", Roles: []string{"kms-admin"},
			Authenticated: true, IDKind: interfaces.SubjectIDUsername, UserID: 42,
		}, got)
	})

	t.Run("username defaults to the subject", func(t *testing.T) {
		ctx := ContextWithAuthorizedContext(context.Background(), &platformtoken.AuthorizedContext{Subject: "bob@example.com"})
		got, _ := quicbaasauth.SubjectFromContext(mustBindToolCaller(t, ctx, kmsToolPermission))
		assert.Equal(t, "bob@example.com", got.Username)
		assert.Equal(t, quicbaasauth.SubjectIDKindOf("bob@example.com"), got.IDKind)
	})

	t.Run("bound subject is kept", func(t *testing.T) {
		ctx := quicbaasauth.SubjectIntoContext(context.Background(), interfaces.Subject{ID: "first", Authenticated: true})
		ctx = ContextWithAuthorizedContext(ctx, &platformtoken.AuthorizedContext{Subject: "second"})
		got, _ := quicbaasauth.SubjectFromContext(mustBindToolCaller(t, ctx, kmsToolPermission))
		assert.Equal(t, "first", got.ID)
	})

	for name, ctx := range map[string]context.Context{
		"no verified caller":         context.Background(),
		"nil authorized context":     ContextWithAuthorizedContext(context.Background(), nil),
		"authorized context, no sub": ContextWithAuthorizedContext(context.Background(), &platformtoken.AuthorizedContext{TenantID: "tenant-a"}),
		"pep tenant only":            ContextWithPEPTenant(context.Background(), "tenant-b"),
	} {
		t.Run(name, func(t *testing.T) {
			got, _ := quicbaasauth.SubjectFromContext(mustBindToolCaller(t, ctx, kmsToolPermission))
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
		assert.Equal(t, "tenant-a", lookup(mustBindCallerTenant(t, ctx)))
	})

	t.Run("pep tenant", func(t *testing.T) {
		ctx := ContextWithPEPTenant(context.Background(), "tenant-b")
		assert.Equal(t, "tenant-b", lookup(mustBindCallerTenant(t, ctx)))
	})

	t.Run("the caller's own tenant already bound is kept", func(t *testing.T) {
		ctx := tenantctx.WithTenant(context.Background(), "tenant-b")
		ctx = ContextWithPEPTenant(ctx, "tenant-b")
		assert.Equal(t, "tenant-b", lookup(mustBindCallerTenant(t, ctx)))
	})

	t.Run("the platform's system tenant is narrowed to the caller's", func(t *testing.T) {
		ctx := ContextWithPEPTenant(tenantbind.System(context.Background()), "tenant-b")
		assert.Equal(t, "tenant-b", lookup(mustBindCallerTenant(t, ctx)))
	})

	t.Run("another bound tenant is refused", func(t *testing.T) {
		bound := tenantctx.WithTenant(context.Background(), "tenant-c")
		for name, ctx := range map[string]context.Context{
			"pep tenant":         ContextWithPEPTenant(bound, "tenant-b"),
			"authorized context": ContextWithAuthorizedContext(bound, &platformtoken.AuthorizedContext{TenantID: "tenant-b"}),
		} {
			_, err := bindCallerTenant(ctx)
			var conflict *tenantbind.ErrTenantConflict
			require.ErrorAs(t, err, &conflict, name)
			assert.Equal(t, tenantbind.ErrTenantConflict{Bound: "tenant-c", Verified: "tenant-b"}, *conflict, name)
		}
	})

	t.Run("no verified tenant binds nothing", func(t *testing.T) {
		_, ok := tenantctx.Lookup(mustBindCallerTenant(t, context.Background()))
		assert.False(t, ok, "an absent tenant must not become the system tenant")
	})
}

// kmsToolPermission and iamToolPermission are the permissions the platform
// tool table maps kms_generate_key and iam_assign_role to.
const (
	kmsToolPermission = "kms:write"
	iamToolPermission = "iam:write"
)

// TestBindToolCaller proves the caller is bound as the quicbaas Subject only
// for a tool whose permission names the KMS service, and the tenant for
// every tool.
func TestBindToolCaller(t *testing.T) {
	verified := func() context.Context {
		return ContextWithAuthorizedContext(context.Background(), &platformtoken.AuthorizedContext{
			Subject: "alice", UserID: 7, TenantID: "tenant-a", Roles: []string{"admin"},
		})
	}

	t.Run("the platform table maps the sample tools", func(t *testing.T) {
		table := platformToolTable()
		assert.Equal(t, kmsToolPermission, table["kms_generate_key"])
		assert.Equal(t, iamToolPermission, table["iam_assign_role"])
	})

	t.Run("kms tool sees the subject and the tenant", func(t *testing.T) {
		ctx := mustBindToolCaller(t, verified(), kmsToolPermission)
		subject, ok := quicbaasauth.SubjectFromContext(ctx)
		require.True(t, ok)
		assert.True(t, subject.Authenticated)
		assert.Equal(t, "alice", subject.ID)
		tenant, ok := tenantctx.Lookup(ctx)
		require.True(t, ok)
		assert.Equal(t, "tenant-a", tenant)
	})

	for _, permission := range []string{iamToolPermission, "secrets:write", "", PlatformIdentityGated} {
		t.Run("tool with permission "+permission+" sees the tenant and no subject", func(t *testing.T) {
			ctx := mustBindToolCaller(t, verified(), permission)
			subject, _ := quicbaasauth.SubjectFromContext(ctx)
			assert.False(t, subject.Authenticated, "only the KMS tools bind the caller as the quicbaas Subject")
			assert.Empty(t, subject.ID)
			tenant, ok := tenantctx.Lookup(ctx)
			require.True(t, ok)
			assert.Equal(t, "tenant-a", tenant)
		})
	}

	for _, permission := range []string{kmsToolPermission, iamToolPermission} {
		t.Run("bound subject is kept for "+permission, func(t *testing.T) {
			ctx := quicbaasauth.SubjectIntoContext(verified(), interfaces.Subject{ID: "first", Authenticated: true})
			got, ok := quicbaasauth.SubjectFromContext(mustBindToolCaller(t, ctx, permission))
			require.True(t, ok)
			assert.Equal(t, "first", got.ID)
		})
	}

	t.Run("kms tool with no verified caller gets no subject", func(t *testing.T) {
		got, _ := quicbaasauth.SubjectFromContext(mustBindToolCaller(t, ContextWithPEPTenant(context.Background(), "tenant-b"), kmsToolPermission))
		assert.False(t, got.Authenticated)
		assert.Empty(t, got.ID)
	})
}

// TestToolsCallBindsNoSubjectForIAMTools proves tools/call binds an IAM
// tool's verified caller tenant but not the quicbaas Subject, as gRPC and
// QUIC do: a bound Subject makes the IAM library refuse user calls that
// carry roles.
func TestToolsCallBindsNoSubjectForIAMTools(t *testing.T) {
	var subject interfaces.Subject
	var subjectBound, tenantBound bool
	var tenant string
	svc := newMockServiceProvider()
	svc.iamAssignRoleFunc = func(ctx context.Context, _, _, _ string) (interface{}, error) {
		subject, subjectBound = quicbaasauth.SubjectFromContext(ctx)
		tenant, tenantBound = tenantctx.Lookup(ctx)
		return map[string]interface{}{"assigned": true}, nil
	}
	mgr := &claimsAuthManagerStub{authCtx: &platformtoken.AuthorizedContext{
		Subject: "alice", UserID: 7, TenantID: "tenant-1", Roles: []string{"admin"}, Scopes: []string{"*:*"},
	}}
	server := NewServer(svc, &Config{AuthManager: mgr}, newTestLogger())

	resp := server.handleRequest(context.Background(), &mcpwire.JSONRPCRequest{
		JSONRPC: "2.0",
		ID:      1,
		Method:  "tools/call",
		Params: map[string]interface{}{
			"name":      "iam_assign_role",
			"arguments": map[string]interface{}{"tenant_id": "tenant-1", "user_id": "u1", "role_id": "r1"},
			"_token":    "caller-token",
		},
	})
	require.Nil(t, resp.Error)
	require.True(t, tenantBound, "the handler must see the caller's tenant")
	assert.Equal(t, "tenant-1", tenant)
	assert.False(t, subjectBound && subject.Authenticated, "an IAM tool must not see the caller bound as the quicbaas Subject")
}
