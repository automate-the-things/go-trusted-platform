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

package grpc

import (
	"context"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-quicbaas/pkg/tenantctx"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/tenantbind"
)

// principalValidatorStub is a validator without claims that names the
// principal of a token.
type principalValidatorStub struct {
	mockTokenValidator
	authCtx *platformtoken.AuthorizedContext
}

func (s *principalValidatorStub) TokenPrincipal(context.Context, string) (*platformtoken.AuthorizedContext, error) {
	return s.authCtx, nil
}

// TestOIDCInterceptorsRefuseAnotherBoundTenant proves a call already bound to
// another tenant than its caller's is refused before the handler, on the
// claims path and on the legacy one, and that the platform's own system tenant
// is narrowed to the caller's.
func TestOIDCInterceptorsRefuseAnotherBoundTenant(t *testing.T) {
	caller := &platformtoken.AuthorizedContext{Subject: "u", TenantID: "tenant-a", Scopes: []string{"*:*"}}
	opts := map[string][]OIDCInterceptorOption{
		"claims": {WithTokenValidator(&claimsValidatorStub{authCtx: caller})},
		"legacy": {
			WithTokenValidator(&principalValidatorStub{mockTokenValidator: mockTokenValidator{valid: true}, authCtx: caller}),
			WithAuthorizationChecker(&mockAuthorizationChecker{allowed: true}),
		},
	}
	calls := map[string]func(ctx context.Context, opts []OIDCInterceptorOption, handler func(context.Context)) error{
		"unary": func(ctx context.Context, opts []OIDCInterceptorOption, handler func(context.Context)) error {
			_, err := OIDCUnaryInterceptor(opts...)(ctx, nil, &grpc.UnaryServerInfo{FullMethod: testUnaryMethod},
				func(ctx context.Context, _ interface{}) (interface{}, error) { handler(ctx); return nil, nil })
			return err
		},
		"stream": func(ctx context.Context, opts []OIDCInterceptorOption, handler func(context.Context)) error {
			return OIDCStreamInterceptor(opts...)(nil, &streamStub{ctx: ctx}, &grpc.StreamServerInfo{FullMethod: testStreamMethod},
				func(_ interface{}, ss grpc.ServerStream) error { handler(ss.Context()); return nil })
		},
	}
	for path, opts := range opts {
		for kind, call := range calls {
			t.Run(path+" "+kind, func(t *testing.T) {
				reached := false
				err := call(tenantctx.WithTenant(bearerCtx("tok"), "tenant-b"), opts, func(context.Context) { reached = true })
				if status.Code(err) != codes.PermissionDenied {
					t.Fatalf("error = %v, want PermissionDenied", err)
				}
				if reached {
					t.Fatal("the handler ran for a call bound to another tenant")
				}

				var got string
				if err := call(tenantbind.System(bearerCtx("tok")), opts, func(ctx context.Context) { got, _ = tenantctx.Lookup(ctx) }); err != nil {
					t.Fatalf("call bound to the system tenant: %v", err)
				}
				if got != "tenant-a" {
					t.Fatalf("handler saw tenant %q, want tenant-a", got)
				}
			})
		}
	}
}

// TestContextWithAuthorizedContextCancelsOnAnotherBoundTenant proves nothing
// can run on the context of a refused binding.
func TestContextWithAuthorizedContextCancelsOnAnotherBoundTenant(t *testing.T) {
	ctx := ContextWithAuthorizedContext(tenantctx.WithTenant(context.Background(), "tenant-b"),
		&platformtoken.AuthorizedContext{TenantID: "tenant-a"})
	var conflict *tenantbind.ErrTenantConflict
	if ctx.Err() == nil || !errors.As(context.Cause(ctx), &conflict) {
		t.Fatalf("err = %v, cause = %v; want a context cancelled by ErrTenantConflict", ctx.Err(), context.Cause(ctx))
	}
}

// TestContextWithAuthorizedContextBindsTheVerifiedTenant proves the verified
// principal's tenant is bound for the handler: go-quicbaas v0.16.2 services
// refuse a call with no tenant bound.
func TestContextWithAuthorizedContextBindsTheVerifiedTenant(t *testing.T) {
	ctx := ContextWithAuthorizedContext(context.Background(), &platformtoken.AuthorizedContext{TenantID: "tenant-a"})
	if got, ok := tenantctx.Lookup(ctx); !ok || got != "tenant-a" {
		t.Fatalf("bound tenant %q (ok=%v), want tenant-a", got, ok)
	}

	if _, ok := tenantctx.Lookup(ContextWithAuthorizedContext(context.Background(), &platformtoken.AuthorizedContext{})); ok {
		t.Fatal("a principal with no tenant bound one")
	}
	if _, ok := tenantctx.Lookup(ContextWithAuthorizedContext(context.Background(), nil)); ok {
		t.Fatal("a nil principal bound a tenant")
	}
}
