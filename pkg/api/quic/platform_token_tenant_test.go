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

package quic

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-quicbaas/pkg/tenantctx"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"

	"github.com/jeremyhahn/go-trusted-platform/pkg/tenantbind"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// TestAuthenticateRequestRefusesAnotherBoundTenant proves a request already
// bound to another tenant than its caller's is refused, for a token and for a
// peer certificate, and that the platform's own system tenant is narrowed to
// the caller's.
func TestAuthenticateRequestRefusesAnotherBoundTenant(t *testing.T) {
	caller := &platformtoken.AuthorizedContext{Subject: "u", TenantID: "tenant-a", Scopes: []string{"*:*"}}
	peer := peerContext(&tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{Raw: []byte("leaf")}}}})
	cases := map[string]struct {
		ctx context.Context
		mw  *AuthMiddleware
		req *quicwire.Request
	}{
		"token": {
			ctx: context.Background(),
			mw:  NewAuthMiddleware(WithQUICTokenValidator(&claimsValidatorStub{authCtx: caller}), WithQUICRequireAuth(true)),
			req: &quicwire.Request{Opcode: quicwire.OpDNSAddRecord, Token: "tok-1"},
		},
		"peer certificate": {
			ctx: peer,
			mw:  NewAuthMiddleware(WithQUICPeerAuthenticator(&peerAuthenticatorStub{authCtx: caller}), WithQUICRequireAuth(true)),
			req: &quicwire.Request{Opcode: quicwire.OpPIVCategory},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, resp := tc.mw.AuthenticateRequest(tenantctx.WithTenant(tc.ctx, "tenant-b"), tc.req)
			if resp == nil || resp.Status != quicwire.StatusPermissionDenied {
				t.Fatalf("response = %+v, want StatusPermissionDenied", resp)
			}

			ctx, resp := tc.mw.AuthenticateRequest(tenantbind.System(tc.ctx), tc.req)
			if resp != nil {
				t.Fatalf("request bound to the system tenant refused: status=%d payload=%s", resp.Status, resp.Payload)
			}
			if got, _ := tenantctx.Lookup(ctx); got != "tenant-a" {
				t.Fatalf("handler would see tenant %q, want tenant-a", got)
			}
		})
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
