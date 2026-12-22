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
	"testing"

	"github.com/jeremyhahn/go-quicbaas/pkg/tenantctx"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"
)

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
