// Copyright (c) 2026 Jeremy Hahn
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

package tenantbind

import (
	"context"
	"testing"

	"github.com/jeremyhahn/go-quicbaas/pkg/tenantctx"
)

func TestSystemBindsTheSystemTenant(t *testing.T) {
	got, ok := tenantctx.Lookup(System(context.Background()))
	if !ok || !tenantctx.IsSystem(got) {
		t.Fatalf("System bound %q (ok=%v), want the system tenant", got, ok)
	}
}

func TestRequestOrSystemKeepsTheRequestTenant(t *testing.T) {
	ctx := tenantctx.WithTenant(context.Background(), "tenant-a")
	got, ok := tenantctx.Lookup(RequestOrSystem(ctx))
	if !ok || got != "tenant-a" {
		t.Fatalf("RequestOrSystem bound %q (ok=%v), want tenant-a", got, ok)
	}
}

func TestRequestOrSystemBindsSystemWhenNoneBound(t *testing.T) {
	got, ok := tenantctx.Lookup(RequestOrSystem(context.Background()))
	if !ok || !tenantctx.IsSystem(got) {
		t.Fatalf("RequestOrSystem bound %q (ok=%v), want the system tenant", got, ok)
	}
}

func TestTenantBindsTheTenantAndLeavesEmptyUnbound(t *testing.T) {
	got, ok := tenantctx.Lookup(Tenant(context.Background(), "tenant-b"))
	if !ok || got != "tenant-b" {
		t.Fatalf("Tenant bound %q (ok=%v), want tenant-b", got, ok)
	}
	if _, ok := tenantctx.Lookup(Tenant(context.Background(), "")); ok {
		t.Fatal("Tenant with an empty id bound a tenant")
	}
}
