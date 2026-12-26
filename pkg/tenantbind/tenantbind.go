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

// Package tenantbind is the platform's one place that decides which tenant
// a go-quicbaas call acts for when the platform itself makes the call.
//
// Since go-quicbaas v0.16.2 every tenant-scoped service refuses a context
// with no tenant bound ("tenantctx: no tenant is bound to the request"): an
// absent tenant is not the system tenant. A request handler binds the
// caller's tenant; the platform, when it acts for itself (startup secret
// resolution, provisioning, its own CA keys), binds the system tenant
// through this package.
package tenantbind

import (
	"context"
	"strconv"

	"github.com/jeremyhahn/go-quicbaas/pkg/tenantctx"
)

// System binds the system tenant on ctx: the platform acts for itself.
func System(ctx context.Context) context.Context {
	return tenantctx.WithSystem(ctx)
}

// RequestOrSystem keeps the tenant a request bound on ctx and binds the
// system tenant only when none is bound. Use it on platform-internal paths
// that a request may also reach, where the platform acts for itself when no
// request is behind the call; never on a path a request handler reaches
// before it binds the caller's tenant.
func RequestOrSystem(ctx context.Context) context.Context {
	if _, ok := tenantctx.Lookup(ctx); ok {
		return ctx
	}
	return tenantctx.WithSystem(ctx)
}

// Tenant binds tenantID on ctx, the tenant a request acts for. An empty
// tenantID leaves ctx as it is, so the service refuses the call rather
// than reading the absence as system reach.
func Tenant(ctx context.Context, tenantID string) context.Context {
	if tenantID == "" {
		return ctx
	}
	return tenantctx.WithTenant(ctx, tenantID)
}

// ErrTenantConflict refuses a request whose context an earlier layer bound to
// another tenant than the one authentication verified for its caller. The
// binding may come from data the client controls, so neither is served.
type ErrTenantConflict struct {
	Bound    string
	Verified string
}

// Error implements the error interface.
func (e *ErrTenantConflict) Error() string {
	return "the request is bound to tenant " + strconv.Quote(e.Bound) +
		", not to its caller's tenant " + strconv.Quote(e.Verified)
}

// Caller binds tenantID, the tenant authentication verified for a request's
// caller. A context the platform bound to the system tenant is narrowed to
// the caller's tenant; one bound to any other tenant is refused with
// ErrTenantConflict. An empty tenantID leaves ctx as it is, as Tenant does.
func Caller(ctx context.Context, tenantID string) (context.Context, error) {
	if bound, ok := tenantctx.Lookup(ctx); ok && tenantID != "" && bound != tenantID && !tenantctx.IsSystem(bound) {
		return nil, &ErrTenantConflict{Bound: bound, Verified: tenantID}
	}
	return Tenant(ctx, tenantID), nil
}
