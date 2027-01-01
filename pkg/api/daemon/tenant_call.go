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
	"errors"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	qbiam "github.com/jeremyhahn/go-quicbaas/pkg/iam"
	quicbaas "github.com/jeremyhahn/go-quicbaas/sdk/go"
	sdktransport "github.com/jeremyhahn/go-quicbaas/sdk/go/transport"
)

// tenantNamespace is the first path segment under which QuicBaaS keeps the
// names of every tenant but the system tenant: tenant/<id>/<name>. The system
// tenant's names carry no such prefix.
const tenantNamespace = "tenant"

// ErrTenantCallRefused reports a call that tenantCall or its scope refused
// before it reached QuicBaaS. The adapters answer it with its own code.
type ErrTenantCallRefused struct {
	Code   codes.Code
	Reason string
}

func (e ErrTenantCallRefused) Error() string {
	return e.Reason
}

// GRPCStatus returns the refusal as a gRPC status.
func (e ErrTenantCallRefused) GRPCStatus() *status.Status {
	return status.New(e.Code, e.Reason)
}

// callErrorCode returns the refusal's code, or fallback for an error that is
// not a refusal.
func callErrorCode(err error, fallback codes.Code) codes.Code {
	var refused ErrTenantCallRefused
	if errors.As(err, &refused) {
		return refused.Code
	}
	return fallback
}

// tenantScope says which names a call bound by tenantCall may give.
type tenantScope struct {
	system bool
}

// tenantCall binds a call to the caller's tenant. The tenant comes from the
// verified identity and from nothing the request says. The configured system
// tenant is bound under the name QuicBaaS knows it by, and the local operator
// on the Unix socket acts in it. A caller without a tenant is refused.
func tenantCall(ctx context.Context, systemTenant string) (context.Context, tenantScope, error) {
	tenantID, err := callTenant(ctx, systemTenant)
	if err != nil {
		return nil, tenantScope{}, err
	}
	if tenantID == systemTenant {
		return bindTenant(ctx, quicbaas.SystemTenantID), tenantScope{system: true}, nil
	}
	return bindTenant(ctx, tenantID), tenantScope{}, nil
}

// callTenant returns the tenant a call acts in, by the rule of tenantCall. The
// system tenant is returned under its configured name.
func callTenant(ctx context.Context, systemTenant string) (string, error) {
	tenantID, bound := callerTenant(ctx)
	if !bound {
		if err := admitUnboundCaller(ctx); err != nil {
			refused := status.Convert(err)
			return "", ErrTenantCallRefused{Code: refused.Code(), Reason: refused.Message()}
		}
		tenantID = systemTenant
	}
	if tenantID == "" {
		return "", ErrTenantCallRefused{Code: codes.PermissionDenied, Reason: "the caller has no tenant"}
	}
	// QuicBaaS reads this name as its system tenant, which the caller is not.
	if tenantID != systemTenant && quicbaas.IsSystemTenant(tenantID) {
		return "", ErrTenantCallRefused{Code: codes.PermissionDenied, Reason: "the caller's tenant is not the system tenant"}
	}
	return tenantID, nil
}

// tenantNameCall binds a call that gives one name, and refuses a name outside
// the caller's scope.
func tenantNameCall(ctx context.Context, systemTenant, name string) (context.Context, error) {
	bound, scope, err := tenantCall(ctx, systemTenant)
	if err != nil {
		return nil, err
	}
	if err := scope.check(name); err != nil {
		return nil, err
	}
	return bound, nil
}

// bindTenant sets the tenant where the embedded service reads it and where the
// SDK's remote transports read it.
func bindTenant(ctx context.Context, tenantID string) context.Context {
	return sdktransport.ContextWithTenant(qbiam.ContextWithTenant(ctx, tenantID), tenantID)
}

// admits reports whether name stays inside the scope. A name with a relative
// segment is in no scope. A name in the tenant namespace belongs to that
// tenant, so the system tenant's scope does not hold it.
func (s tenantScope) admits(name string) bool {
	if hasRelativeSegment(name) {
		return false
	}
	first, _, _ := strings.Cut(strings.TrimLeft(name, "/"), "/")
	return !s.system || first != tenantNamespace
}

// hasRelativeSegment reports whether a path has a "." or ".." segment.
func hasRelativeSegment(path string) bool {
	for _, segment := range strings.Split(path, "/") {
		if segment == "." || segment == ".." {
			return true
		}
	}
	return false
}

// check answers a name outside the scope as one that does not exist.
func (s tenantScope) check(name string) error {
	if s.admits(name) {
		return nil
	}
	return ErrTenantCallRefused{Code: codes.NotFound, Reason: "not found"}
}

// filter returns the names inside the scope, in the order given.
func (s tenantScope) filter(names []string) []string {
	kept := make([]string, 0, len(names))
	for _, name := range names {
		if s.admits(name) {
			kept = append(kept, name)
		}
	}
	return kept
}
