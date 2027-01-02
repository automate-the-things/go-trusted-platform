// Copyright (c) 2025 Jeremy Hahn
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

package mcp

import (
	"context"
	"strings"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"
)

// ClaimsAuthManager is the richer optional interface an AuthManager may
// implement to project a validated platform token into an AuthorizedContext
// (scp -> RBAC, tenant_id -> RLS). The AuthorizationChecker type-asserts the
// configured AuthManager for it: when present, CheckToolAuthorization validates
// the token, stashes the AuthorizedContext, and enforces the tool's required
// scope against it. When absent, it falls back to the legacy
// AuthManager.ValidateToken + AuthorizationService.CheckPermission path.
//
// MCP carries the bearer token over its transport (HTTP Authorization header
// for the HTTP transport); DPoP binding follows the HTTP path's optional rule
// and is supplied via dpopProof when available.
type ClaimsAuthManager interface {
	// AuthorizeToken runs the full validator pipeline (signature/iss/aud/exp,
	// DPoP when sender-constrained, offline scope enforcement of requiredPerm,
	// and per-tenant online liveness) and returns the projected
	// AuthorizedContext. When requiredPerm is empty the scope check is skipped
	// but liveness is still enforced.
	AuthorizeToken(ctx context.Context, token, requiredPerm, dpopProof, htm, htu string) (*platformtoken.AuthorizedContext, error)
}

// authorizedContextKeyType is the context key for the validated AuthorizedContext.
type authorizedContextKeyType struct{}

var authorizedContextKey = authorizedContextKeyType{}

// ContextWithAuthorizedContext stores the validated AuthorizedContext in ctx so
// MCP tool handlers enforce scp -> RBAC and tenant_id -> RLS uniformly with the
// other transports.
func ContextWithAuthorizedContext(ctx context.Context, authCtx *platformtoken.AuthorizedContext) context.Context {
	return context.WithValue(ctx, authorizedContextKey, authCtx)
}

// AuthorizedContextFromContext retrieves the validated AuthorizedContext.
func AuthorizedContextFromContext(ctx context.Context) (*platformtoken.AuthorizedContext, bool) {
	authCtx, ok := ctx.Value(authorizedContextKey).(*platformtoken.AuthorizedContext)
	return authCtx, ok
}

// pepDecision is what the IAM PEP allowed a legacy-path token caller:
// permission in the tenant tenantID. An empty permission names none.
type pepDecision struct{ tenantID, permission string }

// pepDecisionKey is the context key of a pepDecision.
type pepDecisionKey struct{}

// contextWithPEPDecision records that the IAM PEP allowed a legacy-path token
// caller permission in tenantID. Only the checker that asked the PEP writes it.
func contextWithPEPDecision(ctx context.Context, tenantID, permission string) context.Context {
	return context.WithValue(ctx, pepDecisionKey{}, pepDecision{tenantID: tenantID, permission: permission})
}

// ContextWithPEPTenant records the tenant in which the IAM PEP admitted a
// legacy (bool-only) token caller, so a tool bound to a tenant rule can
// apply it: the legacy path stores no AuthorizedContext. It names no
// permission, so PEPTenantForScope never admits it.
func ContextWithPEPTenant(ctx context.Context, tenantID string) context.Context {
	return contextWithPEPDecision(ctx, tenantID, "")
}

// PEPTenantFromContext returns the tenant the IAM PEP decided in, whatever the
// permission; ok is false when none was recorded, or it is blank.
func PEPTenantFromContext(ctx context.Context) (string, bool) {
	decision, _ := ctx.Value(pepDecisionKey{}).(pepDecision)
	return decision.tenantID, decision.tenantID != ""
}

// PEPTenantForScope returns the tenant in which the IAM PEP allowed this
// caller scope; ok is false when it allowed another permission, or none, or
// named no tenant.
func PEPTenantForScope(ctx context.Context, scope string) (string, bool) {
	decision, ok := ctx.Value(pepDecisionKey{}).(pepDecision)
	if !ok || scope == "" || decision.permission != scope || decision.tenantID == "" {
		return "", false
	}
	return decision.tenantID, true
}

// scopeForToolPermission maps an MCP tool-permission string to the platform
// token scope. MCP tool permissions are already in the qrdb-canonical colon
// "<svc>:<verb>" form (e.g. "dns:write"), which is now the platform scope
// vocabulary verbatim, so a well-formed permission passes through unchanged
// (the previous colon->dot conversion is removed). An empty or malformed
// permission means no scope is required.
func scopeForToolPermission(permission string) string {
	if permission == "" {
		return ""
	}
	parts := strings.SplitN(permission, ":", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return ""
	}
	return permission
}
