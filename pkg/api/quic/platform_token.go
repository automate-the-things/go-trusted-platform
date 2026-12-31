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

package quic

import (
	"context"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"

	"github.com/jeremyhahn/go-trusted-platform/pkg/tenantbind"
)

// ClaimsTokenValidator is the richer optional interface a TokenValidator may
// implement to project a validated platform token into an AuthorizedContext
// (scp -> RBAC, tenant_id -> RLS). The QUIC auth middleware type-asserts for
// it: when present, AuthenticateRequest validates via this path and stashes the
// AuthorizedContext in the request context, and AuthorizeRequest enforces the
// required scope against it. When absent, the middleware falls back to the
// bool-only ValidateToken + AuthorizationChecker path.
//
// QUIC carries the access token in a framed protocol field (req.Token), not an
// HTTP header, and has no DPoP frame, so QUIC validation is always bearer: the
// proof / htm / htu inputs to the validator are empty.
type ClaimsTokenValidator interface {
	// AuthorizeToken runs the full validator pipeline and returns the projected
	// AuthorizedContext. When requiredPerm is empty the offline scope check is
	// skipped but the per-tenant online liveness/revocation check is still
	// enforced. QUIC authenticates with requiredPerm="" (the opcode's required
	// scope is not known until AuthorizeRequest, which then enforces it against
	// the stored AuthorizedContext), so liveness runs on every request path.
	AuthorizeToken(ctx context.Context, token, requiredPerm, dpopProof, htm, htu string) (*platformtoken.AuthorizedContext, error)
}

// authorizedContextKeyType is the context key for the validated AuthorizedContext.
type authorizedContextKeyType struct{}

var authorizedContextKey = authorizedContextKeyType{}

// ContextWithAuthorizedContext stores the validated AuthorizedContext in ctx so
// downstream handlers enforce scp -> RBAC and tenant_id -> RLS uniformly with
// the other transports. A ctx already bound to another tenant than authCtx's
// is answered cancelled, with the tenantbind.ErrTenantConflict as its cause, so
// nothing runs on it; a transport that can answer the refusal uses
// BindAuthorizedContext.
func ContextWithAuthorizedContext(ctx context.Context, authCtx *platformtoken.AuthorizedContext) context.Context {
	bound, err := BindAuthorizedContext(ctx, authCtx)
	if err != nil {
		refused, cancel := context.WithCancelCause(context.WithValue(ctx, authorizedContextKey, authCtx))
		cancel(err)
		return refused
	}
	return bound
}

// BindAuthorizedContext stores the validated AuthorizedContext in ctx and
// binds its tenant, the one the request acts for: go-quicbaas v0.16.2 services
// refuse a call with no tenant bound. It refuses a ctx an earlier layer bound
// to another tenant (tenantbind.Caller).
func BindAuthorizedContext(ctx context.Context, authCtx *platformtoken.AuthorizedContext) (context.Context, error) {
	if authCtx != nil {
		bound, err := tenantbind.Caller(ctx, authCtx.TenantID)
		if err != nil {
			return nil, err
		}
		ctx = bound
	}
	return context.WithValue(ctx, authorizedContextKey, authCtx), nil
}

// AuthorizedContextFromContext retrieves the validated AuthorizedContext.
func AuthorizedContextFromContext(ctx context.Context) (*platformtoken.AuthorizedContext, bool) {
	authCtx, ok := ctx.Value(authorizedContextKey).(*platformtoken.AuthorizedContext)
	return authCtx, ok
}

// TenantAuthorizationChecker is an AuthorizationChecker that also names the
// tenant it decided in. The token of such a request carries no grant, so this
// is how a handler learns the caller's verified tenant.
type TenantAuthorizationChecker interface {
	AuthorizationChecker
	CheckTenantPermission(ctx context.Context, token, resource, action string) (tenantID string, allowed bool, err error)
}

// pepDecision is what the IAM PEP allowed a token: scope in the tenant
// tenantID.
type pepDecision struct{ tenantID, scope string }

// pepDecisionKey is the context key of a pepDecision.
type pepDecisionKey struct{}

// contextWithPEPDecision records that the IAM PEP allowed this request's token
// scope in tenantID. Only the middleware that asked the PEP writes it.
func contextWithPEPDecision(ctx context.Context, tenantID, scope string) context.Context {
	return context.WithValue(ctx, pepDecisionKey{}, pepDecision{tenantID: tenantID, scope: scope})
}

// PEPTenantForScope returns the tenant in which the IAM PEP allowed this
// request's token scope; ok is false when it allowed another scope, or none,
// or named no tenant.
func PEPTenantForScope(ctx context.Context, scope string) (string, bool) {
	decision, ok := ctx.Value(pepDecisionKey{}).(pepDecision)
	if !ok || scope == "" || decision.scope != scope || decision.tenantID == "" {
		return "", false
	}
	return decision.tenantID, true
}

// tokenAuthorizedContext returns the AuthorizedContext only when a platform
// token produced it. A peer authenticated by its client certificate alone
// carries an AuthorizedContext too, under the same key, but no token; an
// operation that needs a token's grant reads it through here.
func tokenAuthorizedContext(ctx context.Context) *platformtoken.AuthorizedContext {
	if token, ok := TokenFromContext(ctx); !ok || token == "" {
		return nil
	}
	authCtx, ok := AuthorizedContextFromContext(ctx)
	if !ok {
		return nil
	}
	return authCtx
}

// scopeForOperation maps a QUIC resource/action permission pair to the platform
// token scope convention: the qrdb-canonical colon "resource:action" (e.g.
// "dns:write"). This is the QUIC projection of the operation catalog
// (opcode_permissions.go) onto the platform scope catalog, which matches the scp claim the broker mints from
// a subject's qrdb-resolved permissions.
func scopeForOperation(resource, action string) string {
	if resource == "" || action == "" {
		return ""
	}
	return resource + ":" + action
}
