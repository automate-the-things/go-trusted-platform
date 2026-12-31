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

	quicbaasauth "github.com/jeremyhahn/go-quicbaas/pkg/auth"
	"github.com/jeremyhahn/go-quicbaas/pkg/interfaces"
	quicbaas "github.com/jeremyhahn/go-quicbaas/sdk/go"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"

	"github.com/jeremyhahn/go-trusted-platform/pkg/tenantbind"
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

// bindCallerTenant binds the tenant authorization verified for the caller
// on ctx: the AuthorizedContext's tenant (token claims or a verified peer
// certificate), else the tenant the IAM PEP admitted a legacy token caller
// in. A ctx already bound to another tenant is refused (tenantbind.Caller).
// With no verified tenant ctx is left as it is, so a tenant-scoped service
// refuses the call rather than reading the absence as system reach.
func bindCallerTenant(ctx context.Context) (context.Context, error) {
	if authCtx, ok := AuthorizedContextFromContext(ctx); ok && authCtx != nil && authCtx.TenantID != "" {
		return tenantbind.Caller(ctx, authCtx.TenantID)
	}
	if tenantID, ok := PEPTenantFromContext(ctx); ok {
		return tenantbind.Caller(ctx, tenantID)
	}
	return ctx, nil
}

// subjectAuthorizedResource is the tool permission resource whose quicbaas
// service authorizes the caller as the authenticated Subject: the KMS
// service checks each key's authorization against it (kms_authz in
// go-quicbaas pkg/service). The services behind other tools decide on the
// bound tenant, as the gRPC and QUIC transports bind only the tenant; a
// Subject bound for them changes the library's decision (IAM refuses user
// calls that carry roles).
const subjectAuthorizedResource = "kms"

// bindToolCaller binds what the service behind a tool authorizes the
// verified caller by: the tenant for every tool, and the quicbaas Subject
// for the tools whose permission names the subject-authorized resource.
func bindToolCaller(ctx context.Context, permission string) (context.Context, error) {
	if resource, _, ok := permissionResourceAction(quicbaas.Permission(permission)); ok && resource == subjectAuthorizedResource {
		ctx = bindCallerSubject(ctx)
	}
	return bindCallerTenant(ctx)
}

// bindCallerSubject binds the AuthorizedContext authentication verified as
// the authenticated quicbaas Subject, the principal the in-process KMS
// service checks a key's authorization against. It reads only the verified
// AuthorizedContext: with none, or one that names no subject, ctx is left
// as it is and the service refuses the call. An authenticated Subject
// already on ctx is kept.
func bindCallerSubject(ctx context.Context) context.Context {
	if bound, ok := quicbaasauth.SubjectFromContext(ctx); ok && bound.Authenticated {
		return ctx
	}
	authCtx, ok := AuthorizedContextFromContext(ctx)
	if !ok || authCtx == nil || authCtx.Subject == "" {
		return ctx
	}
	username := authCtx.Username
	if username == "" {
		username = authCtx.Subject
	}
	return quicbaasauth.SubjectIntoContext(ctx, interfaces.Subject{
		ID:            authCtx.Subject,
		Username:      username,
		TenantID:      authCtx.TenantID,
		Roles:         append([]string(nil), authCtx.Roles...),
		Authenticated: true,
		IDKind:        quicbaasauth.SubjectIDKindOf(authCtx.Subject),
		UserID:        authCtx.UserID,
	})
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
