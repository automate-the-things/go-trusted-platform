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

package grpc

import (
	"context"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"
	"google.golang.org/grpc/metadata"

	"github.com/jeremyhahn/go-trusted-platform/pkg/tenantbind"
)

// DPoPMetadataKey is the lowercase gRPC metadata key carrying an RFC 9449 DPoP
// proof JWT. gRPC normalizes metadata keys to lowercase, so callers send the
// proof under "dpop".
const DPoPMetadataKey = "dpop"

// ClaimsTokenValidator is the richer optional interface a TokenValidator may
// implement to project a validated platform token into an AuthorizedContext
// (scp -> RBAC, tenant_id -> RLS). The OIDC interceptors type-assert for it:
// when present, they validate via this path and stash the AuthorizedContext in
// the request context; when absent, they fall back to the bool-only
// ValidateToken path (the legacy QuicBaaS / platform-JWT adapter). This keeps
// the cutover additive — existing validators continue to work unchanged.
type ClaimsTokenValidator interface {
	// AuthorizeToken runs the full validator pipeline (signature/iss/aud/exp,
	// DPoP when sender-constrained, offline scope enforcement of requiredPerm,
	// and per-tenant online liveness) and returns the projected
	// AuthorizedContext. When requiredPerm is empty the scope check is skipped
	// but liveness is still enforced. It returns a typed error the interceptor
	// maps to Unauthenticated (auth/liveness failures) or PermissionDenied
	// (scope denied).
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

// dpopProofFromContext extracts a DPoP proof from incoming gRPC metadata, if
// present. gRPC has no HTTP request line, so DPoP htm/htu cannot be bound to a
// real method/URL; the proof is best-effort and only used when the validator
// supports it (mirroring the HTTP path's optional DPoP behavior).
func dpopProofFromContext(ctx context.Context) string {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return ""
	}
	values := md.Get(DPoPMetadataKey)
	if len(values) == 0 {
		return ""
	}
	return values[0]
}
