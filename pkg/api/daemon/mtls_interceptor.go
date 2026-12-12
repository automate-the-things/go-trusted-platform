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

package daemon

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"slices"
	"strings"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	grpcapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/grpc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/auth"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// contextKey is a private type for context keys to avoid collisions.
type contextKey string

const (
	// ContextKeyIdentity is the context key for the authenticated mTLS identity.
	ContextKeyIdentity contextKey = "mtls-identity"
)

// MTLSInterceptorConfig holds configuration for the mTLS interceptor.
type MTLSInterceptorConfig struct {
	// Authenticator performs certificate validation and identity extraction.
	Authenticator auth.Authenticator

	// Logger for interceptor operations.
	Logger *logging.Logger

	// SkipMethods lists gRPC method names that bypass mTLS authentication.
	// Health check endpoints are typically skipped.
	SkipMethods []string

	// PEP decides the catalog permission of mtlsPermissionCheckedMethods for
	// the certificate's principal. A nil PEP denies those methods.
	PEP quicbaassdk.IAMPEPClient
}

// mtlsPermissionCheckedMethods are the RPCs the mTLS interceptor authorizes
// against the method catalog (grpcapi.ScopeForMethod) before dispatch: the
// tenant barrier mutations, whose handlers check only the tenant binding
// (docs/SPEC.md, IAM clean-up: mTLS interceptors run no per-method check).
var mtlsPermissionCheckedMethods = []string{
	"/platform.v1.TenantService/SealTenantBarrier",
	"/platform.v1.TenantService/UnsealTenantBarrier",
	"/platform.v1.TenantService/RotateTenantDEK",
}

// authorizeMTLSMethod enforces the catalog permission of a checked method for
// the authenticated certificate principal.
func authorizeMTLSMethod(ctx context.Context, cfg *MTLSInterceptorConfig, fullMethod string) error {
	if !slices.Contains(mtlsPermissionCheckedMethods, fullMethod) {
		return nil
	}
	resource, action, _ := strings.Cut(grpcapi.ScopeForMethod(fullMethod), ":")
	identity := IdentityFromContext(ctx)
	if identity == nil {
		return status.Error(codes.PermissionDenied, "mtls: no authenticated principal")
	}
	allowed, err := checkPrincipalPermission(ctx, cfg.PEP, &tokenPrincipal{
		Subject:  identity.ID,
		TenantID: identity.TenantID,
	}, resource, action)
	if err != nil {
		return status.Errorf(codes.PermissionDenied, "mtls: %s:%s not authorized: %v", resource, action, err)
	}
	if !allowed {
		return status.Errorf(codes.PermissionDenied, "mtls: principal lacks %s:%s", resource, action)
	}
	return nil
}

// ErrMTLSNoPeerInfo indicates no peer info was found in the gRPC context.
type ErrMTLSNoPeerInfo struct{}

func (e ErrMTLSNoPeerInfo) Error() string {
	return "mtls: no peer info in context"
}

// ErrMTLSNoTLSInfo indicates TLS info was not available in peer state.
type ErrMTLSNoTLSInfo struct{}

func (e ErrMTLSNoTLSInfo) Error() string {
	return "mtls: no TLS info in peer state"
}

// ErrMTLSNoCertificates indicates no client certificates were presented.
type ErrMTLSNoCertificates struct{}

func (e ErrMTLSNoCertificates) Error() string {
	return "mtls: no client certificates presented"
}

// MTLSUnaryInterceptor returns a gRPC unary server interceptor that validates
// client certificates via mTLS and attaches the extracted identity to the context.
func MTLSUnaryInterceptor(cfg *MTLSInterceptorConfig) grpc.UnaryServerInterceptor {
	skipMap := buildSkipMap(cfg.SkipMethods)

	return func(
		ctx context.Context,
		req interface{},
		info *grpc.UnaryServerInfo,
		handler grpc.UnaryHandler,
	) (interface{}, error) {
		// Skip authentication for exempt methods
		if _, ok := skipMap[info.FullMethod]; ok {
			return handler(ctx, req)
		}

		// Extract and validate client certificate
		enrichedCtx, err := authenticateFromPeer(ctx, cfg)
		if err != nil {
			return nil, err
		}
		if err := authorizeMTLSMethod(enrichedCtx, cfg, info.FullMethod); err != nil {
			return nil, err
		}

		return handler(enrichedCtx, req)
	}
}

// MTLSStreamInterceptor returns a gRPC stream server interceptor that validates
// client certificates via mTLS and attaches the extracted identity to the context.
func MTLSStreamInterceptor(cfg *MTLSInterceptorConfig) grpc.StreamServerInterceptor {
	skipMap := buildSkipMap(cfg.SkipMethods)

	return func(
		srv interface{},
		ss grpc.ServerStream,
		info *grpc.StreamServerInfo,
		handler grpc.StreamHandler,
	) error {
		// Skip authentication for exempt methods
		if _, ok := skipMap[info.FullMethod]; ok {
			return handler(srv, ss)
		}

		// Extract and validate client certificate
		enrichedCtx, err := authenticateFromPeer(ss.Context(), cfg)
		if err != nil {
			return err
		}

		// Wrap the stream with the enriched context
		wrappedStream := &mtlsServerStream{
			ServerStream: ss,
			ctx:          enrichedCtx,
		}

		return handler(srv, wrappedStream)
	}
}

// authenticateFromPeer extracts the client certificate from the gRPC peer state,
// validates it using the Authenticator, and returns an enriched context with the identity.
func authenticateFromPeer(ctx context.Context, cfg *MTLSInterceptorConfig) (context.Context, error) {
	// Extract peer from context
	p, ok := peer.FromContext(ctx)
	if !ok {
		if cfg.Logger != nil {
			cfg.Logger.Debug("mtls: no peer info in context")
		}
		return nil, status.Error(codes.Unauthenticated, ErrMTLSNoPeerInfo{}.Error())
	}

	// Extract TLS info from peer
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok {
		if cfg.Logger != nil {
			cfg.Logger.Debug("mtls: peer auth info is not TLS")
		}
		return nil, status.Error(codes.Unauthenticated, ErrMTLSNoTLSInfo{}.Error())
	}

	// Get verified client certificates
	certs := extractClientCerts(tlsInfo.State)
	if len(certs) == 0 {
		if cfg.Logger != nil {
			cfg.Logger.Debug("mtls: no client certificates in TLS state")
		}
		return nil, status.Error(codes.Unauthenticated, ErrMTLSNoCertificates{}.Error())
	}

	// Authenticate the leaf certificate
	identity, err := cfg.Authenticator.Authenticate(ctx, certs[0])
	if err != nil {
		if cfg.Logger != nil {
			cfg.Logger.Debug("mtls: authentication failed", "error", err)
		}
		return nil, status.Errorf(codes.Unauthenticated, "mtls: %v", err)
	}

	if cfg.Logger != nil {
		cfg.Logger.Debugf("mtls: authenticated %s (tenant: %s)", identity.ID, identity.TenantID)
	}

	// Attach identity to context
	return context.WithValue(ctx, ContextKeyIdentity, identity), nil
}

// extractClientCerts returns client certificates from TLS connection state.
// It first checks VerifiedChains (populated when ClientAuth includes verification),
// then falls back to PeerCertificates.
func extractClientCerts(state tls.ConnectionState) []*x509.Certificate {
	// Prefer verified chains (set when RequireAndVerifyClientCert is used)
	if len(state.VerifiedChains) > 0 && len(state.VerifiedChains[0]) > 0 {
		return state.VerifiedChains[0]
	}
	// Fall back to peer certificates
	return state.PeerCertificates
}

// IdentityFromContext extracts the mTLS identity from the context.
// Returns nil if no identity is present.
func IdentityFromContext(ctx context.Context) *auth.Identity {
	val := ctx.Value(ContextKeyIdentity)
	if val == nil {
		return nil
	}
	identity, ok := val.(*auth.Identity)
	if !ok {
		return nil
	}
	return identity
}

// buildSkipMap converts a slice of method names to a map for O(1) lookup.
func buildSkipMap(methods []string) map[string]struct{} {
	m := make(map[string]struct{}, len(methods))
	for _, method := range methods {
		m[method] = struct{}{}
	}
	return m
}

// mtlsServerStream wraps grpc.ServerStream to override Context() with the
// enriched context containing the mTLS identity.
type mtlsServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

// Context returns the enriched context with the mTLS identity.
func (s *mtlsServerStream) Context() context.Context {
	return s.ctx
}
