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

package vtpm

import "context"

// tenantContextKey is the context key ContextWithTenant sets.
type tenantContextKey struct{}

// ContextWithTenant binds the calls made with the returned context to one
// tenant. The transport takes tenantID from the caller's verified identity and
// from nothing the request says. What the service creates for the call records
// this tenant, and a bundle or template of another tenant is not found.
func ContextWithTenant(ctx context.Context, tenantID string) context.Context {
	return context.WithValue(ctx, tenantContextKey{}, tenantID)
}

// tenantFromContext returns the tenant a call is bound to. The second result
// is false for a call that ContextWithTenant did not bind.
func tenantFromContext(ctx context.Context) (string, bool) {
	tenantID, bound := ctx.Value(tenantContextKey{}).(string)
	return tenantID, bound
}

// creationTenant returns the tenant a new bundle records. A call bound to an
// empty tenant is refused.
func creationTenant(ctx context.Context) (string, error) {
	tenantID, bound := tenantFromContext(ctx)
	if bound && tenantID == "" {
		return "", ErrTenantRequired{}
	}
	return tenantID, nil
}

// ownedByCaller reports whether what records owner belongs to the call's
// tenant. A bound call never owns what records no tenant.
func ownedByCaller(ctx context.Context, owner string) bool {
	tenantID, bound := tenantFromContext(ctx)
	if !bound {
		return true
	}
	return tenantID != "" && owner == tenantID
}

// requireOwnBundle answers ErrBundleNotFound for a bundle that is not the
// call's tenant's, one whose owner cannot be read included.
func (s *Service) requireOwnBundle(ctx context.Context, id string) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.requireOwnBundleLocked(ctx, id)
}

// requireOwnBundleLocked is requireOwnBundle for a caller that holds s.mu.
func (s *Service) requireOwnBundleLocked(ctx context.Context, id string) error {
	if _, bound := tenantFromContext(ctx); !bound {
		return nil
	}
	bundle, err := s.getBundleLocked(id)
	if err != nil || !ownedByCaller(ctx, bundle.TenantID) {
		return ErrBundleNotFound{ID: id}
	}
	return nil
}

// templatesRoot returns the directory of the call's templates. A template's ID
// is chosen by its creator, so each tenant has a directory of its own and an ID
// one tenant uses is free for another.
func (s *Service) templatesRoot(ctx context.Context) (string, error) {
	tenantID, bound := tenantFromContext(ctx)
	if !bound {
		return s.config.TemplatesDir(), nil
	}
	if tenantID == "" {
		return "", ErrTenantRequired{}
	}
	return confinedPath(s.config.TemplatesDir(), tenantID)
}

// templatePath returns the directory of one of the call's templates.
func (s *Service) templatePath(ctx context.Context, id string) (string, error) {
	if err := validateTemplateID(id); err != nil {
		return "", err
	}
	root, err := s.templatesRoot(ctx)
	if err != nil {
		return "", err
	}
	path, err := confinedPath(root, id)
	if err != nil {
		return "", ErrInvalidTemplateID{ID: id, Reason: "must stay inside the templates dir"}
	}
	return path, nil
}
