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

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

// tenantContextKey is the context key ContextWithTenant sets.
type tenantContextKey struct{}

// allTenantsContextKey marks the context of a list of every tenant's bundles.
// Only the generator sets it, when it builds its index at the start, and only
// ListBundles reads it.
type allTenantsContextKey struct{}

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

// creationTenant returns the tenant a new bundle records. A call that is bound
// to no tenant is refused.
func creationTenant(ctx context.Context) (string, error) {
	tenantID, _ := tenantFromContext(ctx)
	if tenantID == "" {
		return "", ErrTenantRequired{}
	}
	return tenantID, nil
}

// ownedByCaller reports whether what records owner belongs to the call's
// tenant. What records no tenant belongs to no call, and a call that is bound
// to no tenant owns nothing.
func ownedByCaller(ctx context.Context, owner string) bool {
	tenantID, _ := tenantFromContext(ctx)
	return tenantID != "" && owner == tenantID
}

// requireOwnBundle returns nil for a bundle of the call's tenant. A call bound
// to no tenant is refused with ErrTenantRequired, and another tenant's bundle
// is ErrBundleNotFound. A bundle whose manifest is too damaged to name its
// tenant is refused with the error of the read, so that it is not taken for an
// absent one.
func (s *Service) requireOwnBundle(ctx context.Context, id string) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.requireOwnBundleLocked(ctx, id)
}

// requireOwnBundleLocked is requireOwnBundle for a caller that holds s.mu.
func (s *Service) requireOwnBundleLocked(ctx context.Context, id string) error {
	if _, err := creationTenant(ctx); err != nil {
		return err
	}
	bundle, err := s.getBundleLocked(id)
	if err != nil {
		var notFound ErrBundleNotFound
		if errors.As(err, &notFound) {
			return err
		}
		if owner, known := s.recordedTenant(id); known && !ownedByCaller(ctx, owner) {
			return ErrBundleNotFound{ID: id}
		}
		return err
	}
	if !ownedByCaller(ctx, bundle.TenantID) {
		return ErrBundleNotFound{ID: id}
	}
	return nil
}

// recordedTenant returns the tenant a manifest names that this build refuses to
// decode, such as one of another version. The second result is false when the
// file does not say.
func (s *Service) recordedTenant(id string) (string, bool) {
	data, err := os.ReadFile(filepath.Join(s.config.BundlePath(id), "manifest.json"))
	if err != nil {
		return "", false
	}
	var head struct {
		TenantID string `json:"tenant_id"`
	}
	if err := json.Unmarshal(data, &head); err != nil {
		return "", false
	}
	return head.TenantID, true
}

// templatesRoot returns the directory of the call's templates. A template's ID
// is chosen by its creator, so each tenant has a directory of its own and an ID
// one tenant uses is free for another.
func (s *Service) templatesRoot(ctx context.Context) (string, error) {
	tenantID, err := creationTenant(ctx)
	if err != nil {
		return "", err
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
