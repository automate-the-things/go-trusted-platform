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
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/sync/semaphore"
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
	if err := s.mu.RLockContext(ctx); err != nil {
		return err
	}
	defer s.mu.RUnlock()
	return s.requireOwnBundleLocked(ctx, id)
}

// binding returns the binding that names exactly this bundle.
func (b *Bundle) binding() BundleBinding {
	binding := BundleBinding{BundleID: b.ID, TenantID: b.TenantID}
	if b.Manifest != nil {
		binding.Generation = b.Manifest.Generation
	}
	return binding
}

// bundleHolds are the bundles that calls of the service use at the moment. A
// bundle is used by several calls at once, and a call that removes or publishes
// it has it alone. The zero value holds nothing.
type bundleHolds struct {
	mu   sync.Mutex
	byID map[string]*bundleHold
}

// bundleHold is the hold on one bundle. Calls counts the calls that have it or
// wait for it, and the last of them drops the entry.
type bundleHold struct {
	uses  *semaphore.Weighted
	calls int
}

// bundleAlone is the weight of a call that has the bundle alone. A call that
// shares it has weight 1.
const bundleAlone = math.MaxInt64

// take waits until the bundle is free for a call of this weight and returns
// the function that gives it back. It ends with the error of ctx when ctx ends
// before that.
func (h *bundleHolds) take(ctx context.Context, id string, weight int64) (func(), error) {
	h.mu.Lock()
	hold := h.byID[id]
	if hold == nil {
		hold = &bundleHold{uses: semaphore.NewWeighted(bundleAlone)}
		if h.byID == nil {
			h.byID = make(map[string]*bundleHold)
		}
		h.byID[id] = hold
	}
	hold.calls++
	h.mu.Unlock()

	leave := func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if hold.calls--; hold.calls == 0 {
			delete(h.byID, id)
		}
	}
	// A bundle that is free is taken whatever the state of ctx.
	if !hold.uses.TryAcquire(weight) {
		if err := hold.uses.Acquire(ctx, weight); err != nil {
			leave()
			return nil, err
		}
	}
	return func() {
		hold.uses.Release(weight)
		leave()
	}, nil
}

// holdOwnBundle is requireOwnBundle whose answer stays true until the returned
// function is called: no delete and no import changes the bundle before that.
// It is taken before s.mu and never by a caller that holds s.mu. A call for a
// bundle it does not own is refused at once, so that it neither waits for the
// owner's calls nor keeps them waiting.
func (s *Service) holdOwnBundle(ctx context.Context, id string, weight int64) (func(), error) {
	if err := s.requireOwnBundle(ctx, id); err != nil {
		return nil, err
	}
	release, err := s.holds.take(ctx, id, weight)
	if err != nil {
		return nil, err
	}
	// The bundle may have been replaced while this call waited.
	if err := s.requireOwnBundle(ctx, id); err != nil {
		release()
		return nil, err
	}
	if s.onHold != nil {
		s.onHold(id)
	}
	return release, nil
}

// requireOwnBundleLocked is requireOwnBundle for a caller that holds s.mu.
func (s *Service) requireOwnBundleLocked(ctx context.Context, id string) error {
	if _, err := creationTenant(ctx); err != nil {
		return err
	}
	if !isBundleID(id) {
		return ErrBundleNotFound{ID: id}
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

// isPathComponent reports whether id is exactly one component of a path in the
// one spelling it has: "./vm" and "vm/" name the same folder as "vm".
func isPathComponent(id string) bool {
	return id != "" && id != "." && id != ".." && !strings.ContainsAny(id, `/\`) &&
		filepath.IsLocal(id) && filepath.Base(id) == id
}

// isBundleID reports whether id can name a bundle. The folder of a bundle and
// its running instance are both found by this ID, so every other spelling of
// the folder is no bundle. Neither is a folder an import still writes.
func isBundleID(id string) bool {
	return isPathComponent(id) && !strings.ContainsRune(id, 0) && !strings.HasPrefix(id, importStagingPrefix)
}

// recordedTenant returns the tenant a manifest names that this build refuses to
// decode, such as one of another version. The second result is false when the
// file does not say.
func (s *Service) recordedTenant(id string) (string, bool) {
	return manifestTenant(s.config.BundlePath(id))
}

// manifestTenant is recordedTenant for the folder of a bundle or template.
func manifestTenant(dir string) (string, bool) {
	data, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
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

// errOldTemplateFolder is the error of a tenant whose templates folder is a
// template of the layout without tenants. The operator moves that folder away.
var errOldTemplateFolder = errors.New("vtpm: the templates folder of the tenant is a template of the older layout")

// templatesRoot returns the directory of the call's templates. A template's ID
// is chosen by its creator, so each tenant has a directory of its own and an ID
// one tenant uses is free for another. A folder of the tenant's name that holds
// a manifest is itself a template of the older layout: it is no tenant's
// directory, and the error is errOldTemplateFolder.
func (s *Service) templatesRoot(ctx context.Context) (string, error) {
	tenantID, err := creationTenant(ctx)
	if err != nil {
		return "", err
	}
	root, err := confinedPath(s.config.TemplatesDir(), tenantID)
	if err != nil {
		return "", err
	}
	// A template may have the ID manifest.json, and its folder is no manifest.
	info, err := os.Lstat(filepath.Join(root, "manifest.json"))
	if err != nil && !isAbsent(err) {
		return "", &WrappedError{Msg: "failed to read the templates folder", Err: err}
	}
	if err == nil && !info.IsDir() {
		return "", errOldTemplateFolder
	}
	return root, nil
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
