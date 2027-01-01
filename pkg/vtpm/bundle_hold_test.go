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
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// endsWhenItWaits is a context that ends at the moment a call waits on it. A
// call that waits for a bundle fails with context.Canceled, and one that does
// not wait runs as with any other context, so no test needs a clock.
type endsWhenItWaits struct {
	context.Context
	cancel context.CancelFunc
}

func (c endsWhenItWaits) Done() <-chan struct{} {
	c.cancel()
	return c.Context.Done()
}

func waitingEnds(parent context.Context) context.Context {
	ctx, cancel := context.WithCancel(parent)
	return endsWhenItWaits{Context: ctx, cancel: cancel}
}

// packageOf returns the package of a bundle "vm-1" that belongs to the tenant.
func packageOf(t *testing.T, tenant string) []byte {
	t.Helper()
	source := newTenantTestService(t)
	writeTenantManifest(t, source.config.BundlePath("vm-1"), "vm-1", tenant, BundleModePreAssigned)
	var archive bytes.Buffer
	require.NoError(t, source.ExportBundle(ContextWithTenant(context.Background(), tenant), "vm-1", &archive))
	return archive.Bytes()
}

// Between the check of the owner and the use of the bundle, the bundle is
// deleted and the same ID is imported by another tenant. Each verb keeps the
// bundle it checked.
func TestService_BundleStaysInPlaceWhileItIsUsed(t *testing.T) {
	owner, other := tenantCtx(), ContextWithTenant(context.Background(), "tenant-b")
	foreign := packageOf(t, "tenant-b")

	for name := range bundleVerbs(newTenantTestService(t), owner, "vm-1") {
		if name == "get" || name == "delete" { // one step each
			continue
		}
		t.Run(name, func(t *testing.T) {
			svc := newTenantTestService(t)
			writeTenantManifest(t, svc.config.BundlePath("vm-1"), "vm-1", testTenant, BundleModePreAssigned)
			held := 0
			svc.onHold = func(id string) {
				held++
				svc.onHold = nil
				assert.Equal(t, "vm-1", id)
				assert.ErrorIs(t, svc.DeleteBundle(waitingEnds(owner), id), context.Canceled)
				assert.ErrorIs(t, svc.DeleteBundle(waitingEnds(other), id), ErrBundleNotFound{ID: id},
					"another tenant does not wait for the owner")
				_, err := svc.ImportBundle(other, bytes.NewReader(foreign))
				assert.ErrorIs(t, err, ErrBundleAlreadyExists{ID: id})
				bundle, err := svc.GetBundle(owner, id)
				if assert.NoError(t, err) {
					assert.Equal(t, testTenant, bundle.TenantID)
				}
			}

			err := bundleVerbs(svc, owner, "vm-1")[name]()
			assert.NotErrorIs(t, err, ErrBundleNotFound{ID: "vm-1"})
			assert.Equal(t, 1, held)

			require.NoError(t, svc.DeleteBundle(owner, "vm-1"), "the verb gave the bundle back")
			assert.Empty(t, svc.holds.byID)
		})
	}
}

// A publication waits for the calls that use the ID, and publishes nothing when
// its caller gives up.
func TestService_ImportWaitsForTheBundleInUse(t *testing.T) {
	svc := newTenantTestService(t)
	archive := packageOf(t, testTenant)
	release, err := svc.holds.take(context.Background(), "vm-1", 1)
	require.NoError(t, err)

	_, err = svc.ImportBundle(waitingEnds(tenantCtx()), bytes.NewReader(archive))
	require.ErrorIs(t, err, context.Canceled)
	assert.NoDirExists(t, svc.config.BundlePath("vm-1"))

	release()
	_, err = svc.ImportBundle(tenantCtx(), bytes.NewReader(archive))
	require.NoError(t, err)
	staged, err := filepath.Glob(filepath.Join(svc.config.BundlesDir(), importStagingPrefix+"*"))
	require.NoError(t, err)
	assert.Empty(t, staged)
}

// A call that waited looks at the owner again: the ID may be another tenant's
// by then.
func TestService_OwnerIsCheckedAgainAfterAWait(t *testing.T) {
	svc := newTenantTestService(t)
	path := svc.config.BundlePath("vm-1")
	writeTenantManifest(t, path, "vm-1", testTenant, BundleModePreAssigned)
	release, err := svc.holds.take(context.Background(), "vm-1", bundleAlone)
	require.NoError(t, err)

	// The bundle changes its owner at the moment the export waits for it.
	swapped := onWait{Context: tenantCtx(), once: new(sync.Once), do: func() {
		writeTenantManifest(t, path, "vm-1", "tenant-b", BundleModePreAssigned)
		release()
	}}
	var archive bytes.Buffer
	assert.ErrorIs(t, svc.ExportBundle(swapped, "vm-1", &archive), ErrBundleNotFound{ID: "vm-1"})
	assert.Zero(t, archive.Len())
}

// onWait is a context that does one thing when a call waits on it.
type onWait struct {
	context.Context
	once *sync.Once
	do   func()
}

func (c onWait) Done() <-chan struct{} {
	c.once.Do(c.do)
	return c.Context.Done()
}

// Calls of two tenants on one ID, with deletes and imports between them: each
// export is a whole bundle of its caller, or the bundle is not there.
func TestService_ExportsBesideDeletesAndImports(t *testing.T) {
	svc := newTenantTestService(t)
	var calls sync.WaitGroup
	for _, tenant := range []string{"tenant-a", "tenant-b"} {
		ctx, archive := ContextWithTenant(context.Background(), tenant), packageOf(t, tenant)
		for range 2 {
			calls.Go(func() {
				for range 20 {
					_, err := svc.ImportBundle(ctx, bytes.NewReader(archive))
					var exists ErrBundleAlreadyExists
					assert.True(t, err == nil || errors.As(err, &exists), "import: %v", err)

					var exported bytes.Buffer
					err = svc.ExportBundle(ctx, "vm-1", &exported)
					if err == nil {
						_, err = newTenantTestService(t).ImportBundle(ctx, &exported)
						assert.NoError(t, err, "the export is the caller's bundle")
					} else {
						assert.ErrorIs(t, err, ErrBundleNotFound{ID: "vm-1"})
					}
					err = svc.DeleteBundle(ctx, "vm-1")
					assert.True(t, err == nil || errors.Is(err, ErrBundleNotFound{ID: "vm-1"}), "delete: %v", err)
				}
			})
		}
	}
	calls.Wait()
	assert.Empty(t, svc.holds.byID)
}
