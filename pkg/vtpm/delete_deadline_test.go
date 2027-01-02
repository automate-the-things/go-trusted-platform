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
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The caller of a delete gives up while the delete waits for the locks: the
// delete removes nothing, and a later one removes everything.
func TestService_DeleteAfterItsCallerGaveUpRemovesNothing(t *testing.T) {
	svc := newTenantTestService(t)
	bundle := svc.config.BundlePath("vm-1")
	template := svc.config.TemplatePath(testTenant, "base")
	writeTenantManifest(t, bundle, "vm-1", testTenant, BundleModePreAssigned)
	writeTenantManifest(t, template, "base", testTenant, BundleModeTemplate)

	deletes := map[string]func(context.Context) error{
		bundle:   func(ctx context.Context) error { return svc.DeleteBundle(ctx, "vm-1") },
		template: func(ctx context.Context) error { return svc.DeleteTemplate(ctx, "base") },
	}
	for path, remove := range deletes {
		ctx, cancel := context.WithCancel(tenantCtx())
		done := make(chan error)
		svc.mu.Lock()
		go func() { done <- remove(ctx) }()
		cancel()
		svc.mu.Unlock()
		assert.ErrorIs(t, <-done, context.Canceled, path)
		assert.FileExists(t, filepath.Join(path, "manifest.json"))
		assert.DirExists(t, filepath.Join(path, "tpm"))

		require.NoError(t, remove(tenantCtx()), path)
		assert.NoDirExists(t, path)
	}

	// The caller gives up after the bundle is held.
	writeTenantManifest(t, bundle, "vm-1", testTenant, BundleModePreAssigned)
	ctx, cancel := context.WithCancel(tenantCtx())
	svc.onHold = func(string) { cancel() }
	assert.ErrorIs(t, svc.DeleteBundle(ctx, "vm-1"), context.Canceled)
	assert.FileExists(t, filepath.Join(bundle, "manifest.json"))
}

// A delete returns as soon as its caller gives up, at each lock it waits for:
// the other call keeps the lock until the delete is back. A delete that waits
// for the lock instead never comes back.
func TestService_DeleteEndsWithItsCallerWhileTheLockIsHeld(t *testing.T) {
	svc := newTenantTestService(t)
	bundle := svc.config.BundlePath("vm-1")
	template := svc.config.TemplatePath(testTenant, "base")
	writeTenantManifest(t, bundle, "vm-1", testTenant, BundleModePreAssigned)
	writeTenantManifest(t, template, "base", testTenant, BundleModeTemplate)
	generator := &GeneratorService{vtpmService: svc, logger: svc.logger}

	deleteBundle := func(ctx context.Context) error { return svc.DeleteBundle(ctx, "vm-1") }
	deleteTemplate := func(ctx context.Context) error { return svc.DeleteTemplate(ctx, "base") }
	deleteInstance := func(ctx context.Context) error { return generator.Delete(ctx, "vm-1") }

	svc.mu.Lock()
	assert.ErrorIs(t, deleteBundle(waitingEnds(tenantCtx())), context.Canceled)
	assert.ErrorIs(t, deleteTemplate(waitingEnds(tenantCtx())), context.Canceled)
	assert.ErrorIs(t, deleteInstance(waitingEnds(tenantCtx())), context.Canceled)
	svc.mu.Unlock()

	// A reader keeps the delete waiting as a writer does.
	svc.mu.RLock()
	assert.ErrorIs(t, deleteBundle(waitingEnds(tenantCtx())), context.Canceled)
	assert.ErrorIs(t, deleteTemplate(waitingEnds(tenantCtx())), context.Canceled)
	svc.mu.RUnlock()

	// The lock is taken after the delete has the bundle to itself.
	svc.onHold = func(string) { svc.mu.Lock() }
	assert.ErrorIs(t, deleteBundle(waitingEnds(tenantCtx())), context.Canceled)
	svc.mu.Unlock()
	svc.onHold = nil

	assert.FileExists(t, filepath.Join(bundle, "manifest.json"))
	assert.FileExists(t, filepath.Join(template, "manifest.json"))
	require.NoError(t, deleteBundle(tenantCtx()))
	require.NoError(t, deleteTemplate(tenantCtx()))
	assert.NoDirExists(t, bundle)
	assert.NoDirExists(t, template)
}

// A delete that removed no bundle leaves the device profile with its bundle.
func TestGeneratorService_RefusedDeleteKeepsTheProfile(t *testing.T) {
	svc := newTenantTestService(t)
	writeTenantManifest(t, svc.config.BundlePath("vm-1"), "vm-1", testTenant, BundleModePreAssigned)
	bundle, err := svc.GetBundle(tenantCtx(), "vm-1")
	require.NoError(t, err)
	bundle.Manifest.DeviceProfileID = 7
	manifest, err := json.Marshal(bundle.Manifest)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(svc.config.BundlePath("vm-1"), "manifest.json"), manifest, 0600))

	profile := tenantProfile{testTenant, 7}
	generator := &GeneratorService{
		vtpmService:  svc,
		logger:       svc.logger,
		profileIndex: map[tenantProfile]string{profile: "vm-1"},
	}
	ctx, cancel := context.WithCancel(tenantCtx())
	svc.onHold = func(string) { cancel() }
	require.ErrorIs(t, generator.Delete(ctx, "vm-1"), context.Canceled)
	assert.Equal(t, "vm-1", generator.profileIndex[profile])

	svc.onHold = nil
	require.NoError(t, generator.Delete(tenantCtx(), "vm-1"))
	assert.NotContains(t, generator.profileIndex, profile)
}
