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
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every import makes a bundle of its own, also one of the same package under
// the same ID, and the value in the package is not taken over.
func TestImportBundle_EachImportIsABundleOfItsOwn(t *testing.T) {
	source := newTenantTestService(t)
	writeTenantManifest(t, source.config.BundlePath("vm-1"), "vm-1", testTenant, BundleModePreAssigned)
	path := filepath.Join(source.config.BundlePath("vm-1"), "manifest.json")
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var manifest map[string]any
	require.NoError(t, json.Unmarshal(data, &manifest))
	manifest["generation"] = "from-the-package"
	data, err = json.Marshal(manifest)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, data, 0600))
	var archive bytes.Buffer
	require.NoError(t, source.ExportBundle(tenantCtx(), "vm-1", &archive))

	svc := newTenantTestService(t)
	seen := map[string]bool{"": true, "from-the-package": true}
	for range 3 {
		imported, err := svc.ImportBundle(tenantCtx(), bytes.NewReader(archive.Bytes()))
		require.NoError(t, err)
		stored, err := svc.GetBundle(tenantCtx(), "vm-1")
		require.NoError(t, err)
		generation := stored.Manifest.Generation
		assert.Equal(t, generation, imported.Manifest.Generation)
		assert.False(t, seen[generation], "generation %q is used again", generation)
		seen[generation] = true
		require.NoError(t, svc.DeleteBundle(tenantCtx(), "vm-1"))
	}
}

// Two clones of one template are bundles of their own, and the stored
// manifests say so.
func TestCloneTemplate_EachCloneHasAGenerationOfItsOwn(t *testing.T) {
	config := createTestConfig(t)
	svc, err := NewService(config, nil, nil)
	require.NoError(t, err)
	useSeededSWTPM(t, svc)
	writeSeededTemplate(t, config, "base")

	var generations []string
	for _, hostname := range []string{"vm-a", "vm-b"} {
		clone, err := svc.CloneTemplate(tenantCtx(), &CloneOptions{TemplateID: "base", Hostname: hostname})
		require.NoError(t, err)
		stored, err := svc.GetBundle(tenantCtx(), clone.ID)
		require.NoError(t, err)
		assert.NotEmpty(t, stored.Manifest.Generation)
		generations = append(generations, stored.Manifest.Generation)
	}
	assert.NotEqual(t, generations[0], generations[1])
}

// Each created manifest has a generation of its own.
func TestGenerateManifest_HasAGenerationOfItsOwn(t *testing.T) {
	svc := newTenantTestService(t)
	opts := &CreateBundleOptions{Hostname: "vm", EKAlgorithm: EKAlgorithmRSA}
	seen := map[string]bool{"": true}
	for range 3 {
		manifest, err := svc.generateManifest("vm-1", t.TempDir(), opts, nil, nil)
		require.NoError(t, err)
		assert.False(t, seen[manifest.Generation])
		seen[manifest.Generation] = true
	}
}

// HoldBinding keeps exactly the bundle it names. The ID with another tenant or
// with a later bundle is refused, and a refused call holds nothing.
func TestGenerator_HoldBinding(t *testing.T) {
	svc := newTenantTestService(t)
	generator, err := NewGenerator(nil, svc, nil)
	require.NoError(t, err)
	background := context.Background()
	archive := packageOf(t, testTenant)
	imported := func() BundleBinding {
		t.Helper()
		bundle, err := svc.ImportBundle(tenantCtx(), bytes.NewReader(archive))
		require.NoError(t, err)
		instance, err := generator.Get(tenantCtx(), bundle.ID)
		require.NoError(t, err)
		return instance.Binding
	}

	first := imported()
	assert.Equal(t, "vm-1", first.BundleID)
	assert.Equal(t, testTenant, first.TenantID)
	assert.NotEmpty(t, first.Generation)

	release, err := generator.HoldBinding(background, first)
	require.NoError(t, err)
	assert.ErrorIs(t, svc.DeleteBundle(waitingEnds(tenantCtx()), "vm-1"), context.Canceled)
	release()
	require.NoError(t, svc.DeleteBundle(tenantCtx(), "vm-1"))
	_, err = generator.HoldBinding(background, first)
	assert.ErrorIs(t, err, ErrVTPMNotFound{ID: "vm-1"})

	second := imported()
	_, err = generator.HoldBinding(background, first)
	assert.ErrorIs(t, err, ErrBundleReplaced{ID: "vm-1"})
	foreign := second
	foreign.TenantID = "tenant-b"
	_, err = generator.HoldBinding(background, foreign)
	assert.ErrorIs(t, err, ErrVTPMNotFound{ID: "vm-1"})
	_, err = generator.HoldBinding(background, BundleBinding{BundleID: "vm-1", Generation: second.Generation})
	assert.ErrorIs(t, err, ErrTenantRequired{})
	assert.Empty(t, svc.holds.byID, "a refused call holds nothing")
}

// A bundle written before bundles had a generation is held by the binding
// that has none, and an import under its ID is another bundle.
func TestGenerator_HoldBindingOfAnOlderBundle(t *testing.T) {
	svc := newTenantTestService(t)
	generator, err := NewGenerator(nil, svc, nil)
	require.NoError(t, err)
	writeTenantManifest(t, svc.config.BundlePath("vm-1"), "vm-1", testTenant, BundleModePreAssigned)
	older := BundleBinding{BundleID: "vm-1", TenantID: testTenant}

	release, err := generator.HoldBinding(context.Background(), older)
	require.NoError(t, err)
	release()

	archive := packageOf(t, testTenant)
	require.NoError(t, svc.DeleteBundle(tenantCtx(), "vm-1"))
	_, err = svc.ImportBundle(tenantCtx(), bytes.NewReader(archive))
	require.NoError(t, err)
	_, err = generator.HoldBinding(context.Background(), older)
	assert.ErrorIs(t, err, ErrBundleReplaced{ID: "vm-1"})
}

// The tenant of a caller is the one its call is bound to.
func TestGenerator_CallerTenant(t *testing.T) {
	generator, err := NewGenerator(nil, newTenantTestService(t), nil)
	require.NoError(t, err)
	tenant, err := generator.CallerTenant(tenantCtx())
	require.NoError(t, err)
	assert.Equal(t, testTenant, tenant)
	_, err = generator.CallerTenant(context.Background())
	assert.ErrorIs(t, err, ErrTenantRequired{})
}
