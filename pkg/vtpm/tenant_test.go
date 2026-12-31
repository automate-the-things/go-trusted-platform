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
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// writeTenantManifest puts a bundle or template of one tenant on disk.
func writeTenantManifest(t *testing.T, dir, id, tenantID string, mode BundleMode) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "tpm"), 0700))
	data, err := json.Marshal(&Manifest{
		Version: ManifestVersion, ID: id, TenantID: tenantID, Mode: mode,
		EKAlgorithm: EKAlgorithmRSA, CreatedAt: time.Now(), Checksums: map[string]string{},
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "manifest.json"), data, 0600))
}

func newTenantTestService(t *testing.T) *Service {
	t.Helper()
	svc, err := NewService(&Config{BaseDir: t.TempDir()}, nil, nil)
	require.NoError(t, err)
	return svc
}

func TestManifest_TenantRoundTrip(t *testing.T) {
	svc := newTenantTestService(t)
	writeTenantManifest(t, svc.config.BundlePath("vm-1"), "vm-1", "tenant-a", BundleModePreAssigned)

	bundle, err := svc.GetBundle(ContextWithTenant(context.Background(), "tenant-a"), "vm-1")
	require.NoError(t, err)
	assert.Equal(t, "tenant-a", bundle.TenantID)
	assert.Equal(t, "tenant-a", bundle.Manifest.TenantID)
}

func TestService_BundleWithoutATenantRefused(t *testing.T) {
	svc := newTenantTestService(t)
	noTenant := ContextWithTenant(context.Background(), "")

	_, err := svc.CreateBundle(noTenant, &CreateBundleOptions{Hostname: "vm"})
	assert.ErrorIs(t, err, ErrTenantRequired{})
	_, err = svc.CreateTemplate(noTenant, &CreateTemplateOptions{ID: "base"})
	assert.ErrorIs(t, err, ErrTenantRequired{})

	// A bundle that records no tenant belongs to no caller, one with an empty
	// tenant included.
	writeTenantManifest(t, svc.config.BundlePath("old"), "old", "", BundleModePreAssigned)
	for _, ctx := range []context.Context{noTenant, ContextWithTenant(context.Background(), "tenant-a")} {
		_, err = svc.GetBundle(ctx, "old")
		assert.ErrorIs(t, err, ErrBundleNotFound{ID: "old"})
	}
}

func TestService_OtherTenantsBundleNotFound(t *testing.T) {
	svc := newTenantTestService(t)
	path := svc.config.BundlePath("vm-a")
	writeTenantManifest(t, path, "vm-a", "tenant-a", BundleModePreAssigned)
	ctx := ContextWithTenant(context.Background(), "tenant-b")

	calls := map[string]func() error{
		"get":      func() error { _, err := svc.GetBundle(ctx, "vm-a"); return err },
		"delete":   func() error { return svc.DeleteBundle(ctx, "vm-a") },
		"export":   func() error { return svc.ExportBundle(ctx, "vm-a", &bytes.Buffer{}) },
		"validate": func() error { return svc.ValidateBundle(ctx, "vm-a") },
		"start":    func() error { return svc.Start(ctx, "vm-a") },
		"stop":     func() error { return svc.Stop(ctx, "vm-a") },
		"quote":    func() error { _, err := svc.Quote(ctx, "vm-a", []byte("n"), []int{0}); return err },
		"seal":     func() error { _, err := svc.Seal(ctx, "vm-a", []byte("d"), nil); return err },
		"unseal":   func() error { _, err := svc.Unseal(ctx, "vm-a", []byte("d"), ""); return err },
		"read":     func() error { _, err := svc.ReadPCR(ctx, "vm-a", 0); return err },
		"extend":   func() error { return svc.ExtendPCR(ctx, "vm-a", 0, []byte("d")) },
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			assert.ErrorIs(t, call(), ErrBundleNotFound{ID: "vm-a"})
		})
	}
	assert.FileExists(t, filepath.Join(path, "manifest.json"))

	bundles, err := svc.ListBundles(ctx, nil)
	require.NoError(t, err)
	assert.Empty(t, bundles)
	bundles, err = svc.ListBundles(ContextWithTenant(ctx, "tenant-a"), nil)
	require.NoError(t, err)
	assert.Len(t, bundles, 1)
}

func TestService_TemplateIDsAreEachTenantsOwn(t *testing.T) {
	svc := newTenantTestService(t)
	a := ContextWithTenant(context.Background(), "tenant-a")
	b := ContextWithTenant(context.Background(), "tenant-b")
	pathA, err := svc.templatePath(a, "base")
	require.NoError(t, err)
	pathB, err := svc.templatePath(b, "base")
	require.NoError(t, err)
	require.NotEqual(t, pathA, pathB)
	writeTenantManifest(t, pathA, "base", "tenant-a", BundleModeTemplate)

	got, err := svc.GetTemplate(a, "base")
	require.NoError(t, err)
	assert.Equal(t, "tenant-a", got.TenantID)

	_, err = svc.GetTemplate(b, "base")
	assert.ErrorIs(t, err, ErrTemplateNotFound{ID: "base"})
	_, err = svc.CloneTemplate(b, &CloneOptions{TemplateID: "base", Hostname: "vm"})
	assert.ErrorIs(t, err, ErrTemplateNotFound{ID: "base"})
	assert.ErrorIs(t, svc.DeleteTemplate(b, "base"), ErrTemplateNotFound{ID: "base"})
	list, err := svc.ListTemplates(b)
	require.NoError(t, err)
	assert.Empty(t, list)
	assert.DirExists(t, pathA)

	// A tenant never names a directory outside the templates dir.
	_, err = svc.GetTemplate(ContextWithTenant(context.Background(), "../bundles"), "base")
	assert.Error(t, err)
}

func TestService_ImportOfAnotherTenantsPackageRefused(t *testing.T) {
	source := newTenantTestService(t)
	writeTenantManifest(t, source.config.BundlePath("vm-a"), "vm-a", "tenant-a", BundleModePreAssigned)
	a := ContextWithTenant(context.Background(), "tenant-a")
	var archive bytes.Buffer
	require.NoError(t, source.ExportBundle(a, "vm-a", &archive))

	target := newTenantTestService(t)
	_, err := target.ImportBundle(ContextWithTenant(context.Background(), "tenant-b"), bytes.NewReader(archive.Bytes()))
	assert.ErrorIs(t, err, ErrOtherTenantsPackage{})
	assert.NoDirExists(t, target.config.BundlePath("vm-a"))

	bundle, err := target.ImportBundle(a, bytes.NewReader(archive.Bytes()))
	require.NoError(t, err)
	assert.Equal(t, "tenant-a", bundle.TenantID)
}
