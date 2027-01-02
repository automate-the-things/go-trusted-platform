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
	"strconv"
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

// Bundles of two tenants lie between each other on disk. Small pages at
// successive offsets give a caller each of its own bundles once, in full pages,
// so neither a gap nor a short page shows the other tenant's.
func TestService_ListBundlesPagesAcrossForeignBundles(t *testing.T) {
	svc := newTenantTestService(t)
	tenants := []string{"tenant-a", "tenant-b", "tenant-b", "tenant-a", "tenant-b", "tenant-a", "tenant-a", "tenant-b", "tenant-a", "tenant-b"}
	own := map[string][]string{}
	for i, tenantID := range tenants {
		id := "vm-" + strconv.Itoa(i)
		writeTenantManifest(t, svc.config.BundlePath(id), id, tenantID, BundleModePreAssigned)
		own[tenantID] = append(own[tenantID], id)
	}

	for tenantID, want := range own {
		ctx := ContextWithTenant(context.Background(), tenantID)
		for _, limit := range []int{1, 2, 3} {
			var got []string
			for offset := 0; offset < len(want)+limit; offset += limit {
				page, err := svc.ListBundles(ctx, &ListOptions{Limit: limit, Offset: offset})
				require.NoError(t, err)
				assert.Len(t, page, max(0, min(limit, len(want)-offset)), "%s: limit %d, offset %d", tenantID, limit, offset)
				for _, bundle := range page {
					got = append(got, bundle.ID)
				}
			}
			assert.Equal(t, want, got, "%s: limit %d", tenantID, limit)
		}
	}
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
	_, err = svc.GetBundle(tenantCtx(), "old")
	assert.ErrorIs(t, err, ErrBundleNotFound{ID: "old"})
	bundles, err := svc.ListBundles(tenantCtx(), nil)
	require.NoError(t, err)
	assert.Empty(t, bundles)

	// A call that is bound to no tenant is refused by every verb.
	unbound := map[string]context.Context{"no tenant": context.Background(), "empty tenant": noTenant}
	for caller, ctx := range unbound {
		for name, call := range serviceVerbs(svc, ctx, "old") {
			t.Run(caller+"/"+name, func(t *testing.T) {
				assert.ErrorIs(t, call(), ErrTenantRequired{})
			})
		}
	}
	assert.FileExists(t, filepath.Join(svc.config.BundlePath("old"), "manifest.json"))
}

// bundleVerbs are the verbs of the service that name one bundle.
func bundleVerbs(svc *Service, ctx context.Context, id string) map[string]func() error {
	return map[string]func() error{
		"get":      func() error { _, err := svc.GetBundle(ctx, id); return err },
		"delete":   func() error { return svc.DeleteBundle(ctx, id) },
		"export":   func() error { return svc.ExportBundle(ctx, id, &bytes.Buffer{}) },
		"validate": func() error { return svc.ValidateBundle(ctx, id) },
		"start":    func() error { _, err := svc.Start(ctx, id); return err },
		"stop":     func() error { _, err := svc.Stop(ctx, id); return err },
		"quote":    func() error { _, err := svc.Quote(ctx, id, []byte("n"), []int{0}); return err },
		"seal":     func() error { _, err := svc.Seal(ctx, id, []byte("d"), nil); return err },
		"unseal":   func() error { _, err := svc.Unseal(ctx, id, []byte("d"), ""); return err },
		"read":     func() error { _, err := svc.ReadPCR(ctx, id, 0); return err },
		"extend":   func() error { return svc.ExtendPCR(ctx, id, 0, []byte("d")) },
	}
}

// serviceVerbs are the verbs of the service that take a context.
func serviceVerbs(svc *Service, ctx context.Context, id string) map[string]func() error {
	verbs := bundleVerbs(svc, ctx, id)
	verbs["create"] = func() error { _, err := svc.CreateBundle(ctx, &CreateBundleOptions{Hostname: "vm"}); return err }
	verbs["list"] = func() error { _, err := svc.ListBundles(ctx, nil); return err }
	verbs["import"] = func() error { _, err := svc.ImportBundle(ctx, &bytes.Buffer{}); return err }
	verbs["create template"] = func() error { _, err := svc.CreateTemplate(ctx, &CreateTemplateOptions{ID: "base"}); return err }
	verbs["get template"] = func() error { _, err := svc.GetTemplate(ctx, "base"); return err }
	verbs["list templates"] = func() error { _, err := svc.ListTemplates(ctx); return err }
	verbs["delete template"] = func() error { return svc.DeleteTemplate(ctx, "base") }
	verbs["clone template"] = func() error {
		_, err := svc.CloneTemplate(ctx, &CloneOptions{TemplateID: "base", Hostname: "vm"})
		return err
	}
	return verbs
}

// A manifest this build cannot use still keeps its owner: another tenant does
// not learn that the bundle exists, and its own tenant gets the error of the
// read.
func TestService_DamagedManifestKeepsItsOwner(t *testing.T) {
	svc := newTenantTestService(t)
	writeBundleManifestJSON(t, svc.config, "future", `{"version":"99.0","tenant_id":"tenant-a","id":"future"}`)
	writeBundleManifestJSON(t, svc.config, "broken", `{"version":`)

	other := ContextWithTenant(context.Background(), "tenant-b")
	for name, call := range bundleVerbs(svc, other, "future") {
		t.Run("other tenant/"+name, func(t *testing.T) {
			assert.ErrorIs(t, call(), ErrBundleNotFound{ID: "future"})
		})
	}
	for _, id := range []string{"future", "broken"} {
		for name, call := range bundleVerbs(svc, tenantCtx(), id) {
			t.Run(id+"/"+name, func(t *testing.T) {
				err := call()
				require.Error(t, err)
				assert.NotErrorIs(t, err, ErrBundleNotFound{ID: id})
			})
		}
		assert.DirExists(t, svc.config.BundlePath(id))
	}
}

// A bundle has one ID. Another spelling of its path names no bundle, to its
// owner as well, so the folder and the running instance always have one name.
func TestService_OtherSpellingsOfABundleIDNotFound(t *testing.T) {
	svc := newTenantTestService(t)
	writeTenantManifest(t, svc.config.BundlePath("vm-1"), "vm-1", testTenant, BundleModePreAssigned)
	stage := importStagingPrefix + "vm-1-1"
	writeTenantManifest(t, svc.config.BundlePath(stage), "vm-1", testTenant, BundleModePreAssigned)

	spellings := []string{
		"", ".", "..", "./vm-1", "vm-1/", "vm-1/.", "vm-1//", "/vm-1", "x/../vm-1", "../bundles/vm-1", "vm-1/tpm/..",
		`vm-1\\`, "vm-1\x00", stage,
	}
	for _, id := range spellings {
		for name, call := range bundleVerbs(svc, tenantCtx(), id) {
			t.Run(name+" "+strconv.Quote(id), func(t *testing.T) {
				assert.ErrorIs(t, call(), ErrBundleNotFound{ID: id})
			})
		}
		assert.False(t, svc.IsRunning(id), id)
	}
	assert.Empty(t, svc.instances)
	_, err := svc.GetBundle(tenantCtx(), "vm-1")
	assert.NoError(t, err)
}

// A validation answers that a bundle is invalid only to the bundle's own tenant.
// A manifest that names no tenant at all leaves the owner unknown, and that is a
// validation that could not run.
func TestService_ValidateWithAnUnknownOwnerIsAnError(t *testing.T) {
	svc := newTenantTestService(t)
	writeBundleManifestJSON(t, svc.config, "broken", `{"version":`)
	writeBundleManifestJSON(t, svc.config, "future", `{"version":"99.0","tenant_id":"tenant-a","id":"future"}`)

	for _, tenant := range []string{"tenant-a", "tenant-b"} {
		err := svc.ValidateBundle(ContextWithTenant(context.Background(), tenant), "broken")
		var unreadable ErrBundleUnreadable
		require.ErrorAs(t, err, &unreadable, tenant)
		assert.Equal(t, "broken", unreadable.ID)
		assert.Error(t, ValidationFault("broken", err), tenant)
	}

	err := svc.ValidateBundle(tenantCtx(), "future")
	require.Error(t, err)
	assert.NoError(t, ValidationFault("future", err), "the owner is told that the bundle is invalid")
}

func TestService_OtherTenantsBundleNotFound(t *testing.T) {
	svc := newTenantTestService(t)
	path := svc.config.BundlePath("vm-a")
	writeTenantManifest(t, path, "vm-a", "tenant-a", BundleModePreAssigned)
	ctx := ContextWithTenant(context.Background(), "tenant-b")

	for name, call := range bundleVerbs(svc, ctx, "vm-a") {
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

// A template of the layout without tenants is one folder below the templates
// dir, where a tenant of the same name has its root.
func TestService_OldTemplateFolderIsNoTenantsRoot(t *testing.T) {
	svc := newTenantTestService(t)
	ctx := ContextWithTenant(context.Background(), "tenant-a")
	old := filepath.Join(svc.config.TemplatesDir(), "tenant-a")
	writeTenantManifest(t, old, "tenant-a", "", BundleModeTemplate)
	// Even a folder of the old template that passes for a template of the
	// tenant is not one.
	for _, part := range []string{"tpm", "ovmf", "secure-boot-keys"} {
		writeTenantManifest(t, filepath.Join(old, part), part, "tenant-a", BundleModeTemplate)
	}

	for _, part := range []string{"tpm", "ovmf", "secure-boot-keys"} {
		_, err := svc.GetTemplate(ctx, part)
		assert.ErrorIs(t, err, ErrTemplateNotFound{ID: part})
		_, err = svc.CloneTemplate(ctx, &CloneOptions{TemplateID: part, Hostname: "vm"})
		assert.ErrorIs(t, err, ErrTemplateNotFound{ID: part})
		assert.ErrorIs(t, svc.DeleteTemplate(ctx, part), ErrTemplateNotFound{ID: part})
		assert.FileExists(t, filepath.Join(old, part, "manifest.json"))
	}
	list, err := svc.ListTemplates(ctx)
	require.NoError(t, err)
	assert.Empty(t, list)

	_, err = svc.CreateTemplate(ctx, &CreateTemplateOptions{ID: "base"})
	assert.ErrorIs(t, err, errOldTemplateFolder)
	assert.NoDirExists(t, filepath.Join(old, "base"))
	bundles, err := os.ReadDir(svc.config.BundlesDir())
	require.NoError(t, err)
	assert.Empty(t, bundles, "a refused create leaves no bundle behind")

	// A template may be named like the manifest: a folder is no manifest.
	b := ContextWithTenant(context.Background(), "tenant-b")
	writeTenantManifest(t, svc.config.TemplatePath("tenant-b", "manifest.json"), "manifest.json", "tenant-b", BundleModeTemplate)
	_, err = svc.GetTemplate(b, "manifest.json")
	assert.NoError(t, err)
}

// A template folder that is a symbolic link is refused, and what is behind the
// link stays as it is.
func TestService_DeleteTemplateDoesNotFollowALink(t *testing.T) {
	svc := newTenantTestService(t)
	ctx := ContextWithTenant(context.Background(), "tenant-a")
	behind := filepath.Join(t.TempDir(), "behind")
	writeTenantManifest(t, behind, "linked", "tenant-a", BundleModeTemplate)
	require.NoError(t, os.WriteFile(filepath.Join(behind, "tpm", "state"), []byte("state"), 0600))
	link := svc.config.TemplatePath("tenant-a", "linked")
	require.NoError(t, os.MkdirAll(filepath.Dir(link), 0700))
	require.NoError(t, os.Symlink(behind, link))

	var invalid ErrInvalidTemplateID
	assert.ErrorAs(t, svc.DeleteTemplate(ctx, "linked"), &invalid)
	assert.FileExists(t, filepath.Join(behind, "tpm", "state"))
	assert.FileExists(t, filepath.Join(behind, "manifest.json"))
	target, err := os.Readlink(link)
	assert.NoError(t, err)
	assert.Equal(t, behind, target)

	b := ContextWithTenant(context.Background(), "tenant-b")
	assert.ErrorIs(t, svc.DeleteTemplate(b, "linked"), ErrTemplateNotFound{ID: "linked"})
}

func TestService_DeleteTemplateChecksTheManifestFirst(t *testing.T) {
	svc := newTenantTestService(t)
	ctx := ContextWithTenant(context.Background(), "tenant-a")
	dirOf := func(id string) string { return svc.config.TemplatePath("tenant-a", id) }
	write := func(id, manifest string) {
		t.Helper()
		require.NoError(t, os.MkdirAll(filepath.Join(dirOf(id), "tpm"), 0700))
		if manifest != "" {
			require.NoError(t, os.WriteFile(filepath.Join(dirOf(id), "manifest.json"), []byte(manifest), 0600))
		}
	}

	write("no-manifest", "")
	assert.ErrorIs(t, svc.DeleteTemplate(ctx, "no-manifest"), ErrTemplateNotFound{ID: "no-manifest"})
	assert.DirExists(t, filepath.Join(dirOf("no-manifest"), "tpm"))

	for id, tenant := range map[string]string{"of-b": "tenant-b", "of-nobody": ""} {
		writeTenantManifest(t, dirOf(id), id, tenant, BundleModeTemplate)
		assert.ErrorIs(t, svc.DeleteTemplate(ctx, id), ErrTemplateNotFound{ID: id})
		assert.FileExists(t, filepath.Join(dirOf(id), "manifest.json"))
	}

	// A manifest that does not say whose template it is, is an error.
	write("damaged", "{")
	var invalid ErrInvalidManifest
	assert.ErrorAs(t, svc.DeleteTemplate(ctx, "damaged"), &invalid)
	assert.DirExists(t, filepath.Join(dirOf("damaged"), "tpm"))

	// One this build does not decode still names its tenant.
	write("other-version-b", `{"version":"99.0","tenant_id":"tenant-b"}`)
	assert.ErrorIs(t, svc.DeleteTemplate(ctx, "other-version-b"), ErrTemplateNotFound{ID: "other-version-b"})
	assert.DirExists(t, filepath.Join(dirOf("other-version-b"), "tpm"))
	write("other-version-a", `{"version":"99.0","tenant_id":"tenant-a"}`)
	assert.NoError(t, svc.DeleteTemplate(ctx, "other-version-a"))
	assert.NoDirExists(t, dirOf("other-version-a"))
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
