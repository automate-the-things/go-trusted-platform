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
	"archive/tar"
	"bytes"
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ruleManifest returns the manifest of bundle vm-1 that names tenantID.
func ruleManifest(tenantID string) string {
	return `{"version":"1.0","tenant_id":"` + tenantID + `","id":"vm-1","checksums":{}}`
}

// An archive has one manifest and it is a regular file, whatever the order of
// the entries: what the import checks is what it would publish.
func TestService_ImportAcceptsOneRegularManifestOnly(t *testing.T) {
	// '7' is a contiguous file: a tar reader gives its content, and the
	// extraction does not write it.
	const contiguous = '7'
	own, foreign := ruleManifest("tenant-a"), ruleManifest("tenant-b")
	tests := map[string][]tarEntry{
		"another type first, another tenant's file after it": {
			{name: "p/manifest.json", typeflag: contiguous, body: own},
			{name: "p/manifest.json", typeflag: tar.TypeReg, body: foreign},
		},
		"a file first, another type after it": {
			{name: "p/manifest.json", typeflag: tar.TypeReg, body: own},
			{name: "p/manifest.json", typeflag: contiguous, body: foreign},
		},
		"another type alone": {
			{name: "p/manifest.json", typeflag: contiguous, body: own},
		},
		"a symbolic link beside the file": {
			{name: "p/manifest.json", typeflag: tar.TypeSymlink},
			{name: "p/manifest.json", typeflag: tar.TypeReg, body: own},
		},
		"a directory beside the file": {
			{name: "p/manifest.json/", typeflag: tar.TypeDir},
			{name: "q/manifest.json", typeflag: tar.TypeReg, body: own},
		},
		"a second manifest in another directory": {
			{name: "p/manifest.json", typeflag: tar.TypeReg, body: own},
			{name: "q/manifest.json", typeflag: tar.TypeReg, body: foreign},
		},
	}
	for name, entries := range tests {
		t.Run(name, func(t *testing.T) {
			svc := newTenantTestService(t)
			archive := buildArchive(t, entries, 0)

			_, err := svc.ImportBundle(tenantCtx(), bytes.NewReader(archive))

			var invalid ErrInvalidManifest
			require.ErrorAs(t, err, &invalid)
			assert.NoDirExists(t, svc.config.BundlePath("vm-1"))
			assertNoStagingLeft(t, svc.config)

			_, err = NewArchiver(svc.config, nil).ValidateArchive(context.Background(), bytes.NewReader(archive))
			assert.ErrorAs(t, err, &invalid, "the validation uses the rule of the import")
		})
	}
}

// The manifest that is published is checked itself: its tenant, its ID and its
// version, and not only those of the one the first pass read.
func TestReadStagedManifest_ChecksWhatIsPublished(t *testing.T) {
	svc := newTenantTestService(t)
	stage := t.TempDir()

	_, err := readStagedManifest(tenantCtx(), stage, "vm-1")
	var invalid ErrInvalidManifest
	require.ErrorAs(t, err, &invalid, "no manifest")

	writeTenantManifest(t, stage, "vm-1", "tenant-b", BundleModePreAssigned)
	_, err = readStagedManifest(tenantCtx(), stage, "vm-1")
	require.ErrorIs(t, err, ErrOtherTenantsPackage{})

	writeTenantManifest(t, stage, "vm-2", "tenant-a", BundleModePreAssigned)
	_, err = readStagedManifest(tenantCtx(), stage, "vm-1")
	require.ErrorAs(t, err, &invalid, "another ID")

	writeTenantManifest(t, stage, "vm-1", "tenant-a", BundleModePreAssigned)
	manifest, err := readStagedManifest(tenantCtx(), stage, "vm-1")
	require.NoError(t, err)
	assert.Equal(t, "tenant-a", manifest.TenantID)
	assert.DirExists(t, svc.config.BundlesDir())
}
