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

package uki

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// requireOnlyFile checks that dir holds the one file name with that content, so
// no temporary file was left behind.
func requireOnlyFile(t *testing.T, dir, name, content string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	require.Equal(t, []string{name}, names)
	data, err := os.ReadFile(filepath.Join(dir, name))
	require.NoError(t, err)
	assert.Equal(t, content, string(data))
}

func TestBuildFile_FailedBuildKeepsTheExistingFile(t *testing.T) {
	failing, _ := fakeObjcopy(t, true)
	tests := []struct {
		name    string
		builder UKIBuilder
	}{
		{"builder", NewBuilder(testLogger(t))},
		{"objcopy builder", newTestObjcopyBuilder(t, failing)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "BOOTX64.EFI")
			require.NoError(t, os.WriteFile(path, []byte("previous UKI"), 0o600))
			u := fullUKI()
			u.Kernel = failingReader{}
			require.ErrorIs(t, tt.builder.BuildFile(u, path), errTestRead)
			requireOnlyFile(t, dir, "BOOTX64.EFI", "previous UKI")

			if tt.name == "objcopy builder" {
				var cmdErr *CommandOutputError
				require.ErrorAs(t, tt.builder.BuildFile(fullUKI(), path), &cmdErr)
				requireOnlyFile(t, dir, "BOOTX64.EFI", "previous UKI")
			}
		})
	}
}

func TestBuildFile_ReplacesTheExistingFile(t *testing.T) {
	objcopy, _ := fakeObjcopy(t, false)
	b := newTestObjcopyBuilder(t, objcopy)
	dir := t.TempDir()
	path := filepath.Join(dir, "BOOTX64.EFI")
	require.NoError(t, os.WriteFile(path, []byte("a longer previous UKI"), 0o600))

	require.NoError(t, b.BuildFile(fullUKI(), path))

	// The fake objcopy copies its input, the kernel, to the output.
	requireOnlyFile(t, dir, "BOOTX64.EFI", "KERNEL")
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o755), info.Mode().Perm())
}

func TestBuildFile_WritesToTheFileASymlinkNames(t *testing.T) {
	objcopy, _ := fakeObjcopy(t, false)
	b := newTestObjcopyBuilder(t, objcopy)
	dir := t.TempDir()
	target := filepath.Join(dir, "uki-1.efi")
	require.NoError(t, os.WriteFile(target, []byte("previous UKI"), 0o600))
	link := filepath.Join(t.TempDir(), "current.efi")
	require.NoError(t, os.Symlink(target, link))

	require.NoError(t, b.BuildFile(fullUKI(), link))

	info, err := os.Lstat(link)
	require.NoError(t, err)
	assert.Equal(t, os.ModeSymlink, info.Mode().Type())
	requireOnlyFile(t, dir, "uki-1.efi", "KERNEL")
}

func TestBuildFile_RefusesAPathThatIsNotAFile(t *testing.T) {
	objcopy, _ := fakeObjcopy(t, false)
	dir := t.TempDir()
	path := filepath.Join(dir, "BOOT")
	require.NoError(t, os.Mkdir(path, 0o700))

	err := newTestObjcopyBuilder(t, objcopy).BuildFile(fullUKI(), path)

	require.ErrorIs(t, err, os.ErrExist)
	assert.Contains(t, err.Error(), "failed to create output file")
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.True(t, info.IsDir())
}
