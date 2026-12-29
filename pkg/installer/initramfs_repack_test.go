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

package installer

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// injectWithFakeCpio runs the injection with a cpio whose create mode is
// createMode, and returns the initramfs path, its original content and the
// result.
func injectWithFakeCpio(t *testing.T, createMode string) (string, []byte, error) {
	t.Helper()
	bin := t.TempDir()
	script := "#!/bin/sh\ncase \"$1\" in\n" +
		"-idm) cat >/dev/null; mkdir -p bin ;;\n" +
		"-o) " + createMode + " ;;\nesac\n"
	require.NoError(t, os.WriteFile(filepath.Join(bin, "cpio"), []byte(script), 0o755))
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	mountPoint := t.TempDir()
	binary := filepath.Join(mountPoint, "usr", "bin", "platform-initrd")
	require.NoError(t, os.MkdirAll(filepath.Dir(binary), 0o755))
	require.NoError(t, os.WriteFile(binary, []byte("elf"), 0o755))
	initramfs := filepath.Join(mountPoint, "initramfs")
	original := []byte("070701-original-archive")
	require.NoError(t, os.WriteFile(initramfs, original, 0o600))
	inst := &installer{logger: logging.DefaultLogger()}

	return initramfs, original, inst.injectPlatformInitrdIntoInitramfs(context.Background(), mountPoint, initramfs)
}

// cpio fails after it wrote part of the archive, as on a read error. The
// initramfs the machine boots from must stay as it was.
func TestInjectPlatformInitrd_ArchiverFailureKeepsTheInitramfs(t *testing.T) {
	initramfs, original, err := injectWithFakeCpio(t,
		"cat >/dev/null; printf 070701; echo 'read error' >&2; exit 1")

	require.ErrorContains(t, err, "failed to repack initramfs")
	assert.ErrorContains(t, err, "read error")
	got, readErr := os.ReadFile(initramfs)
	require.NoError(t, readErr)
	assert.Equal(t, original, got)
	assert.NoFileExists(t, initramfs+".new")
}

// A complete archive replaces the initramfs and lists the injected binary.
func TestInjectPlatformInitrd_ReplacesTheInitramfs(t *testing.T) {
	initramfs, _, err := injectWithFakeCpio(t, "cat")

	require.NoError(t, err)
	got, readErr := os.ReadFile(initramfs)
	require.NoError(t, readErr)
	assert.Contains(t, string(got), "./usr/bin/platform-initrd\n")
	assert.NoFileExists(t, initramfs+".new")
}
