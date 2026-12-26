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
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
)

// requireOnlyEntry fails unless name is the only entry of dir.
func requireOnlyEntry(t *testing.T, dir, name string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	require.Equal(t, []string{name}, names)
}

// TestRunExport_OverwriteReplacesOnlyOnSuccess shows that a refused export
// with --overwrite keeps the archive already at the destination, and that a
// successful one replaces it; neither leaves a temporary file.
func TestRunExport_OverwriteReplacesOnlyOnSuccess(t *testing.T) {
	for name, tc := range map[string]struct {
		fail bool
		want string
	}{
		"refused export keeps the archive":       {fail: true, want: "old-archive"},
		"successful export replaces the archive": {want: "new"},
	} {
		t.Run(name, func(t *testing.T) {
			sock := startVTPMServer(t, &fakeVTPMServer{fail: tc.fail, chunks: [][]byte{[]byte("new")}})
			dir := t.TempDir()
			output := filepath.Join(dir, "out.tar.gz")
			require.NoError(t, os.WriteFile(output, []byte("old-archive"), 0o600))

			_, err := captureStdout(t, func() error {
				return runExport(socketFlags(sock, cli.OutputFormatTable), "b-1", output, true)
			})

			if tc.fail {
				var exportErr ErrExportBundleFailed
				require.ErrorAs(t, err, &exportErr)
				assert.Contains(t, exportErr.Reason, backendFailure)
			} else {
				require.NoError(t, err)
			}
			data, err := os.ReadFile(output)
			require.NoError(t, err)
			assert.Equal(t, tc.want, string(data))
			info, err := os.Stat(output)
			require.NoError(t, err)
			assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
			requireOnlyEntry(t, dir, "out.tar.gz")
		})
	}
}

// TestRunExport_FollowsASymlink shows that an export to a symbolic link
// replaces the file it names and keeps the link.
func TestRunExport_FollowsASymlink(t *testing.T) {
	sock := startVTPMServer(t, &fakeVTPMServer{chunks: [][]byte{[]byte("new")}})
	target := filepath.Join(t.TempDir(), "target.tar.gz")
	require.NoError(t, os.WriteFile(target, []byte("old-archive"), 0o600))
	link := filepath.Join(t.TempDir(), "link.tar.gz")
	require.NoError(t, os.Symlink(target, link))

	_, err := captureStdout(t, func() error {
		return runExport(socketFlags(sock, cli.OutputFormatTable), "b-1", link, true)
	})

	require.NoError(t, err)
	info, err := os.Lstat(link)
	require.NoError(t, err)
	assert.NotZero(t, info.Mode()&os.ModeSymlink, "the link was replaced")
	data, err := os.ReadFile(target)
	require.NoError(t, err)
	assert.Equal(t, "new", string(data))
}

// TestRunExport_WritesAPipeDirectly shows that a destination that is not a
// regular file is written directly and stays after a refused export.
func TestRunExport_WritesAPipeDirectly(t *testing.T) {
	for name, fail := range map[string]bool{"refused export": true, "successful export": false} {
		t.Run(name, func(t *testing.T) {
			sock := startVTPMServer(t, &fakeVTPMServer{fail: fail, chunks: [][]byte{[]byte("new")}})
			dir := t.TempDir()
			pipe := filepath.Join(dir, "pipe")
			require.NoError(t, syscall.Mkfifo(pipe, 0o600))
			// Opened read-write, the reader neither blocks nor sees EOF.
			reader, err := os.OpenFile(pipe, os.O_RDWR, 0)
			require.NoError(t, err)
			t.Cleanup(func() { assert.NoError(t, reader.Close()) })

			_, err = captureStdout(t, func() error {
				return runExport(socketFlags(sock, cli.OutputFormatTable), "b-1", pipe, true)
			})

			if fail {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				got := make([]byte, 3)
				_, err = io.ReadFull(reader, got)
				require.NoError(t, err)
				assert.Equal(t, "new", string(got))
			}
			info, err := os.Lstat(pipe)
			require.NoError(t, err)
			assert.NotZero(t, info.Mode()&os.ModeNamedPipe, "the pipe was replaced")
			requireOnlyEntry(t, dir, "pipe")
		})
	}
}
