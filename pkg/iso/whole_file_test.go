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

package iso

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// requireFile checks the content of the file at path, byte for byte.
func requireFile(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, want, string(got))
}

func requireMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, want, info.Mode().Perm())
}

// bodyTransport answers each request with the next of its bodies.
type bodyTransport chan io.ReadCloser

func (b bodyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Body: <-b, Request: req}, nil
}

// Two builds fetch one package into one directory at the same time. Whether
// the first transfer is cut or ends, the second publishes the whole package.
// A write to a pipe returns when the transfer has read it, which it does only
// once its own file is open, so the steps are in the order they are written.
func TestDownloadFile_TwoTransfersOfOnePackage(t *testing.T) {
	const body = "the whole package"
	errCut := errors.New("connection reset")

	for name, cut := range map[string]bool{"first is cut": true, "both end": false} {
		t.Run(name, func(t *testing.T) {
			bodies := make(bodyTransport, 1)
			orig := http.DefaultClient.Transport
			t.Cleanup(func() { http.DefaultClient.Transport = orig })
			http.DefaultClient.Transport = bodies

			dir := t.TempDir()
			path := filepath.Join(dir, "busybox-1.0-r0.apk")
			start := func() (*io.PipeWriter, <-chan error) {
				r, w := io.Pipe()
				bodies <- r
				b := NewPreFetchBuilder(&PreFetchConfig{Version: "3.22", Architecture: "x86_64", WorkDir: t.TempDir()}, logging.DefaultLogger())
				done := make(chan error, 1)
				go func() {
					_, err := b.downloadFile(context.Background(), "http://mirror.invalid/busybox.apk", path)
					// A transfer that ended early reads no more.
					_ = r.Close()
					done <- err
				}()
				return w, done
			}
			send := func(w *io.PipeWriter, part string) {
				_, err := io.WriteString(w, part)
				require.NoError(t, err)
			}

			first, firstDone := start()
			send(first, body[:3])
			second, secondDone := start()
			send(second, body[:9])

			if cut {
				require.NoError(t, first.CloseWithError(errCut))
				require.ErrorIs(t, <-firstDone, errCut)
				assert.NoFileExists(t, path)
			} else {
				send(first, body[3:])
				require.NoError(t, first.Close())
				require.NoError(t, <-firstDone)
				requireFile(t, path, body)
			}

			send(second, body[9:])
			require.NoError(t, second.Close())
			require.NoError(t, <-secondDone)
			requireFile(t, path, body)
			requireMode(t, path, 0o644)
			assert.Equal(t, []string{"busybox-1.0-r0.apk"}, dirEntries(t, dir))
		})
	}
}

// A copy that does not finish leaves the destination as it was.
func TestCopyISO_FailureKeepsTheEarlierDestination(t *testing.T) {
	newFiles := func(t *testing.T) (dir, src, dst string) {
		dir = t.TempDir()
		src, dst = filepath.Join(dir, "src.iso"), filepath.Join(dir, "dst.iso")
		require.NoError(t, os.WriteFile(src, []byte("new iso"), 0o640))
		require.NoError(t, os.WriteFile(dst, []byte("earlier iso"), 0o600))
		return dir, src, dst
	}

	t.Run("cancelled", func(t *testing.T) {
		dir, src, dst := newFiles(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		require.ErrorIs(t, CopyISO(ctx, src, dst), context.Canceled)
		requireFile(t, dst, "earlier iso")
		assert.Equal(t, []string{"dst.iso", "src.iso"}, dirEntries(t, dir))
	})
	t.Run("close error", func(t *testing.T) {
		failOutputClose(t)
		dir, src, dst := newFiles(t)
		require.ErrorIs(t, CopyISO(context.Background(), src, dst), errOutput)
		requireFile(t, dst, "earlier iso")
		assert.Equal(t, []string{"dst.iso", "src.iso"}, dirEntries(t, dir))
	})
	t.Run("unreadable source", func(t *testing.T) {
		dir, _, dst := newFiles(t)
		require.Error(t, CopyISO(context.Background(), t.TempDir(), dst))
		requireFile(t, dst, "earlier iso")
		assert.Equal(t, []string{"dst.iso", "src.iso"}, dirEntries(t, dir))
	})
	t.Run("complete", func(t *testing.T) {
		dir, src, dst := newFiles(t)
		require.NoError(t, CopyISO(context.Background(), src, dst))
		requireFile(t, dst, "new iso")
		requireMode(t, dst, 0o640)
		assert.Equal(t, []string{"dst.iso", "src.iso"}, dirEntries(t, dir))
	})
}

// A copy of an ISO onto itself, by its own name or through a link, keeps it.
func TestCopyISO_OntoItselfKeepsTheFile(t *testing.T) {
	dir := t.TempDir()
	src, link := filepath.Join(dir, "src.iso"), filepath.Join(dir, "link.iso")
	require.NoError(t, os.WriteFile(src, []byte("iso"), 0o640))
	require.NoError(t, os.Symlink("src.iso", link))

	for _, dst := range []string{src, link} {
		require.NoError(t, CopyISO(context.Background(), src, dst))
		requireFile(t, src, "iso")
		requireMode(t, src, 0o640)
	}
	target, err := os.Readlink(link)
	require.NoError(t, err)
	assert.Equal(t, "src.iso", target)
}

func TestCopyLocalPackage_FailureKeepsTheEarlierPackage(t *testing.T) {
	dir, srcDir := t.TempDir(), t.TempDir()
	src, dst := filepath.Join(srcDir, "new.apk"), filepath.Join(dir, "p.apk")
	require.NoError(t, os.WriteFile(src, []byte("new package"), 0o600))
	require.NoError(t, os.WriteFile(dst, []byte("earlier package"), 0o644))

	t.Run("unreadable source", func(t *testing.T) {
		require.Error(t, copyLocalPackage(context.Background(), srcDir, dst, takeAnyPackage))
		requireFile(t, dst, "earlier package")
		assert.Equal(t, []string{"p.apk"}, dirEntries(t, dir))
	})
	t.Run("close error", func(t *testing.T) {
		failOutputClose(t)
		require.ErrorIs(t, copyLocalPackage(context.Background(), src, dst, takeAnyPackage), errOutput)
		requireFile(t, dst, "earlier package")
		assert.Equal(t, []string{"p.apk"}, dirEntries(t, dir))
	})
	t.Run("complete", func(t *testing.T) {
		require.NoError(t, copyLocalPackage(context.Background(), src, dst, takeAnyPackage))
		requireFile(t, dst, "new package")
		requireMode(t, dst, 0o644)
		assert.Equal(t, []string{"p.apk"}, dirEntries(t, dir))
	})
}

// The checksum file and the verified marker stand in the download cache, where
// the next build reads them.
func TestDownloadCacheFiles_FailureKeepsTheEarlierFile(t *testing.T) {
	mirror := cuttingMirror(t, 1, "checksum  test.iso")
	dir := t.TempDir()
	config := &ISOConfig{Version: "3.22.2", ISO: "test.iso", URL: mirror.URL + "/test.iso", MirrorURL: mirror.URL, WorkDir: dir}
	require.NoError(t, config.Validate())
	require.NoError(t, os.WriteFile(config.ChecksumPath(), []byte("earlier checksum"), 0o644))
	require.NoError(t, os.WriteFile(config.VerifiedMarkerPath(), []byte("earlier marker"), 0o644))
	names := []string{"test.iso.sha256", "test.iso.verified"}

	require.Error(t, downloadChecksum(context.Background(), config), "a cut transfer")
	requireFile(t, config.ChecksumPath(), "earlier checksum")
	t.Run("close error", func(t *testing.T) {
		failOutputClose(t)
		require.ErrorIs(t, downloadChecksum(context.Background(), config), errOutput)
		require.ErrorIs(t, markAsVerified(context.Background(), config), errOutput)
	})
	requireFile(t, config.ChecksumPath(), "earlier checksum")
	requireFile(t, config.VerifiedMarkerPath(), "earlier marker")
	assert.Equal(t, names, dirEntries(t, dir))

	require.NoError(t, downloadChecksum(context.Background(), config))
	requireFile(t, config.ChecksumPath(), "checksum  test.iso")
	requireMode(t, config.ChecksumPath(), 0o644)
	require.NoError(t, markAsVerified(context.Background(), config))
	requireMode(t, config.VerifiedMarkerPath(), 0o644)
	assert.Equal(t, names, dirEntries(t, dir))
}

// An initramfs that could not be repacked leaves the one on the media as it
// was, with nothing beside it that would be packed into the ISO.
func TestRepackInitramfs_FailureKeepsTheEarlierInitramfs(t *testing.T) {
	tree, dir, tools := t.TempDir(), t.TempDir(), t.TempDir()
	output := filepath.Join(dir, "initramfs-lts")
	require.NoError(t, os.WriteFile(output, []byte("earlier initramfs"), 0o644))
	// The host's archive tools are not needed: these pass on what they read.
	t.Setenv("PATH", tools)
	tool := func(name, script string) {
		require.NoError(t, os.WriteFile(filepath.Join(tools, name), []byte("#!/bin/sh\n"+script+"\n"), 0o755))
	}

	t.Run("no compressor", func(t *testing.T) {
		require.Error(t, repackInitramfs(context.Background(), tree, output))
		requireFile(t, output, "earlier initramfs")
		assert.Equal(t, []string{"initramfs-lts"}, dirEntries(t, dir))
	})

	tool("find", "echo new initramfs")
	tool("cpio", "while read -r line; do echo \"$line\"; done")
	tool("zstd", "while read -r line; do echo \"$line\"; done")
	t.Run("close error", func(t *testing.T) {
		failOutputClose(t)
		require.ErrorIs(t, repackInitramfs(context.Background(), tree, output), errOutput)
		requireFile(t, output, "earlier initramfs")
		assert.Equal(t, []string{"initramfs-lts"}, dirEntries(t, dir))
	})
	t.Run("complete", func(t *testing.T) {
		require.NoError(t, repackInitramfs(context.Background(), tree, output))
		requireFile(t, output, "new initramfs\n")
		requireMode(t, output, 0o644)
		assert.Equal(t, []string{"initramfs-lts"}, dirEntries(t, dir))
	})
}

// The temporary file a killed build leaves matches no pattern a finished file
// is looked up by.
func TestWriteWholeFile_TemporaryNameMatchesNoPattern(t *testing.T) {
	for _, name := range []string{"busybox-1.0-r0.apk", "APKINDEX.tar.gz"} {
		dir := t.TempDir()
		require.NoError(t, writeWholeFile(context.Background(), filepath.Join(dir, name), 0o644, func(*os.File) error {
			assert.Len(t, dirEntries(t, dir), 1)
			for _, pattern := range []string{"*.apk", "APKINDEX*", "*.tar.gz"} {
				found, err := filepath.Glob(filepath.Join(dir, pattern))
				assert.NoError(t, err)
				assert.Empty(t, found)
			}
			return nil
		}))
		assert.Equal(t, []string{name}, dirEntries(t, dir))
	}
}

// What is not a regular file is not replaced by one.
func TestWriteWholeFile_RefusesWhatIsNotAFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "taken")
	require.NoError(t, os.Mkdir(path, 0o755))

	var refused *MessageError
	require.ErrorAs(t, writeWholeFile(context.Background(), path, 0o644, func(*os.File) error { return nil }), &refused)
	assert.DirExists(t, path)
	assert.Equal(t, []string{"taken"}, dirEntries(t, dir))
}
