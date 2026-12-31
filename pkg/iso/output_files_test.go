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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

var errOutput = errors.New("no space left on device")

// failOutputClose makes the close of every written file report errOutput.
func failOutputClose(t *testing.T) {
	t.Helper()
	orig := closeOutput
	t.Cleanup(func() { closeOutput = orig })
	closeOutput = func(f *os.File) error { return errors.Join(orig(f), errOutput) }
}

// cuttingMirror ends its first `cuts` answers after a part of the announced
// body and serves the others whole.
func cuttingMirror(t *testing.T, cuts int, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if cuts > 0 {
			cuts--
			w.Header().Set("Content-Length", "100")
			_, _ = w.Write([]byte(body[:3]))
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func dirEntries(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// An interrupted package download leaves nothing the next build takes for the
// package: that build fetches it again.
func TestDownloadPackage_InterruptedTransferIsFetchedAgain(t *testing.T) {
	// The first build asks the main and the community repository.
	mirror := cuttingMirror(t, 2, "whole package")
	dir := t.TempDir()
	b := NewPreFetchBuilder(&PreFetchConfig{Mirror: mirror.URL, Version: "3.22", Architecture: "x86_64", WorkDir: t.TempDir()}, logging.DefaultLogger())
	pkg := &apkPackageEntry{Name: "busybox", Version: "1.0-r0"}

	require.Error(t, b.downloadPackage(context.Background(), pkg, dir))
	assert.Empty(t, dirEntries(t, dir), "a cut transfer leaves no file")

	require.NoError(t, b.downloadPackage(context.Background(), pkg, dir))
	assert.Equal(t, []string{"busybox-1.0-r0.apk"}, dirEntries(t, dir))
	got, err := os.ReadFile(filepath.Join(dir, "busybox-1.0-r0.apk"))
	require.NoError(t, err)
	assert.Equal(t, "whole package", string(got))
}

func TestDownloadPackage_CloseErrorLeavesNoFile(t *testing.T) {
	failOutputClose(t)
	mirror := cuttingMirror(t, 0, "whole package")
	dir := t.TempDir()
	b := NewPreFetchBuilder(&PreFetchConfig{Mirror: mirror.URL, Version: "3.22", Architecture: "x86_64", WorkDir: t.TempDir()}, logging.DefaultLogger())

	err := b.downloadPackage(context.Background(), &apkPackageEntry{Name: "busybox", Version: "1.0-r0"}, dir)

	require.ErrorIs(t, err, errOutput)
	assert.Empty(t, dirEntries(t, dir))
}

// The minirootfs appears on the ISO tree only once it is complete.
func TestFetchMinirootfs_PublishesOnlyACompleteFile(t *testing.T) {
	newBuilder := func(t *testing.T, cuts int) (*PreFetchBuilder, string) {
		dir := t.TempDir()
		mirror := cuttingMirror(t, cuts, "whole rootfs")
		return NewPreFetchBuilder(&PreFetchConfig{Mirror: mirror.URL, Version: "3.22", FullVersion: "3.22.2",
			Architecture: "x86_64", WorkDir: t.TempDir(), ISODir: dir}, logging.DefaultLogger()), dir
	}

	t.Run("complete", func(t *testing.T) {
		b, dir := newBuilder(t, 0)
		require.NoError(t, b.fetchMinirootfs(context.Background()))
		assert.Equal(t, []string{"alpine-minirootfs-3.22.2-x86_64.tar.gz"}, dirEntries(t, dir))
	})
	t.Run("cut transfer", func(t *testing.T) {
		b, dir := newBuilder(t, 1)
		require.Error(t, b.fetchMinirootfs(context.Background()))
		assert.Empty(t, dirEntries(t, dir))
	})
	t.Run("close error", func(t *testing.T) {
		failOutputClose(t)
		b, dir := newBuilder(t, 0)
		require.ErrorIs(t, b.fetchMinirootfs(context.Background()), errOutput)
		assert.Empty(t, dirEntries(t, dir))
	})
}

// shortWriter takes limit bytes and refuses the rest, like a full disk.
type shortWriter struct{ limit int }

func (w *shortWriter) Write(p []byte) (int, error) {
	if len(p) > w.limit {
		return 0, errOutput
	}
	w.limit -= len(p)
	return len(p), nil
}

// The compressed index leaves the writers only when they are closed: a disk
// that is full by then fails the build.
func TestWritePackageIndex_ReportsWriterCloseErrors(t *testing.T) {
	const gzipHeader = 10
	require.ErrorIs(t, writePackageIndex(&shortWriter{limit: gzipHeader}, []byte("P:busybox\n")), errOutput)
	require.NoError(t, writePackageIndex(&shortWriter{limit: 1 << 20}, []byte("P:busybox\n")))
}

func TestGenerateAPKINDEX_FileCloseErrorFailsTheBuild(t *testing.T) {
	failOutputClose(t)
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "broken.apk"), []byte("skipped"), 0o600))
	b := NewPreFetchBuilder(&PreFetchConfig{Version: "3.22", Architecture: "x86_64", WorkDir: t.TempDir()}, logging.DefaultLogger())

	err := b.GenerateAPKINDEX(context.Background(), dir)

	var indexErr *ErrAPKINDEXFailed
	require.ErrorAs(t, err, &indexErr)
	assert.ErrorIs(t, err, errOutput)
}

// The ISO gets its final name only after its close succeeded; the temporary
// file stays for a resume.
func TestDownloadISO_CloseErrorKeepsTheTemporaryFile(t *testing.T) {
	failOutputClose(t)
	mirror := cuttingMirror(t, 0, "the whole iso")
	config := &ISOConfig{Version: "3.22.2", ISO: "test.iso", URL: mirror.URL + "/test.iso", MirrorURL: mirror.URL, WorkDir: t.TempDir()}
	require.NoError(t, config.Validate())

	require.ErrorIs(t, downloadFile(context.Background(), config), errOutput)

	assert.NoFileExists(t, config.ISOPath())
	assert.FileExists(t, config.TempPath())
}

func TestCopyISO_CloseErrorRemovesTheCopy(t *testing.T) {
	failOutputClose(t)
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "src.iso"), filepath.Join(dir, "dst.iso")
	require.NoError(t, os.WriteFile(src, []byte("iso"), 0o600))

	require.ErrorIs(t, CopyISO(context.Background(), src, dst), errOutput)

	assert.NoFileExists(t, dst)
}
