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

package ipxe

import (
	"context"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// deadlineRecorder is a connection that records, for every write, whether the
// time limit was renewed since the write before.
type deadlineRecorder struct {
	*httptest.ResponseRecorder
	renewed bool
	writes  int
	stale   int
}

func (d *deadlineRecorder) SetWriteDeadline(limit time.Time) error {
	d.renewed = limit.After(time.Now())
	return nil
}

func (d *deadlineRecorder) Write(p []byte) (int, error) {
	d.writes++
	if !d.renewed {
		d.stale++
	}
	d.renewed = false
	return d.ResponseRecorder.Write(p)
}

// Every block of a file gets the full time limit, whichever route serves it.
func TestHTTPServer_DownloadRenewsTheLimitPerBlock(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	body := strings.Repeat("kernel  ", 64*1024)
	for _, name := range []string{"static/vmlinuz", "vmlinuz", "installs/node/vmlinuz"} {
		require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644))
	}
	cfg := DefaultServerConfig()
	cfg.LocalFilesDir = dir
	cfg.DataDir = dir
	cfg.InstallsDir = filepath.Join(dir, "installs")
	server := newTestHTTPServer(t, cfg)

	for path, handler := range map[string]http.HandlerFunc{
		"/static/vmlinuz":        server.handleStatic,
		"/files/vmlinuz":         server.handleLocalFiles,
		"/data/vmlinuz":          server.handleDataFiles,
		"/installs/node/vmlinuz": server.handleInstalls,
	} {
		t.Run(path, func(t *testing.T) {
			w := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
			server.loggingMiddleware(handler).ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
			require.Equal(t, http.StatusOK, w.Code)
			assert.Equal(t, len(body), w.Body.Len())
			assert.Greater(t, w.writes, 1, "the file was sent in one block")
			assert.Zero(t, w.stale, "blocks sent on an old time limit")
		})
	}
}

// startDownloadServer starts server on a loopback port and returns its URL,
// the function that tells it to stop, and the channel its Start ends on.
func startDownloadServer(t *testing.T, server *HTTPServer) (string, context.CancelFunc, <-chan error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server.listen = func(string, string) (net.Listener, error) { return ln, nil }
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ended := make(chan error, 1)
	go func() { ended <- server.Start(ctx, nil) }()
	return "http://" + ln.Addr().String(), cancel, ended
}

// A download that takes longer than the limit for an answer arrives whole.
func TestHTTPServer_DownloadOutlivesTheAnswerLimit(t *testing.T) {
	const limit = 200 * time.Millisecond
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "first ")
		_ = http.NewResponseController(w).Flush()
		time.Sleep(2 * limit)
		_, _ = io.WriteString(w, "second")
	}))
	t.Cleanup(upstream.Close)
	cfg := DefaultServerConfig()
	cfg.ProxyCACertPool = x509.NewCertPool()
	cfg.ProxyCACertPool.AddCert(upstream.Certificate())
	cfg.proxyAllowPrivateDestinations = true
	server := newTestHTTPServer(t, cfg)
	server.ioTimeout = limit
	url, _, _ := startDownloadServer(t, server)

	resp, err := http.Get(url + "/proxy/https/" + strings.TrimPrefix(upstream.URL, "https://") + "/initrd")
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err, "the download was cut off")
	assert.Equal(t, "first second", string(body))
}

// A download in progress ends with the server, although it has no limit of
// its own.
func TestHTTPServer_StopEndsADownload(t *testing.T) {
	const size = 256 << 20 // more than the socket buffers hold
	dir := t.TempDir()
	path := filepath.Join(dir, "initrd")
	require.NoError(t, os.WriteFile(path, nil, 0o644))
	require.NoError(t, os.Truncate(path, size))
	cfg := DefaultServerConfig()
	cfg.LocalFilesDir = dir
	server := newTestHTTPServer(t, cfg)
	server.shutdownTimeout = 10 * time.Millisecond
	url, stop, ended := startDownloadServer(t, server)

	resp, err := http.Get(url + "/files/initrd")
	require.NoError(t, err)
	defer resp.Body.Close()
	stop()
	select {
	case err := <-ended:
		require.ErrorIs(t, err, context.DeadlineExceeded)
	case <-time.After(ipxeDeadline):
		t.Fatal("the server did not stop")
	}
	got, err := io.Copy(io.Discard, resp.Body)
	require.Error(t, err, "the download went on after the server stopped")
	assert.Less(t, got, int64(size))
}
