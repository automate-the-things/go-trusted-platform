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
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// completePartialConfig returns a resuming, verifying config whose partial
// file is as long as content but holds other bytes.
func completePartialConfig(t *testing.T, url string, content []byte) *ISOConfig {
	t.Helper()
	config := &ISOConfig{Version: "3.22.2", ISO: "test.iso", URL: url + "/test.iso", MirrorURL: url,
		WorkDir: t.TempDir(), ResumeDownload: true, VerifyChecksum: true}
	require.NoError(t, config.Validate())
	require.NoError(t, os.WriteFile(config.TempPath(), bytes.Repeat([]byte("x"), len(content)), 0o600))
	return config
}

// A partial file as long as the whole ISO cannot be resumed (the mirror
// answers 416): the download starts again, and the new file is still
// verified against its checksum.
func TestDownloadISO_CompletePartialFileIsFetchedAgain(t *testing.T) {
	content := []byte("the whole iso")
	sum := sha256.Sum256(content)
	for _, tt := range []struct {
		name, checksum, wantErr string
	}{
		{"checksum matches", hex.EncodeToString(sum[:]), ""},
		{"checksum differs", strings.Repeat("0", 64), "checksum mismatch"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body := content
				if strings.HasSuffix(r.URL.Path, ".sha256") {
					body = []byte(tt.checksum + "  test.iso\n")
				}
				http.ServeContent(w, r, "test.iso", time.Time{}, bytes.NewReader(body))
			}))
			t.Cleanup(srv.Close)
			config := completePartialConfig(t, srv.URL, content)

			err := DownloadISO(context.Background(), config)

			assert.NoFileExists(t, config.TempPath())
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				assert.NoFileExists(t, config.ISOPath())
				return
			}
			require.NoError(t, err)
			got, err := os.ReadFile(config.ISOPath())
			require.NoError(t, err)
			assert.Equal(t, content, got)
		})
	}
}

// A mirror that answers 416 to the fresh request too is asked only once more.
func TestDownloadISO_RestartsOnlyOnce(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
	}))
	t.Cleanup(srv.Close)
	config := completePartialConfig(t, srv.URL, []byte("content"))

	require.ErrorContains(t, DownloadISO(context.Background(), config), "unexpected status code: 416")

	assert.Equal(t, int32(2), requests.Load())
}

// A mirror that answers the checksum request with an empty body fails the
// verification with an error, not a panic.
func TestVerifyChecksum_EmptyFile(t *testing.T) {
	config := &ISOConfig{Version: "3.22.2", ISO: "test.iso", MirrorURL: "http://example.com", WorkDir: t.TempDir()}
	require.NoError(t, config.Validate())
	require.NoError(t, os.WriteFile(config.ISOPath(), []byte("content"), 0o600))
	require.NoError(t, os.WriteFile(config.ChecksumPath(), []byte("\n"), 0o600))

	assert.ErrorContains(t, verifyChecksum(config), "is empty")
}
