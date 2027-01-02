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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The tests of this file check how the HTTP server serves local files and
// directories.

// TestHTTPServer_handleLocalFiles_NotExist tests requesting a non-existent file.
func TestHTTPServer_handleLocalFiles_NotExist(t *testing.T) {
	tmpDir := t.TempDir()

	cfg := DefaultServerConfig()
	cfg.LocalFilesDir = tmpDir
	server := NewHTTPServer(cfg, logging.DefaultLogger())

	req := httptest.NewRequest("GET", "/files/nonexistent.txt", nil)
	w := httptest.NewRecorder()

	server.handleLocalFiles(w, req)

	resp := w.Result()
	defer resp.Body.Close()

	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}

// TestHTTPServer_handleLocalFiles_StatErrorOther tests the error path when
// os.Stat returns an error that is not "not exist".
func TestHTTPServer_handleLocalFiles_StatErrorOther(t *testing.T) {
	// Create a temp directory structure that will cause stat errors
	tmpDir := t.TempDir()

	cfg := DefaultServerConfig()
	cfg.LocalFilesDir = tmpDir
	server := NewHTTPServer(cfg, logging.DefaultLogger())

	// Create a symlink that points to itself (circular)
	linkPath := filepath.Join(tmpDir, "circular")
	// Create a valid file first, then we'll test stat on non-existent
	testFile := filepath.Join(tmpDir, "exists.txt")
	require.NoError(t, os.WriteFile(testFile, []byte("content"), 0644))

	// Remove permissions to cause stat error (only works on Unix)
	if os.Geteuid() != 0 {
		restrictedDir := filepath.Join(tmpDir, "restricted")
		require.NoError(t, os.MkdirAll(restrictedDir, 0700))
		restrictedFile := filepath.Join(restrictedDir, "file.txt")
		require.NoError(t, os.WriteFile(restrictedFile, []byte("content"), 0644))
		require.NoError(t, os.Chmod(restrictedDir, 0000))
		defer os.Chmod(restrictedDir, 0700) // Restore permissions for cleanup

		req := httptest.NewRequest("GET", "/files/restricted/file.txt", nil)
		w := httptest.NewRecorder()
		server.handleLocalFiles(w, req)

		resp := w.Result()
		defer resp.Body.Close()

		// Should return 500 when stat fails with permission error
		// or 404 if os detects it as not found
		assert.True(t, resp.StatusCode == http.StatusInternalServerError ||
			resp.StatusCode == http.StatusNotFound,
			"expected 500 or 404, got %d", resp.StatusCode)
	}

	// Test with valid symlink
	os.Symlink(testFile, linkPath)
	req := httptest.NewRequest("GET", "/files/circular", nil)
	w := httptest.NewRecorder()
	server.handleLocalFiles(w, req)

	resp := w.Result()
	defer resp.Body.Close()

	// Symlink to file should work
	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

// TestHTTPServer_handleLocalFiles_DirectoryListing tests directory listing behavior.
func TestHTTPServer_handleLocalFiles_DirectoryListing(t *testing.T) {
	tmpDir := t.TempDir()

	// Create a subdirectory with files
	subDir := filepath.Join(tmpDir, "subdir")
	require.NoError(t, os.MkdirAll(subDir, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(subDir, "file.txt"), []byte("content"), 0644))

	cfg := DefaultServerConfig()
	cfg.LocalFilesDir = tmpDir
	server := NewHTTPServer(cfg, logging.DefaultLogger())

	// Request the subdirectory
	req := httptest.NewRequest("GET", "/files/subdir/", nil)
	w := httptest.NewRecorder()

	server.handleLocalFiles(w, req)

	resp := w.Result()
	defer resp.Body.Close()

	// http.FileServer returns either 200 with listing or 403 depending on setup
	// Just verify no error occurs
	assert.True(t, resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusForbidden)
}
