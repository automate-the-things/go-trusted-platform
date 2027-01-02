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
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The tests of this file check where the TFTP server finds its firmware files and
// the cache directory.

// TestTFTPServer_loadFirmware_EmptyConfig tests TFTP server with minimal config.
func TestTFTPServer_loadFirmware_EmptyConfig(t *testing.T) {
	logger := logging.DefaultLogger()
	config := &ServerConfig{
		BootEntries: []BootEntry{
			{Name: "test", Description: "Test", Kernel: "http://example.com/kernel"},
		},
	}
	server := NewTFTPServer(config, net.ParseIP("192.0.2.1"), logger)

	// Verify server was created
	assert.NotNil(t, server)
}

// TestTFTPServer_getCacheDir_UserCacheDirAvailable tests getCacheDir when
// user cache dir is available.
func TestTFTPServer_getCacheDir_UserCacheDirAvailable(t *testing.T) {
	logger := logging.DefaultLogger()
	config := DefaultServerConfig()
	server := NewTFTPServer(config, net.ParseIP("192.0.2.1"), logger)

	cacheDir := server.getCacheDir()

	assert.NotEmpty(t, cacheDir)
	assert.Contains(t, cacheDir, cacheDirName)
	assert.Contains(t, cacheDir, firmwareSubDir)
}

// TestTFTPServer_loadFirmwareFile_CacheSaveError tests the error path
// when cache directory cannot be created.
func TestTFTPServer_loadFirmwareFile_CacheSaveError(t *testing.T) {
	logger := logging.DefaultLogger()
	config := DefaultServerConfig()
	server := NewTFTPServer(config, net.ParseIP("192.0.2.1"), logger)

	// Create a mock HTTP server
	mockServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("firmware data"))
	}))
	defer mockServer.Close()

	// Use a directory that doesn't exist and can't be created
	// (only works if we're not root)
	if os.Geteuid() != 0 {
		invalidCacheDir := "/root/nonexistent/cache"
		err := server.loadFirmwareFile(context.Background(), "test.efi", mockServer.URL, invalidCacheDir)

		// Should succeed loading to memory even if caching fails
		// (caching failure is logged but doesn't cause error)
		assert.NoError(t, err)

		// Verify firmware is in memory
		server.firmwareMu.RLock()
		_, ok := server.firmware["test.efi"]
		server.firmwareMu.RUnlock()
		assert.True(t, ok)
	}
}

// TestTFTPServer_loadFirmwareFile_FromCache tests loading firmware from cache.
func TestTFTPServer_loadFirmwareFile_FromCache(t *testing.T) {
	tmpDir := t.TempDir()
	cacheDir := filepath.Join(tmpDir, "cache")
	require.NoError(t, os.MkdirAll(cacheDir, 0755))

	// Create a cached file
	cachedFile := filepath.Join(cacheDir, "cached.efi")
	cachedData := []byte("cached firmware data")
	require.NoError(t, os.WriteFile(cachedFile, cachedData, 0644))

	logger := logging.DefaultLogger()
	config := DefaultServerConfig()
	server := NewTFTPServer(config, net.ParseIP("192.0.2.1"), logger)

	// Load from cache (no HTTP server needed)
	err := server.loadFirmwareFile(context.Background(), "cached.efi", "http://unreachable/firmware", cacheDir)
	assert.NoError(t, err)

	// Verify loaded from cache
	server.firmwareMu.RLock()
	data, ok := server.firmware["cached.efi"]
	server.firmwareMu.RUnlock()

	assert.True(t, ok)
	assert.Equal(t, cachedData, data)
}
