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
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The tests of this file check the boot, menu and netboot scripts the HTTP server
// answers with.

// TestHTTPServer_generateNetbootScript_HTTPSKernel tests netboot script
// generation with HTTPS kernel URL.
func TestHTTPServer_generateNetbootScript_HTTPSKernel(t *testing.T) {
	cfg := DefaultServerConfig()
	cfg.ExternalURL = "http://192.0.2.10:8080"
	server := NewHTTPServer(cfg, logging.DefaultLogger())

	entry := &BootEntry{
		Name:        "https-kernel",
		Description: "HTTPS Kernel Test",
		Kernel:      "https://example.com/vmlinuz",
		Initrd:      "https://example.com/initrd",
	}

	script := server.generateNetbootScript(entry)

	// HTTPS kernel should be proxied
	assert.Contains(t, script, "/proxy/https/")
}

// TestHTTPServer_handleBootScript_ValidContent tests the boot script handler.
func TestHTTPServer_handleBootScript_ValidContent(t *testing.T) {
	cfg := DefaultServerConfig()
	cfg.ExternalURL = "http://192.0.2.10:8080"
	cfg.BootEntries = []BootEntry{
		{
			Name:        "ubuntu",
			Description: "Ubuntu Server",
			Kernel:      "http://192.0.2.10:8080/vmlinuz",
			Initrd:      "http://192.0.2.10:8080/initrd",
		},
	}

	server := NewHTTPServer(cfg, logging.DefaultLogger())

	req := httptest.NewRequest("GET", "/boot.ipxe", nil)
	w := httptest.NewRecorder()

	server.handleBootScript(w, req)

	resp := w.Result()
	defer resp.Body.Close()

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "text/plain", resp.Header.Get("Content-Type"))
}

// TestHTTPServer_handleMenuScript_WithMultipleEntries tests menu with multiple entries.
func TestHTTPServer_handleMenuScript_WithMultipleEntries(t *testing.T) {
	cfg := DefaultServerConfig()
	cfg.ExternalURL = "http://192.0.2.10:8080"
	cfg.BootEntries = []BootEntry{
		{Name: "ubuntu", Description: "Ubuntu Server", Kernel: "http://example.com/ubuntu/vmlinuz"},
		{Name: "debian", Description: "Debian Server", Kernel: "http://example.com/debian/vmlinuz"},
		{Name: "alpine", Description: "Alpine Linux", ISOURL: "https://example.com/alpine.iso"},
	}

	server := NewHTTPServer(cfg, logging.DefaultLogger())

	req := httptest.NewRequest("GET", "/menu.ipxe", nil)
	w := httptest.NewRecorder()

	server.handleMenuScript(w, req)

	resp := w.Result()
	defer resp.Body.Close()

	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

// TestHTTPServer_handleMenuScript_EmptyDefault tests the menu script handler
// when there are no boot entries (tests the default selection logic).
func TestHTTPServer_handleMenuScript_EmptyDefault(t *testing.T) {
	cfg := DefaultServerConfig()
	cfg.ExternalURL = "http://192.0.2.10:8080"
	cfg.BootEntries = []BootEntry{} // Empty - tests the empty default branch

	server := NewHTTPServer(cfg, logging.DefaultLogger())

	req := httptest.NewRequest("GET", "/menu.ipxe", nil)
	w := httptest.NewRecorder()

	server.handleMenuScript(w, req)

	resp := w.Result()
	defer resp.Body.Close()

	// Should still return OK even with no entries
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	content := string(body)
	assert.Contains(t, content, "#!ipxe")
	// Default should be empty when no entries
	assert.Contains(t, content, "--default  selected")
}

// TestHTTPServer_handleBootEntry_NoValidBootMethod tests handleBootEntry with
// an entry that has no kernel, initrd, or ISO URL configured.
func TestHTTPServer_handleBootEntry_NoValidBootMethod(t *testing.T) {
	cfg := DefaultServerConfig()
	cfg.ExternalURL = "http://192.0.2.10:8080"
	cfg.BootEntries = []BootEntry{
		{
			Name:        "invalid",
			Description: "Invalid Entry",
			// No Kernel, Initrd, or ISOURL
		},
	}

	server := NewHTTPServer(cfg, logging.DefaultLogger())

	req := httptest.NewRequest("GET", "/boot/invalid.ipxe", nil)
	w := httptest.NewRecorder()

	server.handleBootEntry(w, req)

	resp := w.Result()
	defer resp.Body.Close()

	// Should return 500 Internal Server Error
	assert.Equal(t, http.StatusInternalServerError, resp.StatusCode)
}

// TestHTTPServer_generateNetbootScript_AlpineSpecific tests the netboot
// script generation specifically for Alpine Linux URLs.
func TestHTTPServer_generateNetbootScript_AlpineSpecific(t *testing.T) {
	cfg := DefaultServerConfig()
	cfg.ExternalURL = "http://192.0.2.10:8080"
	server := NewHTTPServer(cfg, logging.DefaultLogger())

	entry := &BootEntry{
		Name:        "alpine",
		Description: "Alpine Linux 3.20",
		ISOURL:      "https://dl-cdn.alpinelinux.org/alpine/v3.20/releases/x86_64/alpine-standard-3.20.0-x86_64.iso",
		// No custom kernel/initrd - should use derived URLs
	}

	script := server.generateNetbootScript(entry)

	// Should contain Alpine-specific URLs
	assert.Contains(t, script, "Alpine Linux 3.20")
	assert.Contains(t, script, "kernel")
	assert.Contains(t, script, "initrd")
	// Should convert HTTPS to proxy URLs
	assert.Contains(t, script, "/proxy/https/")
}

// TestHTTPServer_generateNetbootScript_CustomArgs tests netboot script
// generation with custom kernel arguments.
func TestHTTPServer_generateNetbootScript_CustomArgs(t *testing.T) {
	cfg := DefaultServerConfig()
	cfg.ExternalURL = "http://192.0.2.10:8080"
	server := NewHTTPServer(cfg, logging.DefaultLogger())

	entry := &BootEntry{
		Name:        "custom",
		Description: "Custom Boot",
		ISOURL:      "https://example.com/custom.iso",
		Args:        "console=tty0 custom_arg=value",
	}

	script := server.generateNetbootScript(entry)

	// Should contain custom args
	assert.Contains(t, script, "console=tty0")
	assert.Contains(t, script, "custom_arg=value")
}

// TestHTTPServer_generateNetbootScript_DirectKernel tests netboot script
// generation when kernel and initrd are directly specified.
func TestHTTPServer_generateNetbootScript_DirectKernel(t *testing.T) {
	cfg := DefaultServerConfig()
	cfg.ExternalURL = "http://192.0.2.10:8080"
	server := NewHTTPServer(cfg, logging.DefaultLogger())

	entry := &BootEntry{
		Name:        "direct",
		Description: "Direct Boot",
		Kernel:      "http://192.0.2.10:8080/vmlinuz",
		Initrd:      "http://192.0.2.10:8080/initrd",
		Args:        "console=tty0",
	}

	script := server.generateNetbootScript(entry)

	// Should contain direct kernel URL
	assert.Contains(t, script, "http://192.0.2.10:8080/vmlinuz")
	assert.Contains(t, script, "http://192.0.2.10:8080/initrd")
	assert.Contains(t, script, "console=tty0")
}

// TestHTTPServer_handleBootEntry_WithAutoInstall tests boot entry with autoinstall config.
func TestHTTPServer_handleBootEntry_WithAutoInstall(t *testing.T) {
	tmpDir := t.TempDir()

	// Create autoinstall file
	autoinstallPath := filepath.Join(tmpDir, "user-data")
	err := os.WriteFile(autoinstallPath, []byte("#cloud-config\nautoinstall: true"), 0644)
	require.NoError(t, err)

	cfg := DefaultServerConfig()
	cfg.ExternalURL = "http://192.0.2.10:8080"
	cfg.LocalFilesDir = tmpDir
	cfg.BootEntries = []BootEntry{
		{
			Name:        "ubuntu-auto",
			Description: "Ubuntu Auto Install",
			Kernel:      "http://192.0.2.10:8080/vmlinuz",
			Initrd:      "http://192.0.2.10:8080/initrd",
			AutoInstall: autoinstallPath,
			Args:        "autoinstall",
		},
	}

	server := NewHTTPServer(cfg, logging.DefaultLogger())

	req := httptest.NewRequest("GET", "/boot/ubuntu-auto.ipxe", nil)
	w := httptest.NewRecorder()

	server.handleBootEntry(w, req)

	resp := w.Result()
	defer resp.Body.Close()

	// Should return OK
	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

// TestHTTPServer_handleBootEntry_NotFound tests handling of non-existent boot entry.
func TestHTTPServer_handleBootEntry_NotFound(t *testing.T) {
	cfg := DefaultServerConfig()
	cfg.ExternalURL = "http://192.0.2.10:8080"
	cfg.BootEntries = []BootEntry{
		{
			Name:        "existing",
			Description: "Existing Entry",
			Kernel:      "http://example.com/vmlinuz",
		},
	}

	server := NewHTTPServer(cfg, logging.DefaultLogger())

	req := httptest.NewRequest("GET", "/boot/nonexistent.ipxe", nil)
	w := httptest.NewRecorder()

	server.handleBootEntry(w, req)

	resp := w.Result()
	defer resp.Body.Close()

	// Should return 404
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}
