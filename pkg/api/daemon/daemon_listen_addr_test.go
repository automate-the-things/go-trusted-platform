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

package daemon

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// =============================================================================
// Daemon.QUICListenAddr Tests
// =============================================================================

func TestDaemon_QUICListenAddr_WithNilServer_Coverage(t *testing.T) {
	t.Parallel()

	config := testConfig("/tmp/test-quic-addr-nil-cov90.sock")
	config.QUICListenAddr = "127.0.0.1:9999"

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Ensure quicServer is nil
	d.quicServer = nil

	// Should return config address when server is nil
	addr := d.QUICListenAddr()
	if addr != "127.0.0.1:9999" {
		t.Errorf("expected config address, got %q", addr)
	}
}

func TestDaemon_QUICListenAddr_WithMockServer_Coverage(t *testing.T) {
	t.Parallel()

	config := testConfig("/tmp/test-quic-addr-mock-cov90.sock")
	config.QUICListenAddr = "127.0.0.1:9999"

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Inject a mock QUIC server
	mockQUIC := &mockQUICServerCov90{
		running:    false,
		listenAddr: "127.0.0.1:8888",
	}
	d.quicServer = mockQUIC

	// Should return server's address
	addr := d.QUICListenAddr()
	if addr != "127.0.0.1:8888" {
		t.Errorf("expected mock server address, got %q", addr)
	}
}

// NOTE: stopServer tests were removed as part of Unix IPC refactoring.
// The Unix socket server was replaced with gRPC over Unix Domain Sockets.

// =============================================================================
// MCPListenAddr Tests
// =============================================================================

func TestDaemon_MCPListenAddr_NilConfig_Coverage(t *testing.T) {
	t.Parallel()

	config := testConfig("/tmp/test-mcp-addr-nil-cov90.sock")

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Set MCPConfig to nil
	d.config.MCPConfig = nil

	// Should return empty string
	addr := d.MCPListenAddr()
	if addr != "" {
		t.Errorf("expected empty string, got %q", addr)
	}
}

func TestDaemon_MCPListenAddr_StdioTransport_Coverage(t *testing.T) {
	t.Parallel()

	config := testConfig("/tmp/test-mcp-addr-stdio-cov90.sock")
	config.MCPConfig = &MCPConfig{
		Transport: "stdio",
		HTTPAddr:  "127.0.0.1:8080",
	}

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Should return empty string for stdio transport
	addr := d.MCPListenAddr()
	if addr != "" {
		t.Errorf("expected empty string for stdio transport, got %q", addr)
	}
}

func TestDaemon_MCPListenAddr_HTTPTransport_Coverage(t *testing.T) {
	t.Parallel()

	config := testConfig("/tmp/test-mcp-addr-http-cov90.sock")
	config.MCPConfig = &MCPConfig{
		Transport: "http",
		HTTPAddr:  "127.0.0.1:8080",
	}

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Should return HTTP address
	addr := d.MCPListenAddr()
	if addr != "127.0.0.1:8080" {
		t.Errorf("expected '127.0.0.1:8080', got %q", addr)
	}
}

// =============================================================================
// RESTListenAddr Tests
// =============================================================================

func TestDaemon_RESTListenAddr_Disabled_Coverage(t *testing.T) {
	t.Parallel()

	config := testConfig("/tmp/test-rest-addr-disabled-cov90.sock")
	config.EnableREST = false
	config.RESTListenAddr = "127.0.0.1:8443"

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Should return empty string when REST is disabled
	addr := d.RESTListenAddr()
	if addr != "" {
		t.Errorf("expected empty string, got %q", addr)
	}
}

func TestDaemon_RESTListenAddr_Enabled_Coverage(t *testing.T) {
	t.Parallel()

	config := testConfig("/tmp/test-rest-addr-enabled-cov90.sock")
	config.EnableREST = true
	config.RESTListenAddr = "127.0.0.1:8443"

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Should return the configured address
	addr := d.RESTListenAddr()
	if addr != "127.0.0.1:8443" {
		t.Errorf("expected '127.0.0.1:8443', got %q", addr)
	}
}

// =============================================================================
// QUICListenAddr() Tests
// =============================================================================

func TestQUICListenAddrExtended_WithEmptyAddr(t *testing.T) {
	config := testConfig("/tmp/test-quic-addr-empty.sock")
	config.EnableQUIC = false
	config.QUICListenAddr = ""

	d, err := New(config)
	require.NoError(t, err)

	addr := d.QUICListenAddr()
	assert.Equal(t, "", addr)
}

func TestQUICListenAddrExtended_ServerNilWithConfigAddr(t *testing.T) {
	config := testConfig("/tmp/test-quic-addr-cfg.sock")
	config.EnableQUIC = false
	config.QUICListenAddr = "192.0.2.100:9444"

	d, err := New(config)
	require.NoError(t, err)

	assert.Nil(t, d.quicServer)

	addr := d.QUICListenAddr()
	assert.Equal(t, "192.0.2.100:9444", addr)
}

// =============================================================================
// QUICListenAddr() Tests - Edge Cases
// =============================================================================

func TestQUICListenAddrLifecycle_WithNilServer(t *testing.T) {
	socketPath := lifecycleShortSocketPath(t, "quicnil")

	config := testConfig(socketPath)
	config.EnableQUIC = false
	config.QUICListenAddr = "0.0.0.0:9444"

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// QUIC server should be nil
	if d.quicServer != nil {
		t.Error("QUIC server should be nil when disabled")
	}

	// Should fall back to config value
	addr := d.QUICListenAddr()
	if addr != "0.0.0.0:9444" {
		t.Errorf("QUICListenAddr() = %q, want %q", addr, "0.0.0.0:9444")
	}
}

func TestQUICListenAddrLifecycle_WithEmptyConfigAddr(t *testing.T) {
	socketPath := lifecycleShortSocketPath(t, "quicempty")

	config := testConfig(socketPath)
	config.EnableQUIC = false
	config.QUICListenAddr = ""

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	addr := d.QUICListenAddr()
	if addr != "" {
		t.Errorf("QUICListenAddr() = %q, want empty string", addr)
	}
}
