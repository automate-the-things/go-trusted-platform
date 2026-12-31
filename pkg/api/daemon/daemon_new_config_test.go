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
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/quic"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// =============================================================================
// New() Tests - Configuration Edge Cases
// =============================================================================

func TestNewLifecycle_WithEmptySocketPath(t *testing.T) {
	config := &Config{
		SocketPath:        "",
		ShutdownTimeout:   10 * time.Second,
		Services:          map[string]ServiceConfig{},
		SkipIAMValidation: true,
	}

	_, err := New(config)
	if err == nil {
		t.Fatal("New() should fail with empty socket path")
	}

	if _, ok := err.(ErrInvalidConfig); !ok {
		t.Errorf("Expected ErrInvalidConfig, got %T: %v", err, err)
	}
}

func TestNewLifecycle_WithZeroShutdownTimeout(t *testing.T) {
	socketPath := lifecycleShortSocketPath(t, "zerot")

	config := &Config{
		SocketPath:        socketPath,
		ShutdownTimeout:   0,
		Services:          map[string]ServiceConfig{},
		SkipIAMValidation: true,
	}

	_, err := New(config)
	if err == nil {
		t.Fatal("New() should fail with zero shutdown timeout")
	}

	if _, ok := err.(ErrInvalidConfig); !ok {
		t.Errorf("Expected ErrInvalidConfig, got %T: %v", err, err)
	}
}

func TestNewLifecycle_WithInvalidServiceTimeout(t *testing.T) {
	socketPath := lifecycleShortSocketPath(t, "invst")

	config := testConfig(socketPath)
	config.Services = map[string]ServiceConfig{
		"test-service": {
			Enabled:    true,
			AutoStart:  false,
			Timeout:    0, // Invalid
			MaxRetries: 3,
		},
	}

	_, err := New(config)
	if err == nil {
		t.Fatal("New() should fail with zero service timeout")
	}

	if _, ok := err.(ErrInvalidConfig); !ok {
		t.Errorf("Expected ErrInvalidConfig, got %T: %v", err, err)
	}
}

func TestNewLifecycle_WithNegativeMaxRetries(t *testing.T) {
	socketPath := lifecycleShortSocketPath(t, "negrt")

	config := testConfig(socketPath)
	config.Services = map[string]ServiceConfig{
		"test-service": {
			Enabled:    true,
			AutoStart:  false,
			Timeout:    10 * time.Second,
			MaxRetries: -1, // Invalid
		},
	}

	_, err := New(config)
	if err == nil {
		t.Fatal("New() should fail with negative max retries")
	}

	if _, ok := err.(ErrInvalidConfig); !ok {
		t.Errorf("Expected ErrInvalidConfig, got %T: %v", err, err)
	}
}

func TestNewLifecycle_WithInvalidMCPTransport(t *testing.T) {
	socketPath := lifecycleShortSocketPath(t, "invmcp")

	config := testConfig(socketPath)
	config.EnableMCP = true
	config.MCPConfig = &MCPConfig{
		ServerName:            "test",
		ServerVersion:         "1.0.0",
		Transport:             "invalid", // Invalid transport
		HTTPAddr:              "127.0.0.1:9445",
		RequestTimeout:        30 * time.Second,
		MaxConcurrentRequests: 100,
	}

	_, err := New(config)
	if err == nil {
		t.Fatal("New() should fail with invalid MCP transport")
	}

	if _, ok := err.(ErrInvalidConfig); !ok {
		t.Errorf("Expected ErrInvalidConfig, got %T: %v", err, err)
	}
}

func TestNewLifecycle_WithMCPHTTPTransportNoAddr(t *testing.T) {
	socketPath := lifecycleShortSocketPath(t, "mcpnoaddr")

	config := testConfig(socketPath)
	config.EnableMCP = true
	config.MCPConfig = &MCPConfig{
		ServerName:            "test",
		ServerVersion:         "1.0.0",
		Transport:             "http",
		HTTPAddr:              "", // Invalid for HTTP transport
		RequestTimeout:        30 * time.Second,
		MaxConcurrentRequests: 100,
	}

	_, err := New(config)
	if err == nil {
		t.Fatal("New() should fail with empty HTTP address for HTTP transport")
	}

	if _, ok := err.(ErrInvalidConfig); !ok {
		t.Errorf("Expected ErrInvalidConfig, got %T: %v", err, err)
	}
}

func TestNewLifecycle_WithQUICEnabledNoAddr(t *testing.T) {
	socketPath := lifecycleShortSocketPath(t, "quicnoaddr")

	config := testConfig(socketPath)
	config.EnableQUIC = true
	config.QUICListenAddr = "" // Invalid when QUIC enabled

	_, err := New(config)
	if err == nil {
		t.Fatal("New() should fail with empty QUIC address when QUIC enabled")
	}

	if _, ok := err.(ErrInvalidConfig); !ok {
		t.Errorf("Expected ErrInvalidConfig, got %T: %v", err, err)
	}
}

func TestNewLifecycle_WithRESTEnabledNoAddr(t *testing.T) {
	socketPath := lifecycleShortSocketPath(t, "restnoaddr")

	config := testConfig(socketPath)
	config.EnableREST = true
	config.RESTListenAddr = "" // Invalid when REST enabled

	_, err := New(config)
	if err == nil {
		t.Fatal("New() should fail with empty REST address when REST enabled")
	}

	if _, ok := err.(ErrInvalidConfig); !ok {
		t.Errorf("Expected ErrInvalidConfig, got %T: %v", err, err)
	}
}

// =============================================================================
// New() Tests
// =============================================================================

func TestNewExtended_WithNilCAService(t *testing.T) {
	config := testConfig("/tmp/test-new-nil-ca.sock")
	config.CAService = nil

	d, err := New(config)
	require.NoError(t, err)

	assert.NotNil(t, d.caService)
}

func TestNewExtended_WithNilVTPMService(t *testing.T) {
	config := testConfig("/tmp/test-new-nil-vtpm.sock")
	config.VTPMService = nil

	d, err := New(config)
	require.NoError(t, err)

	assert.Nil(t, d.vtpmService)
}

func TestNewExtended_WithNilDeviceService(t *testing.T) {
	config := testConfig("/tmp/test-new-nil-device.sock")
	config.DeviceService = nil

	d, err := New(config)
	require.NoError(t, err)

	assert.Nil(t, d.deviceService)
}

func TestNewExtended_WithQUICEnabled_CustomConfig_NoTLS(t *testing.T) {
	config := testConfig("/tmp/test-new-quic-custom.sock")
	config.EnableQUIC = true
	config.QUICListenAddr = "127.0.0.1:9444"
	config.QUICConfig = quic.DefaultServerConfig()
	config.QUICConfig.ListenAddr = "127.0.0.1:9445"

	// QUIC requires TLS configuration, so this should fail
	_, err := New(config)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "TLS")
}

func TestNewExtended_WithQUICEnabled_AddrOverride_NoTLS(t *testing.T) {
	config := testConfig("/tmp/test-new-quic-override.sock")
	config.EnableQUIC = true
	config.QUICListenAddr = "198.18.0.1:9999"
	config.QUICConfig = quic.DefaultServerConfig()
	config.QUICConfig.ListenAddr = "192.0.2.1:8888"

	// QUIC requires TLS configuration, so this should fail
	_, err := New(config)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "TLS")
}

func TestNewExtended_WithNilLogger(t *testing.T) {
	config := testConfig("/tmp/test-new-nil-logger.sock")
	config.Logger = nil

	d, err := New(config)
	require.NoError(t, err)

	assert.NotNil(t, d.logger)
}

func TestNewExtended_WithCustomLogger(t *testing.T) {
	customLogger := logging.NewLogger(slog.LevelWarn, nil)

	config := testConfig("/tmp/test-new-custom-logger.sock")
	config.Logger = customLogger

	d, err := New(config)
	require.NoError(t, err)

	assert.Equal(t, customLogger, d.logger)
}

func TestNewExtended_ServiceCreated(t *testing.T) {
	config := testConfig("/tmp/test-new-svc-created.sock")

	d, err := New(config)
	require.NoError(t, err)

	assert.NotNil(t, d.service)
}

// =============================================================================
// Configuration Error Tests
// =============================================================================

func TestNewExtended_GRPCTLSFilesInvalid(t *testing.T) {
	config := testConfig("/tmp/test-new-grpc-tls-invalid.sock")
	config.TLSCertificate = nil // exercise the file-pair path, not the in-memory cert
	config.EnableGRPCTCP = true
	config.GRPCListenAddr = "127.0.0.1:0"
	config.GRPCTLSCertFile = "/nonexistent/cert.pem"
	config.GRPCTLSKeyFile = "/nonexistent/key.pem"

	_, err := New(config)
	require.Error(t, err)
}

func TestNewExtended_RESTConfigInvalidTimeout(t *testing.T) {
	config := testConfig("/tmp/test-new-rest-invalid.sock")
	config.EnableREST = true
	config.RESTListenAddr = "127.0.0.1:0"
	config.RESTConfig.ReadTimeout = -1 * time.Second

	_, err := New(config)
	require.Error(t, err)
}

// =============================================================================
// Default Logger Tests
// =============================================================================

func TestNewExtended_ServiceWithNilApp(t *testing.T) {
	config := testConfig("/tmp/test-new-nil-app.sock")
	config.App = nil

	d, err := New(config)
	require.NoError(t, err)

	assert.NotNil(t, d.service)
}

func TestNewExtended_MCPServerWithNilApp(t *testing.T) {
	config := testConfig("/tmp/test-mcp-nil-app.sock")
	config.EnableMCP = true
	config.MCPConfig = &MCPConfig{
		ServerName:            "test-mcp",
		ServerVersion:         "1.0.0",
		Transport:             "http",
		HTTPAddr:              "127.0.0.1:0",
		RequestTimeout:        30 * time.Second,
		MaxConcurrentRequests: 100,
	}
	config.App = nil

	d, err := New(config)
	require.NoError(t, err)

	assert.NotNil(t, d.mcpServer)
}

func TestNewExtended_QUICHandlerWithNilApp(t *testing.T) {
	config := testConfig("/tmp/test-quic-nil-app.sock")
	config.EnableQUIC = true
	config.QUICListenAddr = "127.0.0.1:0"
	config.App = nil

	d, err := New(config)
	require.NoError(t, err)

	assert.NotNil(t, d.config)
}
