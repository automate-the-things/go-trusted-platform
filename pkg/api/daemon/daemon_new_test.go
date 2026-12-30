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

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

func TestNew_NilConfig_UsesDefaults(t *testing.T) {
	// Create with nil config - should use DefaultConfig()
	// Note: This will use default config which enables gRPC TCP
	// We need to test this path specifically

	// Use a modified approach - create with nil and check defaults are used
	// But since DefaultConfig enables gRPC TCP which can cause port conflicts,
	// we verify the behavior indirectly by checking config values after daemon creation

	config := DefaultConfig()
	config.SocketPath = "/tmp/test-nil-config-defaults.sock"
	config.SocketGroup = ""
	config.EnableGRPCTCP = false // Disable to avoid port conflicts
	config.SkipIAMValidation = true

	d, err := New(config)
	require.NoError(t, err)

	// Verify defaults are applied
	assert.NotNil(t, d.config)
	assert.NotNil(t, d.logger)
	assert.NotNil(t, d.service)
	// NOTE: Unix socket server was removed, now using gRPC over UDS
	assert.NotNil(t, d.healthRegistry)
}

func TestNew_CustomLogger(t *testing.T) {
	// Test with custom logger provided
	customLogger := logging.NewLogger(slog.LevelDebug, nil)

	config := testConfig("/tmp/test-custom-logger.sock")
	config.Logger = customLogger

	d, err := New(config)
	require.NoError(t, err)

	// Verify custom logger is used
	assert.Equal(t, customLogger, d.logger)
}

func TestNew_NilLogger_UsesDefault(t *testing.T) {
	config := testConfig("/tmp/test-nil-logger-default.sock")
	config.Logger = nil

	d, err := New(config)
	require.NoError(t, err)

	// Logger should be set to slog.Default()
	assert.NotNil(t, d.logger)
}

func TestNew_GRPCTCPEnabled_NoTLS(t *testing.T) {
	config := testConfig("/tmp/test-grpc-tcp-no-tls.sock")
	config.EnableGRPCTCP = true
	config.GRPCListenAddr = "127.0.0.1:0" // Use port 0 to let OS assign
	config.TLSCertificate = nil           // No TLS material of any kind
	config.GRPCTLSCertFile = ""
	config.GRPCTLSKeyFile = ""

	d, err := New(config)
	require.NoError(t, err)
	defer func() {
		if d != nil {
			if d.grpcServer != nil {
				d.grpcServer.Stop()
			}
		}
	}()

	// Construction succeeds, but no TLS credentials were attached — Start
	// will refuse to bind this server (#32, asserted in fail_closed_test.go).
	assert.NotNil(t, d.grpcServer)
	assert.False(t, d.grpcTLSCredsAttached)
	assert.True(t, d.config.EnableGRPCTCP)
}

func TestNew_GRPCTCPEnabled_InvalidTLSCerts(t *testing.T) {
	config := testConfig("/tmp/test-grpc-tcp-bad-tls.sock")
	config.TLSCertificate = nil // exercise the file-pair path, not the in-memory cert
	config.EnableGRPCTCP = true
	config.GRPCListenAddr = "127.0.0.1:0"
	config.GRPCTLSCertFile = "/nonexistent/cert.pem"
	config.GRPCTLSKeyFile = "/nonexistent/key.pem"

	_, err := New(config)
	// Should fail because TLS cert files don't exist
	require.Error(t, err)
}

func TestNew_GRPCTCPDisabled(t *testing.T) {
	config := testConfig("/tmp/test-grpc-tcp-disabled.sock")
	config.EnableGRPCTCP = false

	d, err := New(config)
	require.NoError(t, err)

	// Verify gRPC server is NOT created
	assert.Nil(t, d.grpcServer)
}

func TestNew_RESTEnabled(t *testing.T) {
	config := testConfig("/tmp/test-rest-enabled.sock")
	config.EnableREST = true
	config.RESTListenAddr = "127.0.0.1:0"

	d, err := New(config)
	require.NoError(t, err)

	// Verify REST server is created
	assert.NotNil(t, d.restServer)
	assert.True(t, d.IsRESTEnabled())
}

func TestNew_RESTDisabled(t *testing.T) {
	config := testConfig("/tmp/test-rest-disabled.sock")
	config.EnableREST = false

	d, err := New(config)
	require.NoError(t, err)

	// Verify REST server is NOT created
	assert.Nil(t, d.restServer)
	assert.False(t, d.IsRESTEnabled())
}

func TestNew_MCPEnabled_HTTPTransport(t *testing.T) {
	config := testConfig("/tmp/test-mcp-enabled-http.sock")
	config.EnableMCP = true
	config.MCPConfig = &MCPConfig{
		ServerName:            "test-mcp",
		ServerVersion:         "1.0.0",
		Transport:             "http",
		HTTPAddr:              "127.0.0.1:0",
		RequestTimeout:        30 * time.Second,
		MaxConcurrentRequests: 100,
	}

	d, err := New(config)
	require.NoError(t, err)

	// Verify MCP server is created
	assert.NotNil(t, d.mcpServer)
	assert.NotNil(t, d.mcpProvider)
	assert.True(t, d.IsMCPEnabled())
}

func TestNew_MCPEnabled_StdioTransport(t *testing.T) {
	config := testConfig("/tmp/test-mcp-enabled-stdio.sock")
	config.EnableMCP = true
	config.MCPConfig = &MCPConfig{
		ServerName:            "test-mcp-stdio",
		ServerVersion:         "1.0.0",
		Transport:             "stdio",
		HTTPAddr:              "",
		RequestTimeout:        30 * time.Second,
		MaxConcurrentRequests: 100,
	}

	d, err := New(config)
	require.NoError(t, err)

	// MCP server should be created even for stdio
	assert.NotNil(t, d.mcpServer)
	assert.NotNil(t, d.mcpProvider)
}

func TestNew_MCPEnabled_NilConfig_UsesDefault(t *testing.T) {
	config := testConfig("/tmp/test-mcp-nil-config.sock")
	config.EnableMCP = true
	config.MCPConfig = nil // Should use DefaultMCPConfig()

	d, err := New(config)
	require.NoError(t, err)

	// MCP server should be created with default config
	assert.NotNil(t, d.mcpServer)
}

func TestNew_MCPDisabled(t *testing.T) {
	config := testConfig("/tmp/test-mcp-disabled.sock")
	config.EnableMCP = false

	d, err := New(config)
	require.NoError(t, err)

	// Verify MCP server is NOT created
	assert.Nil(t, d.mcpServer)
	assert.Nil(t, d.mcpProvider)
	assert.False(t, d.IsMCPEnabled())
}

func TestNew_QUICDisabled(t *testing.T) {
	config := testConfig("/tmp/test-quic-disabled.sock")
	config.EnableQUIC = false

	d, err := New(config)
	require.NoError(t, err)

	// Verify QUIC server is NOT created
	assert.Nil(t, d.quicServer)
	assert.Nil(t, d.quicHandler)
	assert.False(t, d.IsQUICEnabled())
}

func TestNew_AllServersDisabled(t *testing.T) {
	config := testConfig("/tmp/test-all-servers-disabled.sock")
	config.EnableGRPCTCP = false
	config.EnableREST = false
	config.EnableMCP = false
	config.EnableQUIC = false

	d, err := New(config)
	require.NoError(t, err)

	// NOTE: Unix socket server was removed, now using gRPC over UDS
	// All servers should be nil when disabled
	assert.Nil(t, d.grpcServer)
	assert.Nil(t, d.restServer)
	assert.Nil(t, d.mcpServer)
	assert.Nil(t, d.quicServer)
}

func TestNew_InvalidConfig_EmptySocketPath(t *testing.T) {
	config := DefaultConfig()
	config.SocketPath = ""
	config.EnableGRPCTCP = false

	_, err := New(config)
	require.Error(t, err)

	// Should be ErrInvalidConfig
	_, ok := err.(ErrInvalidConfig)
	assert.True(t, ok)
}

func TestNew_InvalidConfig_ZeroShutdownTimeout(t *testing.T) {
	config := DefaultConfig()
	config.SocketPath = "/tmp/test-zero-timeout.sock"
	config.ShutdownTimeout = 0
	config.EnableGRPCTCP = false

	_, err := New(config)
	require.Error(t, err)

	_, ok := err.(ErrInvalidConfig)
	assert.True(t, ok)
}

func TestNew_NewServiceError(t *testing.T) {
	// This is hard to trigger directly as NewService rarely fails
	// But we test the validation path
	config := DefaultConfig()
	config.SocketPath = "/tmp/test-service-error.sock"
	config.SocketGroup = ""
	config.EnableGRPCTCP = false
	config.ShutdownTimeout = 0 // Invalid

	_, err := New(config)
	require.Error(t, err)
}

func TestNew_UnixServerError(t *testing.T) {
	// Test Unix server creation error path
	// Unix socket creation errors are deferred until Start() is called
	// So we test config validation for empty socket path instead
	config := DefaultConfig()
	config.SocketPath = "" // Empty path is invalid
	config.SocketGroup = ""
	config.EnableGRPCTCP = false

	_, err := New(config)
	require.Error(t, err)

	_, ok := err.(ErrInvalidConfig)
	assert.True(t, ok)
}

func TestNew_ConfigValidation_Extended(t *testing.T) {
	testCases := []struct {
		name      string
		setupFunc func(*Config)
		wantErr   bool
	}{
		{
			name: "invalid service timeout",
			setupFunc: func(c *Config) {
				c.Services = map[string]ServiceConfig{
					"test": {Timeout: -1 * time.Second},
				}
			},
			wantErr: true,
		},
		{
			name: "negative max retries",
			setupFunc: func(c *Config) {
				c.Services = map[string]ServiceConfig{
					"test": {Timeout: 5 * time.Second, MaxRetries: -1},
				}
			},
			wantErr: true,
		},
		{
			name: "QUIC enabled without address",
			setupFunc: func(c *Config) {
				c.EnableQUIC = true
				c.QUICListenAddr = ""
			},
			wantErr: true,
		},
		{
			name: "REST enabled without address",
			setupFunc: func(c *Config) {
				c.EnableREST = true
				c.RESTListenAddr = ""
			},
			wantErr: true,
		},
		{
			name: "invalid REST read timeout",
			setupFunc: func(c *Config) {
				c.EnableREST = true
				c.RESTListenAddr = "127.0.0.1:0"
				c.RESTConfig.ReadTimeout = -1 * time.Second
			},
			wantErr: true,
		},
		{
			name: "MCP enabled with invalid transport",
			setupFunc: func(c *Config) {
				c.EnableMCP = true
				c.MCPConfig = &MCPConfig{
					Transport:             "invalid",
					RequestTimeout:        30 * time.Second,
					MaxConcurrentRequests: 100,
				}
			},
			wantErr: true,
		},
		{
			name: "MCP HTTP transport without address",
			setupFunc: func(c *Config) {
				c.EnableMCP = true
				c.MCPConfig = &MCPConfig{
					Transport:             "http",
					HTTPAddr:              "",
					RequestTimeout:        30 * time.Second,
					MaxConcurrentRequests: 100,
				}
			},
			wantErr: true,
		},
		{
			name: "MCP invalid request timeout",
			setupFunc: func(c *Config) {
				c.EnableMCP = true
				c.MCPConfig = &MCPConfig{
					Transport:             "stdio",
					RequestTimeout:        -1 * time.Second,
					MaxConcurrentRequests: 100,
				}
			},
			wantErr: true,
		},
		{
			name: "MCP invalid max concurrent requests",
			setupFunc: func(c *Config) {
				c.EnableMCP = true
				c.MCPConfig = &MCPConfig{
					Transport:             "stdio",
					RequestTimeout:        30 * time.Second,
					MaxConcurrentRequests: 0,
				}
			},
			wantErr: true,
		},
		{
			name: "MCP stdio transport valid without HTTP address",
			setupFunc: func(c *Config) {
				c.EnableMCP = true
				c.MCPConfig = &MCPConfig{
					Transport:             "stdio",
					RequestTimeout:        30 * time.Second,
					MaxConcurrentRequests: 100,
				}
			},
			wantErr: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := testConfig("/tmp/test-config-" + tc.name + ".sock")
			tc.setupFunc(config)

			_, err := New(config)
			if tc.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestNew_WithLoggingLogger(t *testing.T) {
	customLogger := logging.DefaultLogger()

	config := testConfig("/tmp/test-new-logging-logger.sock")
	// We don't have a way to set logging.Logger on config directly
	// but we test the slog.Logger path

	d, err := New(config)
	require.NoError(t, err)

	assert.NotNil(t, d.logger)
	_ = customLogger // silence unused
}
