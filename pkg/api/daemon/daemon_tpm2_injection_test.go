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
	"context"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// =============================================================================
// Daemon.SetTPM2Service Tests for Edge Cases
// =============================================================================

func TestDaemon_SetTPM2Service_WithMockServers_Coverage(t *testing.T) {
	t.Parallel()

	config := testConfig("/tmp/test-setidevid-mock-cov90.sock")

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Set all servers to nil to test early return paths
	d.concreteRestServer = nil
	d.quicHandler = nil
	d.mcpProvider = nil

	// SetTPM2Service with nil service should return early
	d.SetTPM2Service(nil)

	// If we get here without panicking, the test passes
}

func TestDaemon_SetTPM2Service_WithOnlyRESTServer_Coverage(t *testing.T) {
	t.Parallel()

	config := testConfig("/tmp/test-setidevid-rest-cov90.sock")
	config.EnableREST = true
	config.RESTListenAddr = "127.0.0.1:0"

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Set other handlers to nil
	d.quicHandler = nil
	d.mcpProvider = nil

	// SetTPM2Service with nil should not panic and should return early
	d.SetTPM2Service(nil)
}

func TestDaemon_SetTPM2Service_WithOnlyQUICHandler_Coverage(t *testing.T) {
	t.Parallel()

	config := testConfig("/tmp/test-setidevid-quic-cov90.sock")

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Set REST and MCP to nil, but set a mock QUIC handler
	d.concreteRestServer = nil
	d.mcpProvider = nil
	// Note: quicHandler is already nil from New() if QUIC is not enabled

	// SetTPM2Service with nil should not panic and should return early
	d.SetTPM2Service(nil)
}

func TestDaemon_SetTPM2Service_WithOnlyMCPProvider_Coverage(t *testing.T) {
	t.Parallel()

	config := testConfig("/tmp/test-setidevid-mcp-cov90.sock")
	config.Logger = logging.NewLogger(slog.LevelDebug, nil)

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Set REST and QUIC to nil
	d.concreteRestServer = nil
	d.quicHandler = nil

	// Create a minimal MCP provider
	d.mcpProvider = NewMCPServiceProvider(&MCPServiceProviderConfig{
		Logger: config.Logger.Slog(),
	})

	// SetTPM2Service with nil should not panic and should return early
	d.SetTPM2Service(nil)
}

// =============================================================================
// SetTPM2Service() Tests
// =============================================================================

func TestSetTPM2ServiceExtended_WithNilService(t *testing.T) {
	config := testConfig("/tmp/test-setidevid-nil.sock")
	config.EnableREST = true
	config.RESTListenAddr = "127.0.0.1:0"

	d, err := New(config)
	require.NoError(t, err)

	// Calling with nil should return early without panic
	d.SetTPM2Service(nil)
}

func TestSetTPM2ServiceExtended_WithRESTOnly(t *testing.T) {
	config := testConfig("/tmp/test-setidevid-rest.sock")
	config.EnableREST = true
	config.RESTListenAddr = "127.0.0.1:0"
	config.EnableMCP = false
	config.EnableQUIC = false

	d, err := New(config)
	require.NoError(t, err)

	assert.NotNil(t, d.restServer)
	assert.Nil(t, d.quicHandler)

	d.SetTPM2Service(nil)
}

func TestSetTPM2ServiceExtended_WithMCPOnly(t *testing.T) {
	config := testConfig("/tmp/test-setidevid-mcp.sock")
	config.EnableREST = false
	config.EnableMCP = true
	config.MCPConfig = &MCPConfig{
		ServerName:            "test-mcp",
		ServerVersion:         "1.0.0",
		Transport:             "http",
		HTTPAddr:              "127.0.0.1:0",
		RequestTimeout:        30 * time.Second,
		MaxConcurrentRequests: 100,
	}
	config.EnableQUIC = false

	d, err := New(config)
	require.NoError(t, err)

	assert.Nil(t, d.restServer)
	assert.NotNil(t, d.mcpProvider)

	d.SetTPM2Service(nil)
}

func TestSetTPM2ServiceExtended_WithQUICOnly(t *testing.T) {
	config := testConfig("/tmp/test-setidevid-quic.sock")
	config.EnableREST = false
	config.EnableMCP = false
	config.EnableQUIC = true
	config.QUICListenAddr = "127.0.0.1:0"

	d, err := New(config)
	require.NoError(t, err)

	assert.Nil(t, d.restServer)
	assert.Nil(t, d.mcpProvider)

	d.SetTPM2Service(nil)
}

// =============================================================================
// SetTPM2Service Tests
// =============================================================================

func TestSetTPM2ServiceLifecycle_NilServiceEarlyReturn(t *testing.T) {
	tests := []struct {
		name        string
		enableREST  bool
		enableMCP   bool
		enableQUIC  bool
		description string
	}{
		{
			name:        "nil_with_no_protocols",
			enableREST:  false,
			enableMCP:   false,
			enableQUIC:  false,
			description: "nil service returns early without protocol handlers",
		},
		{
			name:        "nil_with_rest_only",
			enableREST:  true,
			enableMCP:   false,
			enableQUIC:  false,
			description: "nil service with REST enabled returns early",
		},
		{
			name:        "nil_with_mcp_only",
			enableREST:  false,
			enableMCP:   true,
			enableQUIC:  false,
			description: "nil service with MCP enabled returns early",
		},
		{
			name:        "nil_with_all_protocols",
			enableREST:  true,
			enableMCP:   true,
			enableQUIC:  true,
			description: "nil service with all protocols returns early",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			socketPath := lifecycleShortSocketPath(t, tt.name)

			config := testConfig(socketPath)
			config.EnableREST = tt.enableREST
			if tt.enableREST {
				config.RESTListenAddr = "127.0.0.1:0"
			}
			config.EnableMCP = tt.enableMCP
			if tt.enableMCP {
				config.MCPConfig = &MCPConfig{
					ServerName:            "test-mcp",
					ServerVersion:         "1.0.0",
					Transport:             "http",
					HTTPAddr:              "127.0.0.1:0",
					RequestTimeout:        30 * time.Second,
					MaxConcurrentRequests: 100,
				}
			}
			config.EnableQUIC = tt.enableQUIC
			if tt.enableQUIC {
				config.QUICListenAddr = "127.0.0.1:0"
			}

			d, err := New(config)
			if err != nil {
				t.Fatalf("New() failed: %v", err)
			}

			// Pre-condition: tpm2Service should be nil
			if d.tpm2Service != nil {
				t.Error("tpm2Service should be nil before SetTPM2Service")
			}

			// Calling with nil should return early
			d.SetTPM2Service(nil)

			// Post-condition: tpm2Service should still be nil
			if d.tpm2Service != nil {
				t.Error("tpm2Service should remain nil after SetTPM2Service(nil)")
			}
		})
	}
}

func TestSetTPM2ServiceLifecycle_ConcurrentAccess(t *testing.T) {
	socketPath := lifecycleShortSocketPath(t, "conc")

	config := testConfig(socketPath)
	config.EnableREST = true
	config.RESTListenAddr = "127.0.0.1:0"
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
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Launch concurrent SetTPM2Service calls to test thread safety
	var wg sync.WaitGroup
	const numGoroutines = 100

	for i := 0; i < numGoroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Calling with nil exercises the lock but returns early
			d.SetTPM2Service(nil)
		}()
	}

	wg.Wait()
	// Test passes if no race conditions detected (run with -race flag)
}

func TestSetTPM2ServiceLifecycle_WithRunningDaemon(t *testing.T) {
	socketPath := lifecycleShortSocketPath(t, "running")

	config := testConfig(socketPath)
	config.EnableREST = true
	config.RESTListenAddr = "127.0.0.1:0"

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	defer d.ForceStop()

	ctx := context.Background()

	// Start daemon
	if err := d.Start(ctx); err != nil {
		t.Fatalf("Start() failed: %v", err)
	}

	// SetTPM2Service with nil should work while daemon is running
	d.SetTPM2Service(nil)

	if !d.IsRunning() {
		t.Error("Daemon should still be running after SetTPM2Service")
	}
}
