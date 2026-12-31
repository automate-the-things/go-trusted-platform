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
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// lifecycleShortSocketPath creates a short socket path to avoid Unix domain socket path length limits (108 chars).
// Uses /tmp with a short unique name combining random bytes and test-specific suffix.
func lifecycleShortSocketPath(t *testing.T, suffix string) string {
	b := make([]byte, 4)
	rand.Read(b)
	sockPath := filepath.Join(os.TempDir(), "lc"+hex.EncodeToString(b)+"-"+suffix+".sock")
	t.Cleanup(func() {
		os.Remove(sockPath)
	})
	return sockPath
}

// =============================================================================
// Start() Tests - Various Configurations and Error Scenarios
// =============================================================================

func TestStartLifecycle_AlreadyRunning(t *testing.T) {
	socketPath := lifecycleShortSocketPath(t, "already")

	config := testConfig(socketPath)
	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	defer d.ForceStop()

	ctx := context.Background()

	// First start should succeed
	if err := d.Start(ctx); err != nil {
		t.Fatalf("First Start() failed: %v", err)
	}

	// Second start should fail
	err = d.Start(ctx)
	if err == nil {
		t.Fatal("Second Start() should return error")
	}

	if _, ok := err.(ErrDaemonAlreadyRunning); !ok {
		t.Errorf("Expected ErrDaemonAlreadyRunning, got %T: %v", err, err)
	}
}

func TestStartLifecycle_RunningStateTransitions(t *testing.T) {
	socketPath := lifecycleShortSocketPath(t, "trans")

	config := testConfig(socketPath)
	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	defer d.ForceStop()

	// Initial state
	if d.IsRunning() {
		t.Error("Daemon should not be running initially")
	}

	ctx := context.Background()

	// Start
	if err := d.Start(ctx); err != nil {
		t.Fatalf("Start() failed: %v", err)
	}
	if !d.IsRunning() {
		t.Error("Daemon should be running after Start()")
	}

	// Stop
	if err := d.Stop(ctx); err != nil {
		t.Fatalf("Stop() failed: %v", err)
	}
	if d.IsRunning() {
		t.Error("Daemon should not be running after Stop()")
	}
}

func TestStartLifecycle_WithRESTServer(t *testing.T) {
	socketPath := lifecycleShortSocketPath(t, "rest")

	config := testConfig(socketPath)
	config.EnableREST = true
	config.RESTListenAddr = "127.0.0.1:0"

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	defer d.ForceStop()

	if d.restServer == nil {
		t.Fatal("REST server should be created")
	}

	ctx := context.Background()
	if err := d.Start(ctx); err != nil {
		t.Fatalf("Start() failed: %v", err)
	}

	if !d.restServer.IsRunning() {
		t.Error("REST server should be running after daemon start")
	}
}

func TestStartLifecycle_WithMCPServer(t *testing.T) {
	socketPath := lifecycleShortSocketPath(t, "mcp")

	config := testConfig(socketPath)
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
	defer d.ForceStop()

	if d.mcpServer == nil {
		t.Fatal("MCP server should be created")
	}

	ctx := context.Background()
	if err := d.Start(ctx); err != nil {
		t.Fatalf("Start() failed: %v", err)
	}

	// MCP server should be started
	if !d.mcpServer.IsRunning() {
		t.Error("MCP server should be running after daemon start")
	}
}

func TestStartLifecycle_WithGRPCTCPEnabled(t *testing.T) {
	socketPath := lifecycleShortSocketPath(t, "grpc")

	config := testConfig(socketPath)
	config.EnableGRPCTCP = true
	config.GRPCListenAddr = "127.0.0.1:0"

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	defer func() {
		if d.grpcServer != nil {
			d.grpcServer.Stop()
		}
		if d.grpcListener != nil {
			_ = d.grpcListener.Close()
		}
		d.ForceStop()
	}()

	if d.grpcServer == nil {
		t.Fatal("gRPC server should be created")
	}

	ctx := context.Background()
	if err := d.Start(ctx); err != nil {
		t.Fatalf("Start() failed: %v", err)
	}

	if d.grpcListener == nil {
		t.Error("gRPC listener should be set after start")
	}
}

// =============================================================================
// Start() Tests
// =============================================================================

func TestStartExtended_WithoutOptionalServices(t *testing.T) {
	config := testConfig("/tmp/test-start-no-optional.sock")

	d, err := New(config)
	require.NoError(t, err)

	// Verify daemon can start without optional services
	ctx := context.Background()
	err = d.Start(ctx)
	require.NoError(t, err)
	assert.True(t, d.IsRunning())

	// SDN service is always a non-nil zone-capable stub; only OVS ops need the socket.
	assert.NotNil(t, d.sdnService)
	assert.Nil(t, d.sdnService.OVSClient(), "OVSClient must be nil when OVSSocketPath is empty")
	assert.Nil(t, d.kmsService)
	assert.Nil(t, d.iamService)
	assert.Nil(t, d.tenantService)

	_ = d.Stop(ctx)
}

func TestStartExtended_RESTServerStartWithZeroPort(t *testing.T) {
	config := testConfig("/tmp/test-start-rest-zero.sock")
	config.EnableREST = true
	config.RESTListenAddr = "127.0.0.1:0"

	d, err := New(config)
	require.NoError(t, err)

	ctx := context.Background()
	err = d.Start(ctx)
	require.NoError(t, err)

	assert.True(t, d.IsRunning())
	assert.NotNil(t, d.restServer)

	_ = d.Stop(ctx)
}

func TestStartExtended_MCPServerStartSuccess(t *testing.T) {
	config := testConfig("/tmp/test-start-mcp-success.sock")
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

	ctx := context.Background()
	err = d.Start(ctx)
	require.NoError(t, err)

	assert.True(t, d.IsRunning())

	_ = d.Stop(ctx)
}

func TestStartExtended_GRPCTCPServerCreated(t *testing.T) {
	config := testConfig("/tmp/test-start-grpc-tcp.sock")
	config.EnableGRPCTCP = true
	config.GRPCListenAddr = "127.0.0.1:0"

	d, err := New(config)
	require.NoError(t, err)

	// Server should be created
	assert.NotNil(t, d.grpcServer)

	ctx := context.Background()
	err = d.Start(ctx)
	require.NoError(t, err)

	assert.True(t, d.IsRunning())

	_ = d.Stop(ctx)
}

// =============================================================================
// autoStartServices Tests
// =============================================================================

func TestDaemon_AutoStartServices_ServiceNotFound_Coverage(t *testing.T) {
	t.Parallel()

	config := testConfig("/tmp/test-autostart-notfound-cov90.sock")
	config.Services = map[string]ServiceConfig{
		"nonexistent_service": {Timeout: time.Second,
			Enabled:   true,
			AutoStart: true,
		},
	}

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Call autoStartServices directly
	ctx := context.Background()
	d.autoStartServices(ctx)

	// If we get here without panicking, the test passes
	// The service doesn't exist, so it should skip silently
}

func TestDaemon_AutoStartServices_ServiceDisabled_Coverage(t *testing.T) {
	t.Parallel()

	config := testConfig("/tmp/test-autostart-disabled-cov90.sock")
	config.Services = map[string]ServiceConfig{
		"test_service": {Timeout: time.Second,
			Enabled:   false,
			AutoStart: true,
		},
	}

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Call autoStartServices directly
	ctx := context.Background()
	d.autoStartServices(ctx)

	// If we get here without panicking, the test passes
}

func TestDaemon_AutoStartServices_NoAutoStart_Coverage(t *testing.T) {
	t.Parallel()

	config := testConfig("/tmp/test-autostart-noauto-cov90.sock")
	config.Services = map[string]ServiceConfig{
		"test_service": {Timeout: time.Second,
			Enabled:   true,
			AutoStart: false,
		},
	}

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Call autoStartServices directly
	ctx := context.Background()
	d.autoStartServices(ctx)

	// If we get here without panicking, the test passes
}

// =============================================================================
// Error Tests
// =============================================================================

func TestDaemon_Start_AlreadyRunning_Coverage(t *testing.T) {
	t.Parallel()

	config := testConfig("/tmp/test-start-already-cov90.sock")

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	defer func() {
		_ = d.ForceStop()
	}()

	ctx := context.Background()

	// Start the daemon
	if startErr := d.Start(ctx); startErr != nil {
		t.Fatalf("first Start() failed: %v", startErr)
	}

	// Try to start again
	startErr := d.Start(ctx)
	if startErr == nil {
		t.Error("expected error when starting already running daemon")
	}

	// Check error type
	if _, ok := startErr.(ErrDaemonAlreadyRunning); !ok {
		t.Errorf("expected ErrDaemonAlreadyRunning, got %T", startErr)
	}
}

// =============================================================================
// Start/Stop with Services Tests
// =============================================================================

func TestDaemon_StartStop_WithOptionalServices_Coverage(t *testing.T) {
	t.Parallel()

	config := testConfig("/tmp/test-start-stop-services-cov90.sock")

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	defer func() {
		_ = d.ForceStop()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Start the daemon
	if startErr := d.Start(ctx); startErr != nil {
		t.Fatalf("Start() failed: %v", startErr)
	}

	// Verify it's running
	if !d.IsRunning() {
		t.Error("daemon should be running after Start()")
	}

	// Stop the daemon
	if stopErr := d.Stop(ctx); stopErr != nil {
		t.Fatalf("Stop() failed: %v", stopErr)
	}

	// Verify it's not running
	if d.IsRunning() {
		t.Error("daemon should not be running after Stop()")
	}
}
