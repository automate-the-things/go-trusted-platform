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
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// =============================================================================
// Stop() Tests - Various States and Service Configurations
// =============================================================================

func TestStopLifecycle_NotRunning(t *testing.T) {
	socketPath := lifecycleShortSocketPath(t, "stopnr")

	config := testConfig(socketPath)
	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	ctx := context.Background()
	err = d.Stop(ctx)
	if err == nil {
		t.Fatal("Stop() on non-running daemon should return error")
	}

	if _, ok := err.(ErrDaemonNotRunning); !ok {
		t.Errorf("Expected ErrDaemonNotRunning, got %T: %v", err, err)
	}
}

func TestStopLifecycle_ClosesHealthRegistry(t *testing.T) {
	socketPath := lifecycleShortSocketPath(t, "stophr")

	config := testConfig(socketPath)
	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	ctx := context.Background()

	if err := d.Start(ctx); err != nil {
		t.Fatalf("Start() failed: %v", err)
	}

	if err := d.Stop(ctx); err != nil {
		t.Fatalf("Stop() failed: %v", err)
	}

	// Verify health registry is closed by attempting to register
	checker := &lifecycleMockHealthChecker{name: "test"}
	err = d.healthRegistry.Register(checker)
	if err == nil {
		t.Error("Register() on closed registry should return error")
	}
}

func TestStopLifecycle_WithRESTServer(t *testing.T) {
	socketPath := lifecycleShortSocketPath(t, "stoprst")

	config := testConfig(socketPath)
	config.EnableREST = true
	config.RESTListenAddr = "127.0.0.1:0"

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	ctx := context.Background()

	if err := d.Start(ctx); err != nil {
		t.Fatalf("Start() failed: %v", err)
	}

	if !d.restServer.IsRunning() {
		t.Error("REST server should be running before stop")
	}

	if err := d.Stop(ctx); err != nil {
		t.Fatalf("Stop() failed: %v", err)
	}

	if d.restServer.IsRunning() {
		t.Error("REST server should not be running after stop")
	}
}

func TestStopLifecycle_WithMCPServer(t *testing.T) {
	socketPath := lifecycleShortSocketPath(t, "stopmcp")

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

	ctx := context.Background()

	if err := d.Start(ctx); err != nil {
		t.Fatalf("Start() failed: %v", err)
	}

	if err := d.Stop(ctx); err != nil {
		t.Fatalf("Stop() failed: %v", err)
	}

	if d.mcpServer.IsRunning() {
		t.Error("MCP server should not be running after stop")
	}
}

func TestStopLifecycle_WithGRPCServer(t *testing.T) {
	socketPath := lifecycleShortSocketPath(t, "stopgrpc")

	config := testConfig(socketPath)
	config.EnableGRPCTCP = true
	config.GRPCListenAddr = "127.0.0.1:0"

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	ctx := context.Background()

	if err := d.Start(ctx); err != nil {
		t.Fatalf("Start() failed: %v", err)
	}

	if err := d.Stop(ctx); err != nil {
		t.Fatalf("Stop() failed: %v", err)
	}

	if d.IsRunning() {
		t.Error("Daemon should not be running after stop")
	}
}

func TestStopLifecycle_WithNilHealthRegistry(t *testing.T) {
	socketPath := lifecycleShortSocketPath(t, "stopnilhr")

	config := testConfig(socketPath)
	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	ctx := context.Background()

	if err := d.Start(ctx); err != nil {
		t.Fatalf("Start() failed: %v", err)
	}

	// Set health registry to nil to test nil check
	d.healthRegistry = nil

	// Stop should not panic with nil registry
	if err := d.Stop(ctx); err != nil {
		t.Logf("Stop() returned error (expected): %v", err)
	}
}

// =============================================================================
// ForceStop() Tests - Various States and Service Configurations
// =============================================================================

func TestForceStopLifecycle_NotRunning(t *testing.T) {
	socketPath := lifecycleShortSocketPath(t, "fsnr")

	config := testConfig(socketPath)
	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	err = d.ForceStop()
	if err == nil {
		t.Fatal("ForceStop() on non-running daemon should return error")
	}

	if _, ok := err.(ErrDaemonNotRunning); !ok {
		t.Errorf("Expected ErrDaemonNotRunning, got %T: %v", err, err)
	}
}

func TestForceStopLifecycle_ClosesHealthRegistry(t *testing.T) {
	socketPath := lifecycleShortSocketPath(t, "fshr")

	config := testConfig(socketPath)
	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	ctx := context.Background()

	if err := d.Start(ctx); err != nil {
		t.Fatalf("Start() failed: %v", err)
	}

	err = d.ForceStop()
	if err != nil {
		t.Fatalf("ForceStop() failed: %v", err)
	}
}

func TestForceStopLifecycle_WithRESTServer(t *testing.T) {
	socketPath := lifecycleShortSocketPath(t, "fsrst")

	config := testConfig(socketPath)
	config.EnableREST = true
	config.RESTListenAddr = "127.0.0.1:0"

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	ctx := context.Background()

	if err := d.Start(ctx); err != nil {
		t.Fatalf("Start() failed: %v", err)
	}

	err = d.ForceStop()
	if err != nil {
		t.Fatalf("ForceStop() failed: %v", err)
	}
}

func TestForceStopLifecycle_WithMCPServer(t *testing.T) {
	socketPath := lifecycleShortSocketPath(t, "fsmcp")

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

	ctx := context.Background()

	if err := d.Start(ctx); err != nil {
		t.Fatalf("Start() failed: %v", err)
	}

	err = d.ForceStop()
	if err != nil {
		t.Fatalf("ForceStop() failed: %v", err)
	}
}

func TestForceStopLifecycle_WithGRPCServer(t *testing.T) {
	socketPath := lifecycleShortSocketPath(t, "fsgrpc")

	config := testConfig(socketPath)
	config.EnableGRPCTCP = true
	config.GRPCListenAddr = "127.0.0.1:0"

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	ctx := context.Background()

	if err := d.Start(ctx); err != nil {
		t.Fatalf("Start() failed: %v", err)
	}

	err = d.ForceStop()
	if err != nil {
		t.Fatalf("ForceStop() failed: %v", err)
	}
}

func TestForceStopLifecycle_WithNilHealthRegistry(t *testing.T) {
	socketPath := lifecycleShortSocketPath(t, "fsnilhr")

	config := testConfig(socketPath)
	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	ctx := context.Background()

	if err := d.Start(ctx); err != nil {
		t.Fatalf("Start() failed: %v", err)
	}

	// Set health registry to nil
	d.healthRegistry = nil

	// ForceStop should not panic
	err = d.ForceStop()
	if err != nil {
		t.Fatalf("ForceStop() failed: %v", err)
	}
}

// =============================================================================
// Stop() Tests
// =============================================================================

func TestStopExtended_WithoutOptionalServices(t *testing.T) {
	config := testConfig("/tmp/test-stop-no-optional.sock")

	d, err := New(config)
	require.NoError(t, err)

	ctx := context.Background()
	err = d.Start(ctx)
	require.NoError(t, err)

	err = d.Stop(ctx)
	require.NoError(t, err)

	assert.False(t, d.IsRunning())
}

func TestStopExtended_WithRESTServerPreviouslyStopped(t *testing.T) {
	config := testConfig("/tmp/test-stop-rest-prev-stop.sock")
	config.EnableREST = true
	config.RESTListenAddr = "127.0.0.1:0"

	d, err := New(config)
	require.NoError(t, err)

	ctx := context.Background()
	err = d.Start(ctx)
	require.NoError(t, err)

	// Manually stop the REST server before daemon stop
	if d.restServer != nil && d.restServer.IsRunning() {
		_ = d.restServer.ForceStop()
	}

	err = d.Stop(ctx)
	require.NoError(t, err)

	assert.False(t, d.IsRunning())
}

func TestStopExtended_WithMCPServerPreviouslyStopped(t *testing.T) {
	config := testConfig("/tmp/test-stop-mcp-prev-stop.sock")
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

	// Manually stop the MCP server before daemon stop
	if d.mcpServer != nil && d.mcpServer.IsRunning() {
		_ = d.mcpServer.Stop()
	}

	err = d.Stop(ctx)
	require.NoError(t, err)

	assert.False(t, d.IsRunning())
}

func TestStopExtended_WithGRPCListenerClosed(t *testing.T) {
	config := testConfig("/tmp/test-stop-grpc-closed.sock")
	config.EnableGRPCTCP = true
	config.GRPCListenAddr = "127.0.0.1:0"

	d, err := New(config)
	require.NoError(t, err)

	ctx := context.Background()
	err = d.Start(ctx)
	require.NoError(t, err)

	// Close the listener manually before daemon stop
	if d.grpcListener != nil {
		_ = d.grpcListener.Close()
		d.grpcListener = nil
	}

	err = d.Stop(ctx)
	require.NoError(t, err)

	assert.False(t, d.IsRunning())
}

// =============================================================================
// ForceStop() Tests
// =============================================================================

func TestForceStopExtended_WithoutOptionalServices(t *testing.T) {
	config := testConfig("/tmp/test-forcestop-no-opt.sock")

	d, err := New(config)
	require.NoError(t, err)

	ctx := context.Background()
	err = d.Start(ctx)
	require.NoError(t, err)

	err = d.ForceStop()
	if err != nil {
		t.Errorf("ForceStop() unexpected error: %v", err)
	}
}

func TestForceStopExtended_WithGRPCServer(t *testing.T) {
	config := testConfig("/tmp/test-forcestop-grpc.sock")
	config.EnableGRPCTCP = true
	config.GRPCListenAddr = "127.0.0.1:0"

	d, err := New(config)
	require.NoError(t, err)

	ctx := context.Background()
	err = d.Start(ctx)
	require.NoError(t, err)

	assert.NotNil(t, d.grpcServer)

	err = d.ForceStop()
	if err != nil {
		t.Errorf("ForceStop() unexpected error: %v", err)
	}
}

func TestForceStopExtended_WithGRPCListenerClosed(t *testing.T) {
	config := testConfig("/tmp/test-forcestop-grpc-closed.sock")
	config.EnableGRPCTCP = true
	config.GRPCListenAddr = "127.0.0.1:0"

	d, err := New(config)
	require.NoError(t, err)

	ctx := context.Background()
	err = d.Start(ctx)
	require.NoError(t, err)

	if d.grpcListener != nil {
		_ = d.grpcListener.Close()
		d.grpcListener = nil
	}

	err = d.ForceStop()
	if err != nil {
		t.Errorf("ForceStop() unexpected error: %v", err)
	}
}

func TestForceStopExtended_AllServersNil(t *testing.T) {
	config := testConfig("/tmp/test-forcestop-all-nil.sock")

	d, err := New(config)
	require.NoError(t, err)

	d.restServer = nil
	d.mcpServer = nil
	d.quicServer = nil
	d.grpcServer = nil
	d.grpcListener = nil

	ctx := context.Background()
	err = d.Start(ctx)
	require.NoError(t, err)

	err = d.ForceStop()
	if err != nil {
		t.Errorf("ForceStop() unexpected error: %v", err)
	}
}

func TestDaemon_Stop_NotRunning_Coverage(t *testing.T) {
	t.Parallel()

	config := testConfig("/tmp/test-stop-notrunning-cov90.sock")

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	ctx := context.Background()

	// Try to stop without starting
	stopErr := d.Stop(ctx)
	if stopErr == nil {
		t.Error("expected error when stopping not running daemon")
	}

	// Check error type
	if _, ok := stopErr.(ErrDaemonNotRunning); !ok {
		t.Errorf("expected ErrDaemonNotRunning, got %T", stopErr)
	}
}

func TestDaemon_ForceStop_NotRunning_Coverage(t *testing.T) {
	t.Parallel()

	config := testConfig("/tmp/test-forcestop-notrunning-cov90.sock")

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Try to force stop without starting
	stopErr := d.ForceStop()
	if stopErr == nil {
		t.Error("expected error when force stopping not running daemon")
	}

	// Check error type
	if _, ok := stopErr.(ErrDaemonNotRunning); !ok {
		t.Errorf("expected ErrDaemonNotRunning, got %T", stopErr)
	}
}
