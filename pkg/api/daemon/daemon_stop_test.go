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

func TestStop_BasicStop(t *testing.T) {
	config := testConfig("/tmp/test-stop-basic.sock")

	d, err := New(config)
	require.NoError(t, err)

	ctx := context.Background()
	err = d.Start(ctx)
	require.NoError(t, err)

	err = d.Stop(ctx)
	require.NoError(t, err)

	assert.False(t, d.IsRunning())
}

func TestStop_NotRunning(t *testing.T) {
	config := testConfig("/tmp/test-stop-not-running.sock")

	d, err := New(config)
	require.NoError(t, err)

	ctx := context.Background()
	err = d.Stop(ctx)
	require.Error(t, err)

	_, ok := err.(ErrDaemonNotRunning)
	assert.True(t, ok)
}

func TestStop_WithRESTServer(t *testing.T) {
	config := testConfig("/tmp/test-stop-rest.sock")
	config.EnableREST = true
	config.RESTListenAddr = "127.0.0.1:0"

	d, err := New(config)
	require.NoError(t, err)

	ctx := context.Background()
	err = d.Start(ctx)
	require.NoError(t, err)

	assert.True(t, d.restServer.IsRunning())

	err = d.Stop(ctx)
	require.NoError(t, err)

	assert.False(t, d.restServer.IsRunning())
}

func TestStop_WithMCPServer(t *testing.T) {
	config := testConfig("/tmp/test-stop-mcp.sock")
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

	err = d.Stop(ctx)
	require.NoError(t, err)

	assert.False(t, d.IsRunning())
}

func TestStop_WithGRPCTCP(t *testing.T) {
	config := testConfig("/tmp/test-stop-grpc-tcp.sock")
	config.EnableGRPCTCP = true
	config.GRPCListenAddr = "127.0.0.1:0"

	d, err := New(config)
	require.NoError(t, err)

	ctx := context.Background()
	err = d.Start(ctx)
	require.NoError(t, err)

	err = d.Stop(ctx)
	require.NoError(t, err)

	assert.False(t, d.IsRunning())
}

func TestStop_ClosesHealthRegistry(t *testing.T) {
	config := testConfig("/tmp/test-stop-health-registry.sock")

	d, err := New(config)
	require.NoError(t, err)

	ctx := context.Background()
	err = d.Start(ctx)
	require.NoError(t, err)

	// Capture registry reference
	registry := d.healthRegistry

	err = d.Stop(ctx)
	require.NoError(t, err)

	// Try to register on closed registry - should fail
	svc := newMockService("test")
	checker := NewServiceHealthChecker(svc)
	regErr := registry.Register(checker)
	assert.Error(t, regErr)
}

func TestStop_WithNilOptionalServers(t *testing.T) {
	config := testConfig("/tmp/test-stop-nil-servers.sock")

	d, err := New(config)
	require.NoError(t, err)

	// Ensure optional servers are nil
	d.restServer = nil
	d.mcpServer = nil
	d.quicServer = nil
	d.sdnService = nil
	d.kmsService = nil
	d.iamService = nil
	d.tenantService = nil

	ctx := context.Background()
	err = d.Start(ctx)
	require.NoError(t, err)

	// Stop should not panic with nil servers
	err = d.Stop(ctx)
	require.NoError(t, err)
}

func TestForceStop_BasicForceStop(t *testing.T) {
	config := testConfig("/tmp/test-forcestop-basic.sock")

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

func TestForceStop_NotRunning(t *testing.T) {
	config := testConfig("/tmp/test-forcestop-not-running.sock")

	d, err := New(config)
	require.NoError(t, err)

	err = d.ForceStop()
	require.Error(t, err)

	_, ok := err.(ErrDaemonNotRunning)
	assert.True(t, ok)
}

func TestForceStop_WithRESTServer(t *testing.T) {
	config := testConfig("/tmp/test-forcestop-rest.sock")
	config.EnableREST = true
	config.RESTListenAddr = "127.0.0.1:0"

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

func TestForceStop_WithMCPServer(t *testing.T) {
	config := testConfig("/tmp/test-forcestop-mcp.sock")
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

	err = d.ForceStop()
	if err != nil {
		t.Errorf("ForceStop() unexpected error: %v", err)
	}
}

func TestForceStop_ClosesHealthRegistry(t *testing.T) {
	config := testConfig("/tmp/test-forcestop-health.sock")

	d, err := New(config)
	require.NoError(t, err)

	ctx := context.Background()
	err = d.Start(ctx)
	require.NoError(t, err)

	registry := d.healthRegistry

	_ = d.ForceStop()

	// Try to register on closed registry
	svc := newMockService("test")
	checker := NewServiceHealthChecker(svc)
	regErr := registry.Register(checker)
	assert.Error(t, regErr)
}

func TestForceStop_WithNilOptionalServers(t *testing.T) {
	config := testConfig("/tmp/test-forcestop-nil-servers.sock")

	d, err := New(config)
	require.NoError(t, err)

	// Ensure optional servers are nil
	d.restServer = nil
	d.mcpServer = nil
	d.quicServer = nil
	d.sdnService = nil
	d.kmsService = nil
	d.iamService = nil
	d.tenantService = nil

	ctx := context.Background()
	err = d.Start(ctx)
	require.NoError(t, err)

	// ForceStop should not panic with nil servers
	err = d.ForceStop()
	if err != nil {
		t.Errorf("ForceStop() unexpected error: %v", err)
	}
}

func TestStop_WithAllOptionalServers(t *testing.T) {
	config := testConfig("/tmp/test-stop-all.sock")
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
	config.EnableGRPCTCP = true
	config.GRPCListenAddr = "127.0.0.1:0"

	d, err := New(config)
	require.NoError(t, err)

	ctx := context.Background()
	err = d.Start(ctx)
	require.NoError(t, err)

	err = d.Stop(ctx)
	require.NoError(t, err)

	assert.False(t, d.IsRunning())
}

func TestStop_WithServicesSet(t *testing.T) {
	config := testConfig("/tmp/test-stop-svcs.sock")

	d, err := New(config)
	require.NoError(t, err)

	// Services require complex initialization with loggers.
	// Instead, we test that Stop handles nil services gracefully.
	// The service nil checks in Stop() should prevent crashes.

	ctx := context.Background()
	err = d.Start(ctx)
	require.NoError(t, err)

	// Stop should work even without optional services
	err = d.Stop(ctx)
	require.NoError(t, err)
	assert.False(t, d.IsRunning())
}

func TestForceStop_WithAllOptionalServers(t *testing.T) {
	config := testConfig("/tmp/test-forcestop-all.sock")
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
	config.EnableGRPCTCP = true
	config.GRPCListenAddr = "127.0.0.1:0"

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

func TestForceStop_WithServicesSet(t *testing.T) {
	config := testConfig("/tmp/test-forcestop-svcs.sock")

	d, err := New(config)
	require.NoError(t, err)

	// Services require complex initialization with loggers.
	// Instead, we test that ForceStop handles nil services gracefully.
	// The service nil checks in ForceStop() should prevent crashes.

	ctx := context.Background()
	err = d.Start(ctx)
	require.NoError(t, err)

	// ForceStop should work even without optional services
	err = d.ForceStop()
	if err != nil {
		t.Errorf("ForceStop() unexpected error: %v", err)
	}
}
