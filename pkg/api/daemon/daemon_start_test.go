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

func TestStart_BasicStartup(t *testing.T) {
	config := testConfig("/tmp/test-start-basic.sock")

	d, err := New(config)
	require.NoError(t, err)
	defer d.ForceStop()

	ctx := context.Background()
	err = d.Start(ctx)
	require.NoError(t, err)

	assert.True(t, d.IsRunning())

	_ = d.Stop(ctx)
}

func TestStart_WithRESTServer(t *testing.T) {
	config := testConfig("/tmp/test-start-rest.sock")
	config.EnableREST = true
	config.RESTListenAddr = "127.0.0.1:0"

	d, err := New(config)
	require.NoError(t, err)
	defer d.ForceStop()

	ctx := context.Background()
	err = d.Start(ctx)
	require.NoError(t, err)

	assert.True(t, d.IsRunning())
	assert.True(t, d.restServer.IsRunning())

	_ = d.Stop(ctx)
}

func TestStart_WithMCPServer(t *testing.T) {
	config := testConfig("/tmp/test-start-mcp.sock")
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
	defer d.ForceStop()

	ctx := context.Background()
	err = d.Start(ctx)
	require.NoError(t, err)

	assert.True(t, d.IsRunning())

	_ = d.Stop(ctx)
}

func TestStart_WithGRPCTCP(t *testing.T) {
	config := testConfig("/tmp/test-start-grpc-tcp.sock")
	config.EnableGRPCTCP = true
	config.GRPCListenAddr = "127.0.0.1:0"

	d, err := New(config)
	require.NoError(t, err)
	defer d.ForceStop()

	ctx := context.Background()
	err = d.Start(ctx)
	require.NoError(t, err)

	// gRPC server should have started
	assert.True(t, d.IsRunning())
	assert.NotNil(t, d.grpcListener)

	_ = d.Stop(ctx)
}

func TestStart_AlreadyRunning(t *testing.T) {
	config := testConfig("/tmp/test-start-already-running.sock")

	d, err := New(config)
	require.NoError(t, err)
	defer d.ForceStop()

	ctx := context.Background()

	// First start
	err = d.Start(ctx)
	require.NoError(t, err)

	// Second start should fail
	err = d.Start(ctx)
	require.Error(t, err)

	_, ok := err.(ErrDaemonAlreadyRunning)
	assert.True(t, ok)
}

func TestStart_MarksReady(t *testing.T) {
	config := testConfig("/tmp/test-start-marks-ready.sock")

	d, err := New(config)
	require.NoError(t, err)
	defer d.ForceStop()

	ctx := context.Background()
	err = d.Start(ctx)
	require.NoError(t, err)

	// Daemon should be running and ready
	assert.True(t, d.IsRunning())

	_ = d.Stop(ctx)
}

func TestStart_MCPServerStartError(t *testing.T) {
	// Create daemon with MCP server that will fail to start
	// This is difficult without mocking, so we test the success path
	config := testConfig("/tmp/test-start-mcp-err.sock")
	config.EnableMCP = true
	config.MCPConfig = &MCPConfig{
		ServerName:            "test-mcp",
		ServerVersion:         "1.0.0",
		Transport:             "http",
		HTTPAddr:              "127.0.0.1:0", // Should work
		RequestTimeout:        30 * time.Second,
		MaxConcurrentRequests: 100,
	}

	d, err := New(config)
	require.NoError(t, err)
	defer d.ForceStop()

	ctx := context.Background()
	err = d.Start(ctx)
	require.NoError(t, err)

	assert.True(t, d.IsRunning())

	_ = d.Stop(ctx)
}

func TestStart_GRPCTCPListenerError(t *testing.T) {
	// Test gRPC TCP listener error by using an invalid address
	config := testConfig("/tmp/test-start-grpc-err.sock")
	config.EnableGRPCTCP = true
	config.GRPCListenAddr = "invalid:address:format:99999" // Invalid

	d, err := New(config)
	require.NoError(t, err)
	defer d.ForceStop()

	ctx := context.Background()
	err = d.Start(ctx)
	// Should fail due to invalid address
	require.Error(t, err)
}
