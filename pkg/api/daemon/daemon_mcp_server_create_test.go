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
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// =============================================================================
// createMCPServer() Tests - Various MCP Configurations
// =============================================================================

func TestCreateMCPServerLifecycle_WithDefaultMCPConfig(t *testing.T) {
	socketPath := lifecycleShortSocketPath(t, "mcpdef")

	config := testConfig(socketPath)
	config.EnableMCP = true
	config.MCPConfig = nil // Will use defaults

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// When MCPConfig is nil, it should use DefaultMCPConfig()
	if d.mcpServer == nil {
		t.Error("MCP server should be created with default config")
	}
}

func TestCreateMCPServerLifecycle_WithHTTPTransport(t *testing.T) {
	socketPath := lifecycleShortSocketPath(t, "mcphttp")

	config := testConfig(socketPath)
	config.EnableMCP = true
	config.MCPConfig = &MCPConfig{
		ServerName:            "test-http-mcp",
		ServerVersion:         "2.0.0",
		Transport:             "http",
		HTTPAddr:              "127.0.0.1:0",
		RequestTimeout:        60 * time.Second,
		MaxConcurrentRequests: 200,
	}

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	if d.mcpServer == nil {
		t.Fatal("MCP server should be created")
	}

	// Verify MCP provider was created
	if d.mcpProvider == nil {
		t.Error("MCP provider should be created")
	}
}

func TestCreateMCPServerLifecycle_WithStdioTransport(t *testing.T) {
	socketPath := lifecycleShortSocketPath(t, "mcpstdio")

	config := testConfig(socketPath)
	config.EnableMCP = true
	config.MCPConfig = &MCPConfig{
		ServerName:            "test-stdio-mcp",
		ServerVersion:         "1.0.0",
		Transport:             "stdio",
		HTTPAddr:              "",
		RequestTimeout:        30 * time.Second,
		MaxConcurrentRequests: 100,
	}

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	if d.mcpServer == nil {
		t.Error("MCP server should be created for stdio transport")
	}

	// MCPListenAddr should be empty for stdio transport
	addr := d.MCPListenAddr()
	if addr != "" {
		t.Errorf("MCPListenAddr() = %q, want empty for stdio transport", addr)
	}
}

// =============================================================================
// createMCPServer() Tests
// =============================================================================

func TestCreateMCPServerExtended_WithNilConfig(t *testing.T) {
	config := testConfig("/tmp/test-mcp-nil-cfg.sock")
	config.EnableMCP = true
	config.MCPConfig = nil

	d, err := New(config)
	require.NoError(t, err)

	assert.NotNil(t, d.mcpServer)
	assert.NotNil(t, d.mcpProvider)
}

func TestCreateMCPServerExtended_WithStdioTransport(t *testing.T) {
	config := testConfig("/tmp/test-mcp-stdio.sock")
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

	assert.NotNil(t, d.mcpServer)
	assert.NotNil(t, d.mcpProvider)
}

func TestCreateMCPServerExtended_WithHTTPTransport(t *testing.T) {
	config := testConfig("/tmp/test-mcp-http.sock")
	config.EnableMCP = true
	config.MCPConfig = &MCPConfig{
		ServerName:            "test-mcp-http",
		ServerVersion:         "1.0.0",
		Transport:             "http",
		HTTPAddr:              "127.0.0.1:0",
		RequestTimeout:        30 * time.Second,
		MaxConcurrentRequests: 100,
	}

	d, err := New(config)
	require.NoError(t, err)

	assert.NotNil(t, d.mcpServer)
	assert.NotNil(t, d.mcpProvider)
}
