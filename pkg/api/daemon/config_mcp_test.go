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

//go:build codec_msgpack || codec_json

package daemon

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// NOTE: TestDaemon_UnixSocketServer was removed as part of Unix IPC refactoring.
// The Unix socket server was replaced with gRPC over Unix Domain Sockets.

// Config validation tests
func TestConfig_ValidateMCPConfig(t *testing.T) {
	t.Run("validates HTTP transport requires address", func(t *testing.T) {
		config := DefaultConfig()
		config.EnableMCP = true
		config.MCPConfig = &MCPConfig{
			Transport:             "http",
			HTTPAddr:              "", // Invalid - empty address for http transport
			RequestTimeout:        30 * time.Second,
			MaxConcurrentRequests: 100,
		}

		err := config.Validate()
		// Validation should fail for empty HTTP address with http transport
		require.Error(t, err)
	})

	t.Run("validates invalid transport", func(t *testing.T) {
		config := DefaultConfig()
		config.EnableMCP = true
		config.MCPConfig = &MCPConfig{
			Transport:             "invalid", // Invalid transport
			RequestTimeout:        30 * time.Second,
			MaxConcurrentRequests: 100,
		}

		err := config.Validate()
		require.Error(t, err)
	})

	t.Run("validates negative request timeout", func(t *testing.T) {
		config := DefaultConfig()
		config.EnableMCP = true
		config.MCPConfig = &MCPConfig{
			Transport:             "stdio",
			RequestTimeout:        -1 * time.Second, // Invalid - negative timeout
			MaxConcurrentRequests: 100,
		}

		err := config.Validate()
		require.Error(t, err)
	})

	t.Run("validates zero max concurrent requests", func(t *testing.T) {
		config := DefaultConfig()
		config.EnableMCP = true
		config.MCPConfig = &MCPConfig{
			Transport:             "stdio",
			RequestTimeout:        30 * time.Second,
			MaxConcurrentRequests: 0, // Invalid - must be positive
		}

		err := config.Validate()
		require.Error(t, err)
	})

	t.Run("valid MCP config passes validation", func(t *testing.T) {
		config := DefaultConfig()
		config.EnableMCP = true
		config.MCPConfig = &MCPConfig{
			Transport:             "stdio",
			RequestTimeout:        30 * time.Second,
			MaxConcurrentRequests: 100,
		}
		config.SocketPath = "/tmp/test-valid-mcp.sock"
		config.SocketGroup = ""
		config.EnableGRPCTCP = false

		err := config.Validate()
		require.NoError(t, err)
	})

	t.Run("valid HTTP MCP config passes validation", func(t *testing.T) {
		config := DefaultConfig()
		config.EnableMCP = true
		config.MCPConfig = &MCPConfig{
			Transport:             "http",
			HTTPAddr:              "127.0.0.1:9445",
			RequestTimeout:        30 * time.Second,
			MaxConcurrentRequests: 100,
		}
		config.SocketPath = "/tmp/test-valid-mcp-http.sock"
		config.SocketGroup = ""
		config.EnableGRPCTCP = false

		err := config.Validate()
		require.NoError(t, err)
	})
}
