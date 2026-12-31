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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Tests of the daemon's protocol server getters
func TestDaemon_CAGRPCService(t *testing.T) {
	t.Run("is registered with no CA configured", func(t *testing.T) {
		config := DefaultConfig()
		config.SocketPath = "/tmp/test-ca-grpc-nil.sock"
		config.SocketGroup = ""
		config.EnableGRPCTCP = false
		config.SkipIAMValidation = true

		d, err := New(config)
		require.NoError(t, err)
		defer func() { _ = d.ForceStop() }()

		svc := d.CAGRPCService()
		assert.NotNil(t, svc)
	})

	t.Run("SetCAGRPCService updates service", func(t *testing.T) {
		config := DefaultConfig()
		config.SocketPath = "/tmp/test-set-ca-grpc.sock"
		config.SocketGroup = ""
		config.EnableGRPCTCP = false
		config.SkipIAMValidation = true

		d, err := New(config)
		require.NoError(t, err)
		defer func() { _ = d.ForceStop() }()

		// Initially registered with no CA
		assert.NotNil(t, d.CAGRPCService())

		// Set a CA service
		caSvc := &CAGRPCService{}
		d.SetCAGRPCService(caSvc)

		// Now should return the service
		assert.Equal(t, caSvc, d.CAGRPCService())
	})
}

func TestDaemon_RESTServer(t *testing.T) {
	t.Run("returns nil when REST not enabled", func(t *testing.T) {
		config := DefaultConfig()
		config.SocketPath = "/tmp/test-rest-nil.sock"
		config.SocketGroup = ""
		config.EnableGRPCTCP = false
		config.EnableREST = false
		config.SkipIAMValidation = true

		d, err := New(config)
		require.NoError(t, err)
		defer func() { _ = d.ForceStop() }()

		assert.Nil(t, d.RESTServer())
	})

	t.Run("IsRESTEnabled returns false when not configured", func(t *testing.T) {
		config := DefaultConfig()
		config.SocketPath = "/tmp/test-rest-disabled.sock"
		config.SocketGroup = ""
		config.EnableGRPCTCP = false
		config.EnableREST = false
		config.SkipIAMValidation = true

		d, err := New(config)
		require.NoError(t, err)
		defer func() { _ = d.ForceStop() }()

		assert.False(t, d.IsRESTEnabled())
	})

	t.Run("RESTListenAddr returns empty when not enabled", func(t *testing.T) {
		config := DefaultConfig()
		config.SocketPath = "/tmp/test-rest-addr-empty.sock"
		config.SocketGroup = ""
		config.EnableGRPCTCP = false
		config.EnableREST = false
		config.SkipIAMValidation = true

		d, err := New(config)
		require.NoError(t, err)
		defer func() { _ = d.ForceStop() }()

		assert.Empty(t, d.RESTListenAddr())
	})
}

func TestDaemon_MCPServer(t *testing.T) {
	t.Run("returns nil when MCP not enabled", func(t *testing.T) {
		config := DefaultConfig()
		config.SocketPath = "/tmp/test-mcp-nil.sock"
		config.SocketGroup = ""
		config.EnableGRPCTCP = false
		config.EnableMCP = false
		config.SkipIAMValidation = true

		d, err := New(config)
		require.NoError(t, err)
		defer func() { _ = d.ForceStop() }()

		assert.Nil(t, d.MCPServer())
	})

	t.Run("IsMCPEnabled returns false when not configured", func(t *testing.T) {
		config := DefaultConfig()
		config.SocketPath = "/tmp/test-mcp-disabled.sock"
		config.SocketGroup = ""
		config.EnableGRPCTCP = false
		config.EnableMCP = false
		config.SkipIAMValidation = true

		d, err := New(config)
		require.NoError(t, err)
		defer func() { _ = d.ForceStop() }()

		assert.False(t, d.IsMCPEnabled())
	})

	t.Run("MCPListenAddr returns empty when config nil", func(t *testing.T) {
		config := DefaultConfig()
		config.SocketPath = "/tmp/test-mcp-addr-nil.sock"
		config.SocketGroup = ""
		config.EnableGRPCTCP = false
		config.EnableMCP = false
		config.MCPConfig = nil
		config.SkipIAMValidation = true

		d, err := New(config)
		require.NoError(t, err)
		defer func() { _ = d.ForceStop() }()

		assert.Empty(t, d.MCPListenAddr())
	})

	t.Run("MCPListenAddr returns empty for stdio transport", func(t *testing.T) {
		config := DefaultConfig()
		config.SocketPath = "/tmp/test-mcp-addr-stdio.sock"
		config.SocketGroup = ""
		config.EnableGRPCTCP = false
		config.EnableMCP = false
		config.MCPConfig = &MCPConfig{
			Transport: "stdio",
		}
		config.SkipIAMValidation = true

		d, err := New(config)
		require.NoError(t, err)
		defer func() { _ = d.ForceStop() }()

		assert.Empty(t, d.MCPListenAddr())
	})
}

func TestDaemon_QUICServer(t *testing.T) {
	t.Run("returns nil when QUIC not enabled", func(t *testing.T) {
		config := DefaultConfig()
		config.SocketPath = "/tmp/test-quic-nil.sock"
		config.SocketGroup = ""
		config.EnableGRPCTCP = false
		config.EnableQUIC = false
		config.SkipIAMValidation = true

		d, err := New(config)
		require.NoError(t, err)
		defer func() { _ = d.ForceStop() }()

		assert.Nil(t, d.QUICServer())
	})

	t.Run("QUICServiceHandler returns nil when QUIC not enabled", func(t *testing.T) {
		config := DefaultConfig()
		config.SocketPath = "/tmp/test-quic-handler-nil.sock"
		config.SocketGroup = ""
		config.EnableGRPCTCP = false
		config.EnableQUIC = false
		config.SkipIAMValidation = true

		d, err := New(config)
		require.NoError(t, err)
		defer func() { _ = d.ForceStop() }()

		assert.Nil(t, d.QUICServiceHandler())
	})

	t.Run("IsQUICEnabled returns false when not configured", func(t *testing.T) {
		config := DefaultConfig()
		config.SocketPath = "/tmp/test-quic-disabled.sock"
		config.SocketGroup = ""
		config.EnableGRPCTCP = false
		config.EnableQUIC = false
		config.SkipIAMValidation = true

		d, err := New(config)
		require.NoError(t, err)
		defer func() { _ = d.ForceStop() }()

		assert.False(t, d.IsQUICEnabled())
	})

	t.Run("QUICListenAddr returns config addr when server nil", func(t *testing.T) {
		config := DefaultConfig()
		config.SocketPath = "/tmp/test-quic-addr.sock"
		config.SocketGroup = ""
		config.EnableGRPCTCP = false
		config.EnableQUIC = false
		config.QUICListenAddr = "127.0.0.1:9444"
		config.SkipIAMValidation = true

		d, err := New(config)
		require.NoError(t, err)
		defer func() { _ = d.ForceStop() }()

		assert.Equal(t, "127.0.0.1:9444", d.QUICListenAddr())
	})
}
