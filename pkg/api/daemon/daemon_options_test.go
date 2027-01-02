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

//go:build iam && codec_msgpack && codec_cbor && codec_json && local && objstore

package daemon

import (
	"context"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/quic"
)

func TestDaemonFunctionalOptions(t *testing.T) {
	t.Run("WithGRPCServer", func(t *testing.T) {
		mockGRPC := &mockGRPCServer90{}

		config := DefaultConfig()
		config.SocketPath = "/tmp/test-with-grpc-server.sock"
		config.SocketGroup = ""
		config.EnableGRPCTCP = false
		config.SkipIAMValidation = true

		d, err := New(config, WithGRPCServer(mockGRPC))
		require.NoError(t, err)
		defer func() { _ = d.ForceStop() }()

		assert.Equal(t, mockGRPC, d.grpcServer)
	})

	t.Run("WithQUICServer", func(t *testing.T) {
		mockQUIC := &mockQUICServer90{}

		config := DefaultConfig()
		config.SocketPath = "/tmp/test-with-quic-server.sock"
		config.SocketGroup = ""
		config.EnableGRPCTCP = false
		config.EnableQUIC = false
		config.SkipIAMValidation = true

		d, err := New(config, WithQUICServer(mockQUIC))
		require.NoError(t, err)
		defer func() { _ = d.ForceStop() }()

		assert.Equal(t, mockQUIC, d.quicServer)
	})

	t.Run("WithRESTServer", func(t *testing.T) {
		mockREST := &mockRESTServer90{}

		config := DefaultConfig()
		config.SocketPath = "/tmp/test-with-rest-server.sock"
		config.SocketGroup = ""
		config.EnableGRPCTCP = false
		config.EnableREST = false
		config.SkipIAMValidation = true

		d, err := New(config, WithRESTServer(mockREST))
		require.NoError(t, err)
		defer func() { _ = d.ForceStop() }()

		assert.Equal(t, mockREST, d.restServer)
	})

	t.Run("WithMCPServer", func(t *testing.T) {
		mockMCP := &mockMCPServer90{}

		config := DefaultConfig()
		config.SocketPath = "/tmp/test-with-mcp-server.sock"
		config.SocketGroup = ""
		config.EnableGRPCTCP = false
		config.EnableMCP = false
		config.SkipIAMValidation = true

		d, err := New(config, WithMCPServer(mockMCP))
		require.NoError(t, err)
		defer func() { _ = d.ForceStop() }()

		assert.Equal(t, mockMCP, d.mcpServer)
	})

	t.Run("WithGRPCUDSServer", func(t *testing.T) {
		mockUDS := &mockGRPCServer90{}

		config := DefaultConfig()
		config.SocketPath = "/tmp/test-with-grpc-uds-server.sock"
		config.SocketGroup = ""
		config.EnableGRPCTCP = false
		config.SkipIAMValidation = true

		d, err := New(config, WithGRPCUDSServer(mockUDS))
		require.NoError(t, err)
		defer func() { _ = d.ForceStop() }()

		assert.Equal(t, mockUDS, d.grpcUDSServer)
	})
}

func TestDaemon_ComputeGRPCService(t *testing.T) {
	t.Run("ReturnsNilWhenNotSet", func(t *testing.T) {
		config := DefaultConfig()
		config.SocketPath = "/tmp/test-compute-svc.sock"
		config.SocketGroup = ""
		config.EnableGRPCTCP = false
		config.SkipIAMValidation = true

		d, err := New(config)
		require.NoError(t, err)
		defer func() { _ = d.ForceStop() }()

		// Initially nil
		svc := d.ComputeGRPCService()
		assert.Nil(t, svc)
	})

	t.Run("SetAndGetComputeGRPCService", func(t *testing.T) {
		config := DefaultConfig()
		config.SocketPath = "/tmp/test-compute-svc-set.sock"
		config.SocketGroup = ""
		config.EnableGRPCTCP = false
		config.SkipIAMValidation = true

		d, err := New(config)
		require.NoError(t, err)
		defer func() { _ = d.ForceStop() }()

		computeSvc := &ComputeGRPCService{}
		d.SetComputeGRPCService(computeSvc)

		result := d.ComputeGRPCService()
		assert.Equal(t, computeSvc, result)
	})
}

func TestDaemon_IDevIDGRPCService(t *testing.T) {
	t.Run("ReturnsAutoInitializedService", func(t *testing.T) {
		config := DefaultConfig()
		config.SocketPath = "/tmp/test-idevid-svc.sock"
		config.SocketGroup = ""
		config.EnableGRPCTCP = false
		config.SkipIAMValidation = true

		d, err := New(config)
		require.NoError(t, err)
		defer func() { _ = d.ForceStop() }()

		svc := d.IDevIDGRPCService()
		assert.NotNil(t, svc)
	})

	t.Run("SetAndGetIDevIDGRPCService", func(t *testing.T) {
		config := DefaultConfig()
		config.SocketPath = "/tmp/test-idevid-svc-set.sock"
		config.SocketGroup = ""
		config.EnableGRPCTCP = false
		config.SkipIAMValidation = true

		d, err := New(config)
		require.NoError(t, err)
		defer func() { _ = d.ForceStop() }()

		idevidSvc := &IDevIDGRPCService{}
		d.SetIDevIDGRPCService(idevidSvc)

		result := d.IDevIDGRPCService()
		assert.Equal(t, idevidSvc, result)
	})
}

func TestDaemon_GRPCUDSAccessors(t *testing.T) {
	t.Run("GRPCUDSServer_DisabledByDefault", func(t *testing.T) {
		config := DefaultConfig()
		config.SocketPath = "/tmp/test-uds-accessor.sock"
		config.SocketGroup = ""
		config.EnableGRPCTCP = false
		config.EnableGRPCUDS = false
		config.SkipIAMValidation = true

		d, err := New(config)
		require.NoError(t, err)
		defer func() { _ = d.ForceStop() }()

		// When disabled, returns nil
		server := d.GRPCUDSServer()
		assert.Nil(t, server)
	})

	t.Run("GRPCSocketPath_WhenDisabled", func(t *testing.T) {
		config := DefaultConfig()
		config.SocketPath = "/tmp/test-socket-path-disabled.sock"
		config.SocketGroup = ""
		config.EnableGRPCTCP = false
		config.EnableGRPCUDS = false
		config.SkipIAMValidation = true

		d, err := New(config)
		require.NoError(t, err)
		defer func() { _ = d.ForceStop() }()

		path := d.GRPCSocketPath()
		assert.Empty(t, path)
	})

	t.Run("IsGRPCUDSEnabled_WhenDisabled", func(t *testing.T) {
		config := DefaultConfig()
		config.SocketPath = "/tmp/test-uds-enabled-check.sock"
		config.SocketGroup = ""
		config.EnableGRPCTCP = false
		config.EnableGRPCUDS = false
		config.SkipIAMValidation = true

		d, err := New(config)
		require.NoError(t, err)
		defer func() { _ = d.ForceStop() }()

		enabled := d.IsGRPCUDSEnabled()
		assert.False(t, enabled)
	})
}

// mockGRPCServer90 implements GRPCServerInterface for testing
type mockGRPCServer90 struct{}

func (m *mockGRPCServer90) RegisterService(desc *grpc.ServiceDesc, impl interface{}) {}
func (m *mockGRPCServer90) Serve(lis net.Listener) error                             { return nil }
func (m *mockGRPCServer90) GracefulStop()                                            {}
func (m *mockGRPCServer90) Stop()                                                    {}

// mockQUICServer90 implements QUICServerInterface for testing
type mockQUICServer90 struct{}

func (m *mockQUICServer90) Start() error                       { return nil }
func (m *mockQUICServer90) Stop() error                        { return nil }
func (m *mockQUICServer90) IsRunning() bool                    { return false }
func (m *mockQUICServer90) ListenAddr() string                 { return "" }
func (m *mockQUICServer90) GetMetrics() map[string]interface{} { return nil }
func (m *mockQUICServer90) Stats() *quic.ServerStats           { return nil }

// mockRESTServer90 implements RESTServerInterface for testing
type mockRESTServer90 struct{}

func (m *mockRESTServer90) Start() error                   { return nil }
func (m *mockRESTServer90) Stop(ctx context.Context) error { return nil }
func (m *mockRESTServer90) ForceStop() error               { return nil }
func (m *mockRESTServer90) IsRunning() bool                { return false }

// mockMCPServer90 implements MCPServerInterface for testing
type mockMCPServer90 struct{}

func (m *mockMCPServer90) Start() error    { return nil }
func (m *mockMCPServer90) Stop() error     { return nil }
func (m *mockMCPServer90) IsRunning() bool { return false }

func TestDaemon_QUICServer_WhenDisabled(t *testing.T) {
	config := DefaultConfig()
	config.SocketPath = "/tmp/test-quic-server-disabled.sock"
	config.SocketGroup = ""
	config.EnableGRPCTCP = false
	config.EnableQUIC = false
	config.SkipIAMValidation = true

	d, err := New(config)
	require.NoError(t, err)
	defer func() { _ = d.ForceStop() }()

	server := d.QUICServer()
	assert.Nil(t, server)
}

func TestDaemon_SetTPM2Service(t *testing.T) {
	config := DefaultConfig()
	config.SocketPath = "/tmp/test-tpm2-service.sock"
	config.SocketGroup = ""
	config.EnableGRPCTCP = false
	config.SkipIAMValidation = true

	d, err := New(config)
	require.NoError(t, err)
	defer func() { _ = d.ForceStop() }()

	// Set TPM2 service to nil
	d.SetTPM2Service(nil)
	assert.Nil(t, d.TPM2Service())
}

func TestDaemon_GRPCSocketPath_WhenEnabled(t *testing.T) {
	config := DefaultConfig()
	config.SocketPath = "/tmp/test-socket-path-enabled.sock"
	config.SocketGroup = ""
	config.EnableGRPCTCP = false
	config.EnableGRPCUDS = true
	config.GRPCSocketPath = "/tmp/test-grpc.sock"
	config.SkipIAMValidation = true

	d, err := New(config)
	require.NoError(t, err)
	defer func() { _ = d.ForceStop() }()

	path := d.GRPCSocketPath()
	// When UDS is enabled, should return the socket path
	assert.NotEmpty(t, path)
}

func TestDaemon_IsGRPCUDSEnabled_WhenEnabled(t *testing.T) {
	config := DefaultConfig()
	config.SocketPath = "/tmp/test-uds-enabled.sock"
	config.SocketGroup = ""
	config.EnableGRPCTCP = false
	config.EnableGRPCUDS = true
	config.SkipIAMValidation = true

	d, err := New(config)
	require.NoError(t, err)
	defer func() { _ = d.ForceStop() }()

	enabled := d.IsGRPCUDSEnabled()
	assert.True(t, enabled)
}
