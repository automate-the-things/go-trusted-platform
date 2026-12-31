package daemon

import (
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

func TestBoost_Daemon_FunctionalOptions(t *testing.T) {
	d := &Daemon{
		config: DefaultConfig(),
	}

	// Test WithGRPCServer
	opt := WithGRPCServer(nil)
	opt(d)

	// Test WithQUICServer
	opt2 := WithQUICServer(nil)
	opt2(d)

	// Test WithRESTServer
	opt3 := WithRESTServer(nil)
	opt3(d)

	// Test WithMCPServer
	opt4 := WithMCPServer(nil)
	opt4(d)

	// Test WithGRPCUDSServer
	opt5 := WithGRPCUDSServer(nil)
	opt5(d)
}

func TestBoost_Daemon_ComputeGRPCService_Accessor(t *testing.T) {
	d := &Daemon{
		config: DefaultConfig(),
	}

	if d.ComputeGRPCService() != nil {
		t.Fatal("expected nil compute service initially")
	}

	logger := logging.NewLogger(slog.LevelError, io.Discard)
	svc := NewComputeGRPCService(logger, nil)
	d.SetComputeGRPCService(svc)
	if d.ComputeGRPCService() != svc {
		t.Fatal("expected compute service to be set")
	}
}

func TestBoost_Daemon_AttestationGRPCService_Accessor(t *testing.T) {
	d := &Daemon{
		config: DefaultConfig(),
	}

	if d.AttestationGRPCService() != nil {
		t.Fatal("expected nil attestation service initially")
	}

	svc := &AttestationServiceServer{}
	d.SetAttestationGRPCService(svc)
	if d.AttestationGRPCService() != svc {
		t.Fatal("expected attestation service to be set")
	}
}

func TestBoost_Daemon_IDevIDGRPCService_Accessor(t *testing.T) {
	d := &Daemon{
		config: DefaultConfig(),
	}

	if d.IDevIDGRPCService() != nil {
		t.Fatal("expected nil IDevID service initially")
	}

	logger := logging.NewLogger(slog.LevelError, io.Discard)
	svc := NewIDevIDGRPCService(logger)
	d.SetIDevIDGRPCService(svc)
	if d.IDevIDGRPCService() != svc {
		t.Fatal("expected IDevID service to be set")
	}
}

func TestBoost_Daemon_TPMGRPCService_Accessor(t *testing.T) {
	d := &Daemon{
		config: DefaultConfig(),
	}

	if d.TPMGRPCService() != nil {
		t.Fatal("expected nil TPM service initially")
	}

	logger := logging.NewLogger(slog.LevelError, io.Discard)
	svc := NewTPMGRPCService(logger)
	d.SetTPMGRPCService(svc)
	if d.TPMGRPCService() != svc {
		t.Fatal("expected TPM service to be set")
	}
}

func TestBoost_Daemon_GRPCUDSServer_Accessor(t *testing.T) {
	d := &Daemon{
		config: DefaultConfig(),
	}

	if d.GRPCUDSServer() != nil {
		t.Fatal("expected nil gRPC UDS server initially")
	}
}

func TestBoost_Daemon_GRPCSocketPath_Disabled(t *testing.T) {
	cfg := DefaultConfig()
	cfg.EnableGRPCUDS = false
	d := &Daemon{
		config: cfg,
	}

	if d.GRPCSocketPath() != "" {
		t.Fatal("expected empty socket path when gRPC UDS disabled")
	}
}

func TestBoost_Daemon_GRPCSocketPath_Enabled(t *testing.T) {
	cfg := DefaultConfig()
	cfg.EnableGRPCUDS = true
	cfg.GRPCSocketPath = "/tmp/test.sock"
	d := &Daemon{
		config: cfg,
	}

	if d.GRPCSocketPath() != "/tmp/test.sock" {
		t.Fatalf("expected /tmp/test.sock, got %s", d.GRPCSocketPath())
	}
}

func TestBoost_Daemon_IsGRPCUDSEnabled_NoServer(t *testing.T) {
	d := &Daemon{
		config: DefaultConfig(),
	}

	// Even though EnableGRPCUDS is true in default config, no server is set
	if d.IsGRPCUDSEnabled() {
		t.Fatal("expected gRPC UDS disabled when no server set")
	}
}

func TestQUICListenAddr_NilServer_ReturnsConfig(t *testing.T) {
	config := testConfig("/tmp/test-quic-addr-nil-server.sock")
	config.EnableQUIC = false
	config.QUICListenAddr = "0.0.0.0:9444"

	d, err := New(config)
	require.NoError(t, err)

	// quicServer should be nil
	assert.Nil(t, d.quicServer)

	// Should return config value
	assert.Equal(t, "0.0.0.0:9444", d.QUICListenAddr())
}

func TestDaemon_Accessors(t *testing.T) {
	config := testConfig("/tmp/test-accessors.sock")
	config.EnableREST = true
	config.RESTListenAddr = "127.0.0.1:0"
	config.EnableMCP = true
	config.MCPConfig = &MCPConfig{
		ServerName:            "test-mcp",
		ServerVersion:         "1.0.0",
		Transport:             "http",
		HTTPAddr:              "127.0.0.1:9445",
		RequestTimeout:        30 * time.Second,
		MaxConcurrentRequests: 100,
	}

	d, err := New(config)
	require.NoError(t, err)

	// Test all accessors
	assert.NotNil(t, d.Service())
	assert.NotNil(t, d.HealthRegistry())
	// NOTE: UnixSocketServer was removed, now using gRPC over UDS
	assert.NotNil(t, d.RESTServer())
	assert.NotNil(t, d.MCPServer())
	assert.NotNil(t, d.MCPServiceProvider())

	assert.NotNil(t, d.CAGRPCService())
	// SDNService always returns a non-nil zone-capable stub; OVSClient is nil when no socket is configured.
	assert.NotNil(t, d.SDNService())
	assert.Nil(t, d.SDNService().OVSClient())
	assert.Nil(t, d.KMSService())
	assert.Nil(t, d.IAMService())
	assert.Nil(t, d.TenantService())
	assert.Nil(t, d.VTPMServiceServer())
	assert.Nil(t, d.DeviceGRPCService())
	assert.Nil(t, d.QUICServer())
	assert.Nil(t, d.QUICServiceHandler())
	assert.Nil(t, d.GRPCServer())

	// Address accessors
	assert.Equal(t, config.SocketPath, d.SocketPath())
	assert.Equal(t, config.GRPCListenAddr, d.GRPCListenAddr())
	assert.Equal(t, "127.0.0.1:0", d.RESTListenAddr())
	assert.Equal(t, "127.0.0.1:9445", d.MCPListenAddr())
	assert.Equal(t, config.QUICListenAddr, d.QUICListenAddr())

	// Enabled flags
	assert.True(t, d.IsRESTEnabled())
	assert.True(t, d.IsMCPEnabled())
	assert.False(t, d.IsQUICEnabled())
	assert.False(t, d.IsGRPCTCPEnabled())
}

func TestDaemon_SetDeviceGRPCService_Coverage(t *testing.T) {
	config := testConfig("/tmp/test-set-device-grpc-coverage.sock")

	d, err := New(config)
	require.NoError(t, err)

	// Initially nil
	assert.Nil(t, d.DeviceGRPCService())

	// Set a device service
	deviceSvc := &DeviceGRPCService{}
	d.SetDeviceGRPCService(deviceSvc)

	assert.Equal(t, deviceSvc, d.DeviceGRPCService())
}

func TestQUICListenAddr_WithServer(t *testing.T) {
	// This test would require a properly configured QUIC server with TLS
	// Since that's complex in unit tests, we verify the fallback behavior

	config := testConfig("/tmp/test-quic-addr-server.sock")
	config.EnableQUIC = false
	config.QUICListenAddr = "192.0.2.1:9444"

	d, err := New(config)
	require.NoError(t, err)

	// Server is nil, should return config
	assert.Equal(t, "192.0.2.1:9444", d.QUICListenAddr())
}

func TestQUICListenAddr_WithNilServerReturnsConfig(t *testing.T) {
	config := testConfig("/tmp/test-quic-addr-config.sock")
	config.EnableQUIC = false
	config.QUICListenAddr = "198.18.0.1:9444"

	d, err := New(config)
	require.NoError(t, err)

	// QUIC server is nil
	assert.Nil(t, d.quicServer)

	// Should return config value
	addr := d.QUICListenAddr()
	assert.Equal(t, "198.18.0.1:9444", addr)
}
