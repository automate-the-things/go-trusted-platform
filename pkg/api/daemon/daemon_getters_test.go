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

//go:build iam && codec_msgpack && codec_cbor && codec_json

package daemon

import (
	"context"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/quic"
)

// =============================================================================
// Test Daemon.QUICServer() type assertion paths
// =============================================================================

// finalCovMockQUICServer implements QUICServerInterface but is not *quic.Server
type finalCovMockQUICServer struct {
	running    bool
	listenAddr string
}

func (m *finalCovMockQUICServer) Start() error { m.running = true; return nil }

func (m *finalCovMockQUICServer) Stop() error { m.running = false; return nil }

func (m *finalCovMockQUICServer) IsRunning() bool { return m.running }

func (m *finalCovMockQUICServer) ListenAddr() string { return m.listenAddr }

func (m *finalCovMockQUICServer) GetMetrics() map[string]interface{} {
	return make(map[string]interface{})
}

func (m *finalCovMockQUICServer) Stats() *quic.ServerStats { return nil }

func TestFinalCov_Daemon_QUICServer_TypeAssertionFailure(t *testing.T) {
	config := testConfig("/tmp/test-finalcov-quic-type-fail.sock")

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Inject a mock QUIC server that isn't *quic.Server
	mockServer := &finalCovMockQUICServer{
		listenAddr: "127.0.0.1:9444",
	}
	d.quicServer = mockServer

	// QUICServer() should return nil for non-*quic.Server types
	result := d.QUICServer()
	if result != nil {
		t.Error("QUICServer() should return nil when quicServer is not *quic.Server")
	}
}

func TestFinalCov_Daemon_QUICServer_NilServer(t *testing.T) {
	config := testConfig("/tmp/test-finalcov-quic-nil.sock")
	config.EnableQUIC = false

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// quicServer should be nil when QUIC is disabled
	result := d.QUICServer()
	if result != nil {
		t.Error("QUICServer() should return nil when QUIC is disabled")
	}
}

// =============================================================================
// Test Daemon accessor methods - unique tests
// =============================================================================

func TestFinalCov_Daemon_ServiceAccessors(t *testing.T) {
	config := testConfig("/tmp/test-finalcov-accessors.sock")
	config.EnableREST = false
	config.EnableMCP = false
	config.EnableQUIC = false

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Test Service() returns non-nil
	if d.Service() == nil {
		t.Error("Service() should not return nil")
	}

	// Test path accessors
	if d.SocketPath() != config.SocketPath {
		t.Errorf("SocketPath() = %s, want %s", d.SocketPath(), config.SocketPath)
	}

	// Test nil returns for disabled services
	if d.QUICServiceHandler() != nil {
		t.Error("QUICServiceHandler() should return nil when QUIC is disabled")
	}

	// Test enabled checks
	if d.IsRESTEnabled() {
		t.Error("IsRESTEnabled() should return false")
	}

	if d.IsMCPEnabled() {
		t.Error("IsMCPEnabled() should return false")
	}

	if d.IsQUICEnabled() {
		t.Error("IsQUICEnabled() should return false")
	}

	if d.IsGRPCTCPEnabled() {
		t.Error("IsGRPCTCPEnabled() should return false")
	}
}

func TestFinalCov_Daemon_CAServiceAccessors(t *testing.T) {
	config := testConfig("/tmp/test-finalcov-ca-accessor.sock")

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Test CAGRPCService getter: registered even with no CA configured
	if d.CAGRPCService() == nil {
		t.Error("CAGRPCService() should be registered with no CA")
	}

	// Test SetCAGRPCService
	mockCA := &CAGRPCService{}
	d.SetCAGRPCService(mockCA)
	if d.CAGRPCService() != mockCA {
		t.Error("SetCAGRPCService did not set the service")
	}
}

func TestFinalCov_Daemon_DeviceServiceAccessors(t *testing.T) {
	config := testConfig("/tmp/test-finalcov-device-accessor.sock")

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Test DeviceGRPCService getter
	if d.DeviceGRPCService() != nil {
		t.Error("DeviceGRPCService() should return nil when not configured")
	}

	// Test SetDeviceGRPCService
	mockDevice := &DeviceGRPCService{}
	d.SetDeviceGRPCService(mockDevice)
	if d.DeviceGRPCService() != mockDevice {
		t.Error("SetDeviceGRPCService did not set the service")
	}
}

func TestFinalCov_Daemon_OtherServiceAccessors(t *testing.T) {
	config := testConfig("/tmp/test-finalcov-other-accessor.sock")

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// SDNService always returns a non-nil zone-capable stub; OVSClient is nil when no socket is configured.
	if d.SDNService() == nil {
		t.Error("SDNService() must return a non-nil zone-capable stub")
	}
	if d.SDNService().OVSClient() != nil {
		t.Error("SDNService().OVSClient() must be nil when OVSSocketPath is empty")
	}

	if d.KMSService() != nil {
		t.Error("KMSService() should return nil when not configured")
	}

	if d.IAMService() != nil {
		t.Error("IAMService() should return nil when not configured")
	}

	if d.TenantService() != nil {
		t.Error("TenantService() should return nil when not configured")
	}

	if d.VTPMServiceServer() != nil {
		t.Error("VTPMServiceServer() should return nil when not configured")
	}
}

// =============================================================================
// Test Health Registry methods
// =============================================================================

func TestFinalCov_Daemon_HealthRegistryMethods(t *testing.T) {
	config := testConfig("/tmp/test-finalcov-health-methods.sock")

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Test HealthRegistry accessor
	registry := d.HealthRegistry()
	if registry == nil {
		t.Error("HealthRegistry() should not return nil")
	}

	// Test HealthCheck
	ctx := context.Background()
	health, err := d.HealthCheck(ctx)
	if err != nil {
		t.Errorf("HealthCheck() error = %v", err)
	}
	if health == nil {
		t.Error("HealthCheck() should return non-nil health")
	}

	// Test HealthCheckComponent with non-existent component
	_, err = d.HealthCheckComponent(ctx, "nonexistent-component")
	if err == nil {
		t.Error("HealthCheckComponent() should return error for unknown component")
	}
}

func TestFinalCov_Daemon_HealthCheck_NilRegistryPaths(t *testing.T) {
	config := testConfig("/tmp/test-finalcov-health-nil-reg.sock")

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Force nil health registry
	d.healthRegistry = nil

	ctx := context.Background()

	// Test HealthCheck with nil registry
	_, err = d.HealthCheck(ctx)
	if err == nil {
		t.Error("HealthCheck() should return error with nil registry")
	}
	if _, ok := err.(ErrHealthRegistryNotConfigured); !ok {
		t.Errorf("Expected ErrHealthRegistryNotConfigured, got %T: %v", err, err)
	}

	// Test HealthCheckComponent with nil registry
	_, err = d.HealthCheckComponent(ctx, "test")
	if err == nil {
		t.Error("HealthCheckComponent() should return error with nil registry")
	}

	// Test RegisterHealthChecker with nil registry
	err = d.RegisterHealthChecker(nil)
	if err == nil {
		t.Error("RegisterHealthChecker() should return error with nil registry")
	}
}

// =============================================================================
// Test GRPCServer accessor
// =============================================================================

func TestFinalCov_Daemon_GRPCServer_NoWrapper(t *testing.T) {
	config := testConfig("/tmp/test-finalcov-grpc-no-wrapper.sock")
	config.EnableGRPCTCP = false

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// GRPCServer should return nil when gRPC is disabled
	if d.GRPCServer() != nil {
		t.Error("GRPCServer() should return nil when gRPC TCP is disabled")
	}
}

// NOTE: TestFinalCov_Daemon_UnixSocketServerAccessor was removed as part of Unix IPC refactoring.
// The Unix socket server was replaced with gRPC over Unix Domain Sockets.

// =============================================================================
// Test MCPListenAddr edge cases
// =============================================================================

func TestFinalCov_Daemon_MCPListenAddr_StdioTransport(t *testing.T) {
	config := testConfig("/tmp/test-finalcov-mcp-stdio.sock")
	config.EnableMCP = true
	config.MCPConfig = &MCPConfig{
		ServerName:            "test",
		ServerVersion:         "1.0.0",
		Transport:             "stdio", // stdio transport
		HTTPAddr:              "127.0.0.1:9445",
		RequestTimeout:        30 * time.Second,
		MaxConcurrentRequests: 100,
	}

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	defer func() {
		if d.mcpServer != nil {
			_ = d.mcpServer.Stop()
		}
	}()

	// MCPListenAddr should return empty for stdio transport
	addr := d.MCPListenAddr()
	if addr != "" {
		t.Errorf("MCPListenAddr() = %s, want empty string for stdio transport", addr)
	}
}

func TestFinalCov_Daemon_MCPListenAddr_NilConfig(t *testing.T) {
	config := testConfig("/tmp/test-finalcov-mcp-nil-cfg.sock")
	config.EnableMCP = false

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Force nil MCPConfig
	d.config.MCPConfig = nil

	// MCPListenAddr should return empty with nil config
	addr := d.MCPListenAddr()
	if addr != "" {
		t.Errorf("MCPListenAddr() = %s, want empty string with nil config", addr)
	}
}

// =============================================================================
// Test registerHealthCheckers with nil registry
// =============================================================================

func TestFinalCov_Daemon_RegisterHealthCheckers_NilRegistry(t *testing.T) {
	config := testConfig("/tmp/test-finalcov-health-reg-nil.sock")

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Force nil registry
	d.healthRegistry = nil

	// Should not panic
	d.registerHealthCheckers()
}

// =============================================================================
// Test RESTListenAddr
// =============================================================================

func TestFinalCov_Daemon_RESTListenAddr_Disabled(t *testing.T) {
	config := testConfig("/tmp/test-finalcov-rest-disabled.sock")
	config.EnableREST = false
	config.RESTListenAddr = "0.0.0.0:8443"

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// RESTListenAddr should return empty when REST is disabled
	addr := d.RESTListenAddr()
	if addr != "" {
		t.Errorf("RESTListenAddr() = %s, want empty string when disabled", addr)
	}
}

func TestFinalCov_Daemon_RESTListenAddr_Enabled(t *testing.T) {
	config := testConfig("/tmp/test-finalcov-rest-enabled.sock")
	config.EnableREST = true
	config.RESTListenAddr = "0.0.0.0:8443"

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	defer func() {
		if d.restServer != nil {
			_ = d.restServer.ForceStop()
		}
	}()

	// RESTListenAddr should return the configured address when enabled
	addr := d.RESTListenAddr()
	if addr != "0.0.0.0:8443" {
		t.Errorf("RESTListenAddr() = %s, want 0.0.0.0:8443", addr)
	}
}

// =============================================================================
// Test QUICListenAddr with interface type
// =============================================================================

func TestFinalCov_Daemon_QUICListenAddr_WithMockInterface(t *testing.T) {
	config := testConfig("/tmp/test-finalcov-quic-addr-mock.sock")
	config.EnableQUIC = false
	config.QUICListenAddr = "192.0.2.100:9444"

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Inject a mock QUIC server
	mockServer := &finalCovMockQUICServer{
		listenAddr: "mock-addr:9444",
	}
	d.quicServer = mockServer

	// QUICListenAddr should use the interface's ListenAddr method
	addr := d.QUICListenAddr()
	if addr != "mock-addr:9444" {
		t.Errorf("QUICListenAddr() = %s, want mock-addr:9444", addr)
	}
}

func TestFinalCov_Daemon_QUICListenAddr_NilServerUsesConfig(t *testing.T) {
	config := testConfig("/tmp/test-finalcov-quic-addr-nil.sock")
	config.EnableQUIC = false
	config.QUICListenAddr = "192.0.2.100:9444"

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Ensure quicServer is nil
	d.quicServer = nil

	// QUICListenAddr should fall back to config
	addr := d.QUICListenAddr()
	if addr != "192.0.2.100:9444" {
		t.Errorf("QUICListenAddr() = %s, want 192.0.2.100:9444", addr)
	}
}
