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
	"net"
	"testing"

	"google.golang.org/grpc"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/quic"
)

// =============================================================================
// Daemon.QUICServer Tests
// =============================================================================

// mockQUICServerCov90 implements QUICServerInterface for testing
type mockQUICServerCov90 struct {
	running    bool
	listenAddr string
}

func (m *mockQUICServerCov90) Start() error {
	m.running = true
	return nil
}

func (m *mockQUICServerCov90) Stop() error {
	m.running = false
	return nil
}

func (m *mockQUICServerCov90) IsRunning() bool {
	return m.running
}

func (m *mockQUICServerCov90) ListenAddr() string {
	return m.listenAddr
}

func (m *mockQUICServerCov90) GetMetrics() map[string]interface{} {
	return nil
}

func (m *mockQUICServerCov90) Stats() *quic.ServerStats {
	return nil
}

func TestDaemon_QUICServer_TypeAssertionFails_Coverage(t *testing.T) {
	t.Parallel()

	config := testConfig("/tmp/test-quic-type-assertion-cov90.sock")

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Inject a mock QUIC server that is NOT *quic.Server
	mockQUIC := &mockQUICServerCov90{
		running:    false,
		listenAddr: "127.0.0.1:9999",
	}
	d.quicServer = mockQUIC

	// QUICServer() should return nil because type assertion fails
	result := d.QUICServer()
	if result != nil {
		t.Error("expected nil when type assertion fails")
	}
}

func TestDaemon_QUICServer_NilQUICServer_Coverage(t *testing.T) {
	t.Parallel()

	config := testConfig("/tmp/test-quic-nil-cov90.sock")

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Ensure quicServer is nil
	d.quicServer = nil

	// QUICServer() should return nil without panicking
	result := d.QUICServer()
	if result != nil {
		t.Error("expected nil when quicServer is nil")
	}
}

// =============================================================================
// Daemon.GRPCServer Tests
// =============================================================================

func TestDaemon_GRPCServer_TypeAssertionFails_Coverage(t *testing.T) {
	t.Parallel()

	config := testConfig("/tmp/test-grpc-type-assertion-cov90.sock")

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Inject a mock gRPC server that is NOT *grpcServerWrapper
	d.grpcServer = &mockGRPCServerCov90{}

	// GRPCServer() should return nil because type assertion fails
	result := d.GRPCServer()
	if result != nil {
		t.Error("expected nil when type assertion fails")
	}
}

// mockGRPCServerCov90 implements GRPCServerInterface for testing
type mockGRPCServerCov90 struct{}

func (m *mockGRPCServerCov90) RegisterService(desc *grpc.ServiceDesc, impl interface{}) {
}

func (m *mockGRPCServerCov90) Serve(lis net.Listener) error {
	return nil
}

func (m *mockGRPCServerCov90) GracefulStop() {
}

func (m *mockGRPCServerCov90) Stop() {
}

// =============================================================================
// IsRESTEnabled/IsMCPEnabled/IsQUICEnabled/IsGRPCTCPEnabled Tests
// =============================================================================

func TestDaemon_IsRESTEnabled_ServerNil_Coverage(t *testing.T) {
	t.Parallel()

	config := testConfig("/tmp/test-rest-enabled-nil-cov90.sock")
	config.EnableREST = true

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Set restServer to nil
	d.restServer = nil

	// Should return false when server is nil
	if d.IsRESTEnabled() {
		t.Error("expected false when restServer is nil")
	}
}

func TestDaemon_IsMCPEnabled_ServerNil_Coverage(t *testing.T) {
	t.Parallel()

	config := testConfig("/tmp/test-mcp-enabled-nil-cov90.sock")
	config.EnableMCP = true

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Set mcpServer to nil
	d.mcpServer = nil

	// Should return false when server is nil
	if d.IsMCPEnabled() {
		t.Error("expected false when mcpServer is nil")
	}
}

func TestDaemon_IsQUICEnabled_ServerNil_Coverage(t *testing.T) {
	t.Parallel()

	config := testConfig("/tmp/test-quic-enabled-nil-cov90.sock")
	config.EnableQUIC = true

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Set quicServer to nil
	d.quicServer = nil

	// Should return false when server is nil
	if d.IsQUICEnabled() {
		t.Error("expected false when quicServer is nil")
	}
}

func TestDaemon_IsGRPCTCPEnabled_ServerNil_Coverage(t *testing.T) {
	t.Parallel()

	config := testConfig("/tmp/test-grpc-enabled-nil-cov90.sock")
	config.EnableGRPCTCP = true

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Set grpcServer to nil
	d.grpcServer = nil

	// Should return false when server is nil
	if d.IsGRPCTCPEnabled() {
		t.Error("expected false when grpcServer is nil")
	}
}

// =============================================================================
// Service Accessor Tests
// =============================================================================

func TestDaemon_ServiceAccessors_Coverage(t *testing.T) {
	t.Parallel()

	config := testConfig("/tmp/test-accessors-cov90.sock")
	config.EnableREST = false

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Test Service()
	if d.Service() == nil {
		t.Error("Service() returned nil")
	}

	// Test CAGRPCService() - registered even with no CA, so InitCA can create one
	if d.CAGRPCService() == nil {
		t.Error("CAGRPCService() should be registered with no CA")
	}

	// SDNService always returns a non-nil stub; OVSClient is nil when no socket is configured.
	sdn := d.SDNService()
	if sdn == nil {
		t.Error("SDNService() must return a non-nil zone-capable stub")
	}
	if sdn != nil && sdn.OVSClient() != nil {
		t.Error("SDNService().OVSClient() must be nil when OVSSocketPath is empty")
	}

	// Test KMSService() - should be nil when not configured
	if d.KMSService() != nil {
		t.Error("KMSService() should be nil when not configured")
	}

	// Test IAMService() - should be nil when not configured
	if d.IAMService() != nil {
		t.Error("IAMService() should be nil when not configured")
	}

	// Test TenantService() - should be nil when not configured
	if d.TenantService() != nil {
		t.Error("TenantService() should be nil when not configured")
	}

	// Test VTPMServiceServer() - should be nil when not configured
	if d.VTPMServiceServer() != nil {
		t.Error("VTPMServiceServer() should be nil when not configured")
	}

	// Test DeviceGRPCService() - should be nil when not configured
	if d.DeviceGRPCService() != nil {
		t.Error("DeviceGRPCService() should be nil when not configured")
	}

	// Test RESTServer() - should be nil when not configured
	if d.RESTServer() != nil {
		t.Error("RESTServer() should be nil when not configured")
	}

	// Test MCPServer() - should be nil when not configured
	if d.MCPServer() != nil {
		t.Error("MCPServer() should be nil when not configured")
	}

	// Test MCPServiceProvider() - should be nil when not configured
	if d.MCPServiceProvider() != nil {
		t.Error("MCPServiceProvider() should be nil when not configured")
	}

	// Test QUICServiceHandler() - should be nil when not configured
	if d.QUICServiceHandler() != nil {
		t.Error("QUICServiceHandler() should be nil when not configured")
	}

	// Test HealthRegistry() - should not be nil
	if d.HealthRegistry() == nil {
		t.Error("HealthRegistry() returned nil")
	}

	// Test SocketPath()
	if d.SocketPath() != "/tmp/test-accessors-cov90.sock" {
		t.Errorf("SocketPath() = %q, want %q", d.SocketPath(), "/tmp/test-accessors-cov90.sock")
	}

	// Test GRPCListenAddr()
	if d.GRPCListenAddr() != config.GRPCListenAddr {
		t.Errorf("GRPCListenAddr() = %q, want %q", d.GRPCListenAddr(), config.GRPCListenAddr)
	}
}

// =============================================================================
// SetDeviceGRPCService/SetCAGRPCService Tests
// =============================================================================

func TestDaemon_SetDeviceGRPCService_Cov90(t *testing.T) {
	t.Parallel()

	config := testConfig("/tmp/test-set-device-cov90.sock")

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Initially should be nil
	if d.DeviceGRPCService() != nil {
		t.Error("DeviceGRPCService() should initially be nil")
	}

	// Set a nil service - should not panic
	d.SetDeviceGRPCService(nil)
	if d.DeviceGRPCService() != nil {
		t.Error("DeviceGRPCService() should still be nil")
	}
}

func TestDaemon_SetCAGRPCService_Cov90(t *testing.T) {
	t.Parallel()

	config := testConfig("/tmp/test-set-ca-cov90.sock")

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Initially should be nil
	if d.CAGRPCService() == nil {
		t.Error("CAGRPCService() should initially be registered with no CA")
	}

	// Set a nil service - should not panic
	d.SetCAGRPCService(nil)
	if d.CAGRPCService() != nil {
		t.Error("CAGRPCService() should still be nil")
	}
}

// =============================================================================
// Accessor Methods Tests
// =============================================================================

func TestAccessorsLifecycle_ServiceMethods(t *testing.T) {
	socketPath := lifecycleShortSocketPath(t, "accessors")

	config := testConfig(socketPath)
	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Test all service accessors return correct values
	if d.CAGRPCService() == nil {
		t.Error("CAGRPCService() should be registered with no CA")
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
	if d.DeviceGRPCService() != nil {
		t.Error("DeviceGRPCService() should return nil when not configured")
	}
	if d.MCPServiceProvider() != nil {
		t.Error("MCPServiceProvider() should return nil when MCP disabled")
	}
}

func TestAccessorsLifecycle_ServerMethods(t *testing.T) {
	socketPath := lifecycleShortSocketPath(t, "srvaccess")

	config := testConfig(socketPath)
	config.EnableGRPCTCP = false
	config.EnableQUIC = false
	config.EnableREST = false
	config.EnableMCP = false

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	if d.GRPCServer() != nil {
		t.Error("GRPCServer() should return nil when gRPC TCP disabled")
	}
	if d.QUICServer() != nil {
		t.Error("QUICServer() should return nil when QUIC disabled")
	}
	if d.QUICServiceHandler() != nil {
		t.Error("QUICServiceHandler() should return nil when QUIC disabled")
	}
	if d.RESTServer() != nil {
		t.Error("RESTServer() should return nil when REST disabled")
	}
	if d.MCPServer() != nil {
		t.Error("MCPServer() should return nil when MCP disabled")
	}
	// NOTE: UnixSocketServer was removed, now using gRPC over UDS
}

func TestAccessorsLifecycle_EnabledMethods(t *testing.T) {
	socketPath := lifecycleShortSocketPath(t, "enabled")

	config := testConfig(socketPath)
	config.EnableGRPCTCP = false
	config.EnableQUIC = false
	config.EnableREST = false
	config.EnableMCP = false

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	if d.IsGRPCTCPEnabled() {
		t.Error("IsGRPCTCPEnabled() should return false")
	}
	if d.IsQUICEnabled() {
		t.Error("IsQUICEnabled() should return false")
	}
	if d.IsRESTEnabled() {
		t.Error("IsRESTEnabled() should return false")
	}
	if d.IsMCPEnabled() {
		t.Error("IsMCPEnabled() should return false")
	}
}

func TestAccessorsLifecycle_AddressMethods(t *testing.T) {
	socketPath := lifecycleShortSocketPath(t, "addrs")

	config := testConfig(socketPath)
	config.EnableGRPCTCP = false
	config.GRPCListenAddr = "0.0.0.0:10443"
	config.EnableREST = false
	config.RESTListenAddr = "0.0.0.0:8443"
	config.EnableMCP = false
	config.MCPConfig = nil

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	if got := d.SocketPath(); got != socketPath {
		t.Errorf("SocketPath() = %q, want %q", got, socketPath)
	}
	if got := d.GRPCListenAddr(); got != "0.0.0.0:10443" {
		t.Errorf("GRPCListenAddr() = %q, want %q", got, "0.0.0.0:10443")
	}
	if got := d.RESTListenAddr(); got != "" {
		t.Errorf("RESTListenAddr() = %q, want empty (REST disabled)", got)
	}
	if got := d.MCPListenAddr(); got != "" {
		t.Errorf("MCPListenAddr() = %q, want empty (MCPConfig nil)", got)
	}
}

// =============================================================================
// Service Setter Tests
// =============================================================================

func TestSetCAGRPCServiceLifecycle(t *testing.T) {
	socketPath := lifecycleShortSocketPath(t, "setca")

	config := testConfig(socketPath)
	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	caService := &CAGRPCService{}
	d.SetCAGRPCService(caService)

	if d.CAGRPCService() != caService {
		t.Error("SetCAGRPCService() did not set the service correctly")
	}
}

func TestSetDeviceGRPCServiceLifecycle(t *testing.T) {
	socketPath := lifecycleShortSocketPath(t, "setdev")

	config := testConfig(socketPath)
	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	deviceService := &DeviceGRPCService{}
	d.SetDeviceGRPCService(deviceService)

	if d.DeviceGRPCService() != deviceService {
		t.Error("SetDeviceGRPCService() did not set the service correctly")
	}
}
