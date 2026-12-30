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

	quicbaasca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ca"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/health"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// =============================================================================
// registerHealthCheckers() Tests - Various Service Configurations
// =============================================================================

func TestRegisterHealthCheckersLifecycle_WithNilRegistry(t *testing.T) {
	socketPath := lifecycleShortSocketPath(t, "hcnilr")

	config := testConfig(socketPath)
	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Clear health registry
	d.healthRegistry = nil

	// This should not panic
	d.registerHealthCheckers()
}

func TestRegisterHealthCheckersLifecycle_WithRESTServer(t *testing.T) {
	socketPath := lifecycleShortSocketPath(t, "hcrest")

	config := testConfig(socketPath)
	config.EnableREST = true
	config.RESTListenAddr = "127.0.0.1:0"

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Verify REST health checker is registered
	// The count should be > 0 since registerHealthCheckers was called in New()
	if d.healthRegistry.Count() == 0 {
		t.Error("Health registry should have registered checkers")
	}
}

func TestRegisterHealthCheckersLifecycle_WithMCPServer(t *testing.T) {
	socketPath := lifecycleShortSocketPath(t, "hcmcp")

	config := testConfig(socketPath)
	config.EnableMCP = true
	config.MCPConfig = &MCPConfig{
		ServerName:            "test",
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

	// Verify health checkers are registered
	if d.healthRegistry.Count() == 0 {
		t.Error("Health registry should have registered checkers")
	}
}

func TestRegisterHealthCheckersLifecycle_WithAllServers(t *testing.T) {
	socketPath := lifecycleShortSocketPath(t, "hcall")

	config := testConfig(socketPath)
	config.EnableREST = true
	config.RESTListenAddr = "127.0.0.1:0"
	config.EnableMCP = true
	config.MCPConfig = &MCPConfig{
		ServerName:            "test",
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

	// With REST and MCP enabled, should have at least 2 health checkers
	if d.healthRegistry.Count() < 2 {
		t.Errorf("Health registry should have at least 2 checkers, got %d", d.healthRegistry.Count())
	}
}

// NOTE: stopServer() tests were removed as part of Unix IPC refactoring.
// The Unix socket server was replaced with gRPC over Unix Domain Sockets.

// =============================================================================
// Mock Helper Types
// =============================================================================

// lifecycleMockHealthChecker implements health.HealthChecker for testing
type lifecycleMockHealthChecker struct {
	name   string
	status health.HealthStatus
}

func (m *lifecycleMockHealthChecker) Name() string {
	return m.name
}

func (m *lifecycleMockHealthChecker) Check(ctx context.Context) health.ComponentHealth {
	return health.ComponentHealth{
		Name:   m.name,
		Status: m.status,
	}
}

// =============================================================================
// registerHealthCheckers() Tests
// =============================================================================

func TestRegisterHealthCheckersExtended_WithCAService(t *testing.T) {
	config := testConfig("/tmp/test-reg-health-ca.sock")

	d, err := New(config)
	require.NoError(t, err)

	d.healthRegistry = health.NewRegistry()
	d.caService = &CAGRPCService{logger: logging.DefaultLogger(), initCA: func(context.Context) (quicbaasca.CACertificateAuthority, error) { return nil, nil }}

	d.registerHealthCheckers()

	assert.Greater(t, d.healthRegistry.Count(), 0)
}

func TestRegisterHealthCheckersExtended_WithRESTServer(t *testing.T) {
	config := testConfig("/tmp/test-reg-health-rest.sock")
	config.EnableREST = true
	config.RESTListenAddr = "127.0.0.1:0"

	d, err := New(config)
	require.NoError(t, err)

	d.healthRegistry = health.NewRegistry()

	d.registerHealthCheckers()

	assert.Greater(t, d.healthRegistry.Count(), 0)
}

func TestRegisterHealthCheckersExtended_WithMCPServer(t *testing.T) {
	config := testConfig("/tmp/test-reg-health-mcp.sock")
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

	d.healthRegistry = health.NewRegistry()

	d.registerHealthCheckers()

	assert.Greater(t, d.healthRegistry.Count(), 0)
}

func TestRegisterHealthCheckersExtended_WithAllServers(t *testing.T) {
	config := testConfig("/tmp/test-reg-health-all.sock")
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

	d, err := New(config)
	require.NoError(t, err)

	d.caService = &CAGRPCService{logger: logging.DefaultLogger(), initCA: func(context.Context) (quicbaasca.CACertificateAuthority, error) { return nil, nil }}
	d.healthRegistry = health.NewRegistry()

	d.registerHealthCheckers()

	assert.GreaterOrEqual(t, d.healthRegistry.Count(), 2)
}

// =============================================================================
// HealthCheck Tests
// =============================================================================

func TestDaemon_HealthCheck_NilRegistry_Coverage(t *testing.T) {
	t.Parallel()

	config := testConfig("/tmp/test-health-nil-cov90.sock")

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Set health registry to nil
	d.healthRegistry = nil

	ctx := context.Background()
	result, healthErr := d.HealthCheck(ctx)

	if result != nil {
		t.Error("expected nil result")
	}
	if healthErr == nil {
		t.Error("expected error")
	}

	// Check error type
	if _, ok := healthErr.(ErrHealthRegistryNotConfigured); !ok {
		t.Errorf("expected ErrHealthRegistryNotConfigured, got %T", healthErr)
	}
}

func TestDaemon_HealthCheckComponent_NilRegistry_Coverage(t *testing.T) {
	t.Parallel()

	config := testConfig("/tmp/test-health-component-nil-cov90.sock")

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Set health registry to nil
	d.healthRegistry = nil

	ctx := context.Background()
	result, healthErr := d.HealthCheckComponent(ctx, "test-component")

	if result != nil {
		t.Error("expected nil result")
	}
	if healthErr == nil {
		t.Error("expected error")
	}

	// Check error type
	if _, ok := healthErr.(ErrHealthRegistryNotConfigured); !ok {
		t.Errorf("expected ErrHealthRegistryNotConfigured, got %T", healthErr)
	}
}

func TestDaemon_RegisterHealthChecker_NilRegistry_Coverage(t *testing.T) {
	t.Parallel()

	config := testConfig("/tmp/test-health-register-nil-cov90.sock")

	d, err := New(config)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Set health registry to nil
	d.healthRegistry = nil

	healthErr := d.RegisterHealthChecker(nil)

	if healthErr == nil {
		t.Error("expected error")
	}

	// Check error type
	if _, ok := healthErr.(ErrHealthRegistryNotConfigured); !ok {
		t.Errorf("expected ErrHealthRegistryNotConfigured, got %T", healthErr)
	}
}
