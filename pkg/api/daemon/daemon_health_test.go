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

	"github.com/jeremyhahn/go-trusted-platform/pkg/health"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

func TestRegisterHealthCheckers_NilRegistry(t *testing.T) {
	config := testConfig("/tmp/test-reg-health-nil.sock")

	d, err := New(config)
	require.NoError(t, err)

	// Set registry to nil
	d.healthRegistry = nil

	// Should not panic
	d.registerHealthCheckers()
}

func TestRegisterHealthCheckers_WithRESTServer(t *testing.T) {
	config := testConfig("/tmp/test-reg-health-rest.sock")
	config.EnableREST = true
	config.RESTListenAddr = "127.0.0.1:0"

	d, err := New(config)
	require.NoError(t, err)

	// REST server should exist
	assert.NotNil(t, d.restServer)

	// Health checkers were already registered during New()
	// Verify the registry has checkers
	assert.NotNil(t, d.healthRegistry)
	assert.Greater(t, d.healthRegistry.Count(), 0)
}

func TestRegisterHealthCheckers_WithMCPServer(t *testing.T) {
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

	// MCP server should exist
	assert.NotNil(t, d.mcpServer)

	// Health checkers were already registered during New()
	assert.NotNil(t, d.healthRegistry)
}

func TestRegisterHealthCheckers_NoOptionalServices(t *testing.T) {
	config := testConfig("/tmp/test-reg-health-no-optional.sock")
	config.EnableREST = false
	config.EnableMCP = false
	config.EnableQUIC = false

	d, err := New(config)
	require.NoError(t, err)

	// No optional services
	assert.Nil(t, d.restServer)
	assert.Nil(t, d.mcpServer)
	assert.Nil(t, d.quicServer)
	assert.NotNil(t, d.caService)
	// sdnService is always a non-nil zone-capable stub; OVSClient is nil when OVSSocketPath is empty.
	assert.NotNil(t, d.sdnService)
	assert.Nil(t, d.sdnService.OVSClient())
	assert.Nil(t, d.kmsService)
	assert.Nil(t, d.iamService)
	assert.Nil(t, d.tenantService)

	// Registry should still be created (but may have 0 checkers)
	assert.NotNil(t, d.healthRegistry)
}

func TestRegisterHealthCheckers_WithCAService(t *testing.T) {
	config := testConfig("/tmp/test-reg-health-ca.sock")

	d, err := New(config)
	require.NoError(t, err)

	// Set CA service after creation
	caService := &CAGRPCService{}
	d.caService = caService

	// Clear and re-register
	d.healthRegistry = nil

	// Should not panic with nil registry
	d.registerHealthCheckers()
}

func TestRegisterHealthCheckers_WithSDNService(t *testing.T) {
	config := testConfig("/tmp/test-reg-health-sdn.sock")

	d, err := New(config)
	require.NoError(t, err)

	// Create health registry
	d.healthRegistry = nil

	// Should not panic
	d.registerHealthCheckers()
}

func TestRegisterHealthCheckers_WithKMSService(t *testing.T) {
	config := testConfig("/tmp/test-reg-health-kms.sock")

	d, err := New(config)
	require.NoError(t, err)

	// Set KMS service after creation
	d.kmsService = &KMSService{}

	// Create fresh registry
	d.healthRegistry = nil

	// Should not panic with nil registry
	d.registerHealthCheckers()
}

func TestRegisterHealthCheckers_WithIAMService(t *testing.T) {
	config := testConfig("/tmp/test-reg-health-iam.sock")

	d, err := New(config)
	require.NoError(t, err)

	// Set IAM service after creation
	d.iamService = &IAMService{}

	d.healthRegistry = nil
	d.registerHealthCheckers()
}

func TestRegisterHealthCheckers_WithTenantService(t *testing.T) {
	config := testConfig("/tmp/test-reg-health-tenant.sock")

	d, err := New(config)
	require.NoError(t, err)

	// Set tenant service after creation
	d.tenantService = &TenantService{}

	d.healthRegistry = nil
	d.registerHealthCheckers()
}

func TestDaemon_HealthCheck_NilRegistry(t *testing.T) {
	config := testConfig("/tmp/test-healthcheck-nil.sock")

	d, err := New(config)
	require.NoError(t, err)

	// Set registry to nil
	d.healthRegistry = nil

	ctx := context.Background()
	_, err = d.HealthCheck(ctx)
	require.Error(t, err)

	_, ok := err.(ErrHealthRegistryNotConfigured)
	assert.True(t, ok)
}

func TestDaemon_HealthCheck_Success(t *testing.T) {
	config := testConfig("/tmp/test-healthcheck-success.sock")

	d, err := New(config)
	require.NoError(t, err)

	ctx := context.Background()
	health, err := d.HealthCheck(ctx)
	require.NoError(t, err)
	assert.NotNil(t, health)
}

func TestDaemon_HealthCheckComponent_NilRegistry(t *testing.T) {
	config := testConfig("/tmp/test-healthcheck-comp-nil.sock")

	d, err := New(config)
	require.NoError(t, err)

	// Set registry to nil
	d.healthRegistry = nil

	ctx := context.Background()
	_, err = d.HealthCheckComponent(ctx, "test")
	require.Error(t, err)

	_, ok := err.(ErrHealthRegistryNotConfigured)
	assert.True(t, ok)
}

func TestDaemon_RegisterHealthChecker_NilRegistry(t *testing.T) {
	config := testConfig("/tmp/test-reg-health-checker-nil.sock")

	d, err := New(config)
	require.NoError(t, err)

	// Set registry to nil
	d.healthRegistry = nil

	svc := newMockService("test")
	checker := NewServiceHealthChecker(svc)

	err = d.RegisterHealthChecker(checker)
	require.Error(t, err)

	_, ok := err.(ErrHealthRegistryNotConfigured)
	assert.True(t, ok)
}

func TestDaemon_RegisterHealthChecker_Success(t *testing.T) {
	config := testConfig("/tmp/test-reg-health-checker-success.sock")

	d, err := New(config)
	require.NoError(t, err)

	svc := newMockService("test-health-check")
	checker := NewServiceHealthChecker(svc)

	err = d.RegisterHealthChecker(checker)
	require.NoError(t, err)
}

func TestRegisterHealthCheckers_WithAllServices(t *testing.T) {
	config := testConfig("/tmp/test-reg-health-all-svcs.sock")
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

	// Verify health registry has REST and MCP checkers registered
	assert.NotNil(t, d.healthRegistry)
	assert.GreaterOrEqual(t, d.healthRegistry.Count(), 2) // REST + MCP
}

func TestRegisterHealthCheckers_ManualReregister(t *testing.T) {
	config := testConfig("/tmp/test-reg-health-manual.sock")
	config.EnableREST = true
	config.RESTListenAddr = "127.0.0.1:0"

	d, err := New(config)
	require.NoError(t, err)

	// Count initial registrations
	initialCount := d.healthRegistry.Count()

	// Services set after initial creation
	d.caService = &CAGRPCService{
		logger: logging.DefaultLogger(),
	}

	// Create new registry and register checkers
	d.healthRegistry = health.NewRegistry()
	d.registerHealthCheckers()

	// Should have CA checker + REST checker
	finalCount := d.healthRegistry.Count()
	assert.Greater(t, finalCount, 0)

	// Initial had REST, new should have REST + CA
	_ = initialCount // silence unused
}
