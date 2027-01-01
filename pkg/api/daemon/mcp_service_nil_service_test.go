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

	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/mcp"
)

// =============================================================================
// MCP Service Provider Health Operations Tests
// =============================================================================

func TestMCPServiceProvider_HealthOperations(t *testing.T) {
	provider := &MCPServiceProvider{}
	ctx := context.Background()

	t.Run("Health without daemon", func(t *testing.T) {
		result, err := provider.Health(ctx)
		assert.Nil(t, result)
		assert.Error(t, err)
	})

	t.Run("Liveness without daemon", func(t *testing.T) {
		result, err := provider.Liveness(ctx)
		assert.Nil(t, result)
		assert.Error(t, err)
	})

	t.Run("Readiness without daemon", func(t *testing.T) {
		result, err := provider.Readiness(ctx)
		assert.Nil(t, result)
		assert.Error(t, err)
	})
}

// =============================================================================
// MCP Service VTPMCreate Tests
// =============================================================================

func TestMCPService_VTPMCreate_NoService(t *testing.T) {
	provider := &MCPServiceProvider{}
	ctx := context.Background()

	t.Run("VTPMCreate without vTPM service", func(t *testing.T) {
		result, err := provider.VTPMCreate(ctx, "test-vtpm", "ECC", false, nil)
		assert.Nil(t, result)
		assert.Error(t, err)
	})
}

// =============================================================================
// MCP Service DNS Operations Tests
// =============================================================================

func TestMCPService_DNSListZones_NoService(t *testing.T) {
	provider := &MCPServiceProvider{}
	ctx := context.Background()

	t.Run("DNSListZones without DNS service", func(t *testing.T) {
		result, err := provider.DNSListZones(ctx)
		assert.Nil(t, result)
		assert.Error(t, err)
	})
}

// =============================================================================
// MCP Service Device Operations Tests
// =============================================================================

func TestMCPService_DeviceOperations_NoService(t *testing.T) {
	provider := &MCPServiceProvider{}
	ctx := context.Background()

	t.Run("DeviceRegister without device service", func(t *testing.T) {
		result, err := provider.DeviceRegister(ctx, &mcp.DeviceRegisterRequest{Model: "device-001", Serial: "test-device"})
		assert.Nil(t, result)
		assert.Error(t, err)
	})

	t.Run("DeviceList without device service", func(t *testing.T) {
		result, err := provider.DeviceList(ctx, nil)
		assert.Nil(t, result)
		assert.Error(t, err)
	})

	t.Run("DeviceDelete without device service", func(t *testing.T) {
		err := provider.DeviceDelete(ctx, "device-001")
		assert.Error(t, err)
	})

	t.Run("DeviceUpdate without device service", func(t *testing.T) {
		err := provider.DeviceUpdate(ctx, "device-001", nil)
		assert.Error(t, err)
	})
}

// =============================================================================
// MCP Service SDN Operations Tests
// =============================================================================

func TestMCPService_SDNOperations_NoService(t *testing.T) {
	provider := &MCPServiceProvider{}
	ctx := context.Background()

	t.Run("SDNSetPortState without SDN service", func(t *testing.T) {
		_, err := provider.SDNSetPortState(ctx, "br0", "eth0", "up", mcp.PortRates{})
		assert.Error(t, err)
	})

	t.Run("SDNListPolicies without SDN service", func(t *testing.T) {
		result, err := provider.SDNListPolicies(ctx, "", "")
		assert.Nil(t, result)
		assert.Error(t, err)
	})

	t.Run("SDNGetPortStats without SDN service", func(t *testing.T) {
		result, err := provider.SDNGetPortStats(ctx, "br0", "eth0")
		assert.Nil(t, result)
		assert.Error(t, err)
	})

	t.Run("SDNGetFlowStats without SDN service", func(t *testing.T) {
		result, err := provider.SDNGetFlowStats(ctx, "br0", "0x1")
		assert.Nil(t, result)
		assert.Error(t, err)
	})
}
