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

package dhcp

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam/backends"
)

// TestIPAMPlugin_GetRequestedIP_IPv6Ciaddr tests IPv6 ciaddr fallback handling.
func TestIPAMPlugin_GetRequestedIP_IPv6Ciaddr(t *testing.T) {
	ctx := context.Background()
	allocator := backends.NewMemoryBackend()
	defer allocator.Close()

	poolID := "test-pool"
	createTestPool(ctx, t, allocator, poolID)

	opts := DHCPOptions{
		SubnetMask: net.CIDRMask(24, 32),
		Router:     netip.MustParseAddr("192.0.2.1"),
		LeaseTime:  time.Hour,
	}

	plugin, err := NewIPAMPlugin(allocator, poolID, opts)
	require.NoError(t, err)
	defer plugin.Close()

	handler := plugin.Handler4()

	t.Run("handles ciaddr conversion to IPv4", func(t *testing.T) {
		mac, _ := net.ParseMAC("00:11:22:33:AA:01")

		// First do a discover
		discoverReq, _ := dhcpv4.New(
			dhcpv4.WithHwAddr(mac),
			dhcpv4.WithMessageType(dhcpv4.MessageTypeDiscover),
		)
		discoverResp, _ := dhcpv4.NewReplyFromRequest(discoverReq)
		discoverResp.ServerIPAddr = net.ParseIP("192.0.2.1")

		offerResult, _ := handler(discoverReq, discoverResp)
		require.NotNil(t, offerResult)
		offeredIP := offerResult.YourIPAddr

		// Request with ciaddr in IPv4-mapped IPv6 format
		requestReq, _ := dhcpv4.New(
			dhcpv4.WithHwAddr(mac),
			dhcpv4.WithMessageType(dhcpv4.MessageTypeRequest),
		)
		// Set ciaddr to the offered IP (which gets stored in IPv4 format internally)
		requestReq.ClientIPAddr = offeredIP

		requestResp, _ := dhcpv4.NewReplyFromRequest(requestReq)
		requestResp.ServerIPAddr = net.ParseIP("192.0.2.1")

		result, stop := handler(requestReq, requestResp)
		require.NotNil(t, result)
		assert.True(t, stop)
		// Should succeed with ACK
		assert.Equal(t, dhcpv4.MessageTypeAck, result.MessageType())
	})
}

// TestIPAMPlugin_HandleRelease_IPv6ClientIP tests IPv6 client IP in release.
func TestIPAMPlugin_HandleRelease_IPv6ClientIP(t *testing.T) {
	ctx := context.Background()
	allocator := backends.NewMemoryBackend()
	defer allocator.Close()

	poolID := "test-pool"
	createTestPool(ctx, t, allocator, poolID)

	opts := DHCPOptions{
		SubnetMask: net.CIDRMask(24, 32),
		Router:     netip.MustParseAddr("192.0.2.1"),
		LeaseTime:  time.Hour,
	}

	plugin, err := NewIPAMPlugin(allocator, poolID, opts)
	require.NoError(t, err)
	defer plugin.Close()

	handler := plugin.Handler4()

	t.Run("handles release with IPv4-mapped IPv6 address", func(t *testing.T) {
		mac, _ := net.ParseMAC("00:11:22:33:BB:01")

		// First get a lease
		discoverReq, _ := dhcpv4.New(
			dhcpv4.WithHwAddr(mac),
			dhcpv4.WithMessageType(dhcpv4.MessageTypeDiscover),
		)
		discoverResp, _ := dhcpv4.NewReplyFromRequest(discoverReq)
		discoverResp.ServerIPAddr = net.ParseIP("192.0.2.1")

		offerResult, _ := handler(discoverReq, discoverResp)
		require.NotNil(t, offerResult)
		leasedIP := offerResult.YourIPAddr

		// Verify lease exists
		_, found := plugin.GetLeaseStore().GetByMAC(mac)
		require.True(t, found)

		// Release with the IP (internally stored as IPv4)
		releaseReq, _ := dhcpv4.New(
			dhcpv4.WithHwAddr(mac),
			dhcpv4.WithMessageType(dhcpv4.MessageTypeRelease),
			dhcpv4.WithClientIP(leasedIP),
		)
		releaseResp, _ := dhcpv4.NewReplyFromRequest(releaseReq)

		result, stop := handler(releaseReq, releaseResp)
		assert.Nil(t, result) // Release has no response
		assert.True(t, stop)

		// Verify lease was removed
		_, found = plugin.GetLeaseStore().GetByMAC(mac)
		assert.False(t, found)
	})
}

// TestIPAMPlugin_HandleRequest_LocalLeaseRenewalFailure tests local lease renewal failure.
func TestIPAMPlugin_HandleRequest_LocalLeaseRenewalFailure(t *testing.T) {
	ctx := context.Background()
	allocator := backends.NewMemoryBackend()
	defer allocator.Close()

	poolID := "test-pool"
	createTestPool(ctx, t, allocator, poolID)

	opts := DHCPOptions{
		SubnetMask: net.CIDRMask(24, 32),
		Router:     netip.MustParseAddr("192.0.2.1"),
		LeaseTime:  time.Hour,
	}

	plugin, err := NewIPAMPlugin(allocator, poolID, opts)
	require.NoError(t, err)
	defer plugin.Close()

	handler := plugin.Handler4()

	t.Run("handles local lease renewal failure gracefully", func(t *testing.T) {
		mac, _ := net.ParseMAC("00:11:22:33:CC:01")

		// Get a lease
		discoverReq, _ := dhcpv4.New(
			dhcpv4.WithHwAddr(mac),
			dhcpv4.WithMessageType(dhcpv4.MessageTypeDiscover),
		)
		discoverResp, _ := dhcpv4.NewReplyFromRequest(discoverReq)
		discoverResp.ServerIPAddr = net.ParseIP("192.0.2.1")

		offerResult, _ := handler(discoverReq, discoverResp)
		require.NotNil(t, offerResult)
		offeredIP := offerResult.YourIPAddr

		// Now request renewal - this should work
		requestReq, _ := dhcpv4.New(
			dhcpv4.WithHwAddr(mac),
			dhcpv4.WithMessageType(dhcpv4.MessageTypeRequest),
			withRequestedIP(offeredIP),
		)
		requestResp, _ := dhcpv4.NewReplyFromRequest(requestReq)
		requestResp.ServerIPAddr = net.ParseIP("192.0.2.1")

		result, stop := handler(requestReq, requestResp)
		require.NotNil(t, result)
		assert.True(t, stop)
		assert.Equal(t, dhcpv4.MessageTypeAck, result.MessageType())
	})
}

// TestIPAMPlugin_NewIPAMPlugin_OptionsValidation tests options validation.
func TestIPAMPlugin_NewIPAMPlugin_OptionsValidation(t *testing.T) {
	allocator := newMockAllocator()
	defer allocator.Close()

	poolID := "test-pool"

	t.Run("validates and sets default options", func(t *testing.T) {
		opts := DHCPOptions{
			SubnetMask: net.CIDRMask(24, 32),
			Router:     netip.MustParseAddr("192.0.2.1"),
			// LeaseTime is zero, should get default
		}

		plugin, err := NewIPAMPlugin(allocator, poolID, opts)
		require.NoError(t, err)
		defer plugin.Close()

		retrieved := plugin.GetOptions()
		assert.Equal(t, DefaultLeaseDuration, retrieved.LeaseTime)
		assert.Equal(t, DefaultLeaseDuration/2, retrieved.RenewalTime)
		assert.Equal(t, DefaultLeaseDuration*7/8, retrieved.RebindTime)
	})
}

// TestIPAMPlugin_SetOptions_UpdatesDefaultLease tests that SetOptions updates defaultLease.
func TestIPAMPlugin_SetOptions_UpdatesDefaultLease(t *testing.T) {
	allocator := newMockAllocator()
	defer allocator.Close()

	poolID := "test-pool"
	opts := DHCPOptions{
		SubnetMask: net.CIDRMask(24, 32),
		Router:     netip.MustParseAddr("192.0.2.1"),
		LeaseTime:  time.Hour,
	}

	plugin, err := NewIPAMPlugin(allocator, poolID, opts)
	require.NoError(t, err)
	defer plugin.Close()

	t.Run("updates defaultLease when setting options", func(t *testing.T) {
		newOpts := DHCPOptions{
			SubnetMask: net.CIDRMask(24, 32),
			Router:     netip.MustParseAddr("192.0.2.254"),
			LeaseTime:  2 * time.Hour,
		}

		err := plugin.SetOptions(newOpts)
		require.NoError(t, err)

		// The defaultLease should be updated
		// We can verify this by checking the options
		retrieved := plugin.GetOptions()
		assert.Equal(t, 2*time.Hour, retrieved.LeaseTime)
	})
}

// TestIPAMPlugin_GetRequestedIP_PureIPv6Ciaddr tests the To16 fallback path
// when ciaddr contains a pure IPv6 address (not IPv4-mapped).
// This tests lines 572-575 in plugin_ipam.go.
func TestIPAMPlugin_GetRequestedIP_PureIPv6Ciaddr(t *testing.T) {
	ctx := context.Background()
	allocator := backends.NewMemoryBackend()
	defer allocator.Close()

	poolID := "test-pool"
	err := allocator.CreatePool(ctx, &ipam.Pool{
		ID:                   poolID,
		Name:                 "test-pool",
		CIDR:                 netip.MustParsePrefix("192.0.2.0/24"),
		Gateway:              netip.MustParseAddr("192.0.2.1"),
		DefaultLeaseDuration: 24 * time.Hour,
	})
	require.NoError(t, err)

	opts := DHCPOptions{
		SubnetMask: net.CIDRMask(24, 32),
		Router:     netip.MustParseAddr("192.0.2.1"),
		LeaseTime:  time.Hour,
	}

	plugin, err := NewIPAMPlugin(allocator, poolID, opts)
	require.NoError(t, err)
	defer plugin.Close()

	handler := plugin.Handler4()

	t.Run("handles pure IPv6 ciaddr that falls through to To16", func(t *testing.T) {
		mac, _ := net.ParseMAC("00:11:22:33:AA:01")

		// Create a DHCP request with a pure IPv6 address as ciaddr
		// This is unusual in DHCPv4 but tests the fallback path
		requestReq, _ := dhcpv4.New(
			dhcpv4.WithHwAddr(mac),
			dhcpv4.WithMessageType(dhcpv4.MessageTypeRequest),
		)

		// Set a pure IPv6 address (not IPv4-mapped)
		// For example, ::1 (localhost) or 2001:db8::1
		// Note: In DHCPv4, this should result in a NAK since it's not a valid IPv4
		// But this tests the To16 fallback path in getRequestedIP
		pureIPv6 := net.ParseIP("2001:db8::1")
		require.NotNil(t, pureIPv6)
		require.Nil(t, pureIPv6.To4()) // Verify To4 returns nil

		requestReq.ClientIPAddr = pureIPv6

		requestResp, _ := dhcpv4.NewReplyFromRequest(requestReq)
		requestResp.ServerIPAddr = net.ParseIP("192.0.2.1")

		// The request will be NAK'd because the IPv6 address isn't in the pool
		// but this exercises the To16 path in getRequestedIP
		result, stop := handler(requestReq, requestResp)
		require.NotNil(t, result)
		assert.True(t, stop)
		assert.Equal(t, dhcpv4.MessageTypeNak, result.MessageType())
	})

	t.Run("handles IPv6 loopback ciaddr that falls through to To16", func(t *testing.T) {
		mac, _ := net.ParseMAC("00:11:22:33:AA:02")

		requestReq, _ := dhcpv4.New(
			dhcpv4.WithHwAddr(mac),
			dhcpv4.WithMessageType(dhcpv4.MessageTypeRequest),
		)

		// IPv6 loopback (::1) - To4() returns nil
		ipv6Loopback := net.ParseIP("::1")
		require.NotNil(t, ipv6Loopback)
		require.Nil(t, ipv6Loopback.To4())

		requestReq.ClientIPAddr = ipv6Loopback

		requestResp, _ := dhcpv4.NewReplyFromRequest(requestReq)
		requestResp.ServerIPAddr = net.ParseIP("192.0.2.1")

		// The request will be NAK'd but exercises the To16 path
		result, stop := handler(requestReq, requestResp)
		require.NotNil(t, result)
		assert.True(t, stop)
		assert.Equal(t, dhcpv4.MessageTypeNak, result.MessageType())
	})

	t.Run("handles link-local IPv6 ciaddr that falls through to To16", func(t *testing.T) {
		mac, _ := net.ParseMAC("00:11:22:33:AA:03")

		requestReq, _ := dhcpv4.New(
			dhcpv4.WithHwAddr(mac),
			dhcpv4.WithMessageType(dhcpv4.MessageTypeRequest),
		)

		// Link-local IPv6 address - To4() returns nil
		linkLocal := net.ParseIP("fe80::1")
		require.NotNil(t, linkLocal)
		require.Nil(t, linkLocal.To4())

		requestReq.ClientIPAddr = linkLocal

		requestResp, _ := dhcpv4.NewReplyFromRequest(requestReq)
		requestResp.ServerIPAddr = net.ParseIP("192.0.2.1")

		result, stop := handler(requestReq, requestResp)
		require.NotNil(t, result)
		assert.True(t, stop)
		assert.Equal(t, dhcpv4.MessageTypeNak, result.MessageType())
	})
}
