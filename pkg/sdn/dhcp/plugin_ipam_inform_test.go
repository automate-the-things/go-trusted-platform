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
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestIPAMPlugin_HandleInform_InvalidIPBytes tests inform with various invalid
// IP byte lengths to trigger different error paths in handleInform.
func TestIPAMPlugin_HandleInform_InvalidIPBytes(t *testing.T) {
	allocator := newMockAllocator()
	defer allocator.Close()

	poolID := "test-pool"
	opts := DHCPOptions{
		SubnetMask: net.CIDRMask(24, 32),
		Router:     netip.MustParseAddr("192.0.2.1"),
		DNS:        []netip.Addr{netip.MustParseAddr("8.8.8.8")},
		LeaseTime:  time.Hour,
	}

	plugin, err := NewIPAMPlugin(allocator, poolID, opts)
	require.NoError(t, err)
	defer plugin.Close()

	handler := plugin.Handler4()

	t.Run("handles 5-byte IP that fails both To4 and To16", func(t *testing.T) {
		mac, _ := net.ParseMAC("00:11:22:44:AA:01")

		req, _ := dhcpv4.New(
			dhcpv4.WithHwAddr(mac),
			dhcpv4.WithMessageType(dhcpv4.MessageTypeInform),
		)
		// 5 bytes - not valid
		req.ClientIPAddr = net.IP{192, 168, 1, 50, 1}

		resp, _ := dhcpv4.NewReplyFromRequest(req)

		result, stop := handler(req, resp)
		assert.Nil(t, result)
		assert.True(t, stop)
	})

	t.Run("handles 15-byte IP that fails both To4 and To16", func(t *testing.T) {
		mac, _ := net.ParseMAC("00:11:22:44:AA:02")

		req, _ := dhcpv4.New(
			dhcpv4.WithHwAddr(mac),
			dhcpv4.WithMessageType(dhcpv4.MessageTypeInform),
		)
		// 15 bytes - not valid
		req.ClientIPAddr = net.IP{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 168, 1}

		resp, _ := dhcpv4.NewReplyFromRequest(req)

		result, stop := handler(req, resp)
		assert.Nil(t, result)
		assert.True(t, stop)
	})
}
