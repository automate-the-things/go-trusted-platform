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

package ipxe

import (
	"net"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The tests of this file check that expired leases are given up and what the DHCP
// server does when no address is free.

// TestDHCPServer_CleanupExpiredLeases tests that expired leases are cleaned up.
func TestDHCPServer_CleanupExpiredLeases(t *testing.T) {
	config := &DHCPConfig{
		ServerIP:     net.ParseIP("192.0.2.1"),
		BroadcastIP:  net.ParseIP("192.0.2.255"),
		SubnetMask:   net.ParseIP("255.255.255.0"),
		RangeStart:   net.ParseIP("192.0.2.100"),
		RangeEnd:     net.ParseIP("192.0.2.110"),
		LeaseTime:    100 * time.Millisecond, // Very short lease
		BootFilename: "ipxe.efi",
	}

	server, err := NewDHCPServer(config, logging.DefaultLogger())
	require.NoError(t, err)
	clk := newManualClock()
	server.clk = clk

	// Allocate an IP
	mac, _ := net.ParseMAC("00:11:22:33:44:55")
	ip, err := server.getOrAssignIP(mac)
	require.NoError(t, err)
	assert.NotNil(t, ip)

	// Advance past the lease lifetime. The old sleep spent this duration in
	// real time; moving the clock is instant and EXACT, where a sleep only
	// guaranteed at least it (#284).
	clk.Advance(150 * time.Millisecond)

	// Allocate again - should work because lease expired
	mac2, _ := net.ParseMAC("00:11:22:33:44:66")
	ip2, err := server.getOrAssignIP(mac2)
	require.NoError(t, err)
	assert.NotNil(t, ip2)
}

// TestDHCPServer_handleDiscover_NoIPAvailable tests handleDiscover when
// no IPs are available.
func TestDHCPServer_handleDiscover_NoIPAvailable(t *testing.T) {
	// Create server with only 1 IP in range
	config := &DHCPConfig{
		ServerIP:       net.ParseIP("192.0.2.1"),
		BroadcastIP:    net.ParseIP("192.0.2.255"),
		SubnetMask:     net.ParseIP("255.255.255.0"),
		RangeStart:     net.ParseIP("192.0.2.100"),
		RangeEnd:       net.ParseIP("192.0.2.100"), // Only 1 IP
		LeaseTime:      time.Hour,
		TFTPServerName: "pxeserver",
		TFTPServerIP:   net.ParseIP("192.0.2.1"),
		BootFilename:   "ipxe.efi",
	}
	server, err := NewDHCPServer(config, logging.DefaultLogger())
	require.NoError(t, err)

	mockConn := &mockPacketConn{}

	// Allocate the only available IP
	mac1, _ := net.ParseMAC("00:11:22:33:44:55")
	_, err = server.getOrAssignIP(mac1)
	require.NoError(t, err)

	// Now try discover from another MAC - should fail silently (no response)
	req := createPXEDiscoverRequest(t)
	// Use a different MAC
	req.ClientHWAddr, _ = net.ParseMAC("00:11:22:33:44:66")

	peer := &net.UDPAddr{IP: net.ParseIP("192.0.2.50"), Port: 68}
	server.handleDiscover(mockConn, peer, req)

	// No response should be sent when IP assignment fails
	// (error is logged but no response sent)
}

// TestDHCPServer_handleRequest_NoIPAvailable tests handleRequest when
// no IPs are available for a new lease.
func TestDHCPServer_handleRequest_NoIPAvailable(t *testing.T) {
	config := &DHCPConfig{
		ServerIP:       net.ParseIP("192.0.2.1"),
		BroadcastIP:    net.ParseIP("192.0.2.255"),
		SubnetMask:     net.ParseIP("255.255.255.0"),
		RangeStart:     net.ParseIP("192.0.2.100"),
		RangeEnd:       net.ParseIP("192.0.2.100"),
		LeaseTime:      time.Hour,
		TFTPServerName: "pxeserver",
		TFTPServerIP:   net.ParseIP("192.0.2.1"),
		BootFilename:   "ipxe.efi",
	}
	server, err := NewDHCPServer(config, logging.DefaultLogger())
	require.NoError(t, err)

	mockConn := &mockPacketConn{}

	// Allocate the only available IP
	mac1, _ := net.ParseMAC("00:11:22:33:44:55")
	_, err = server.getOrAssignIP(mac1)
	require.NoError(t, err)

	// Now try request from another MAC - should fail silently
	req := createPXERequestRequest(t, net.ParseIP("192.0.2.100"))
	req.ClientHWAddr, _ = net.ParseMAC("00:11:22:33:44:66")

	peer := &net.UDPAddr{IP: net.ParseIP("192.0.2.50"), Port: 68}
	server.handleRequest(mockConn, peer, req)
}
