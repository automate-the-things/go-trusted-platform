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

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The tests of this file check the options a DHCP server is built with and how it
// recognizes an iPXE client.

// TestDHCPServer_WithIPXEScript tests DHCP server with iPXE script configured.
func TestDHCPServer_WithIPXEScript(t *testing.T) {
	config := &DHCPConfig{
		ServerIP:       net.ParseIP("192.0.2.1"),
		BroadcastIP:    net.ParseIP("192.0.2.255"),
		SubnetMask:     net.ParseIP("255.255.255.0"),
		RangeStart:     net.ParseIP("192.0.2.100"),
		RangeEnd:       net.ParseIP("192.0.2.200"),
		LeaseTime:      time.Hour,
		TFTPServerName: "pxeserver",
		TFTPServerIP:   net.ParseIP("192.0.2.1"),
		BootFilename:   "ipxe.efi",
		IPXEScript:     "http://192.0.2.1:8080/boot.ipxe",
	}

	server, err := NewDHCPServer(config, logging.DefaultLogger())
	require.NoError(t, err)
	assert.NotNil(t, server)
}

// TestDHCPServer_WithRouterAndDNS tests DHCP server with router and DNS configured.
func TestDHCPServer_WithRouterAndDNS(t *testing.T) {
	config := &DHCPConfig{
		ServerIP:       net.ParseIP("192.0.2.1"),
		BroadcastIP:    net.ParseIP("192.0.2.255"),
		SubnetMask:     net.ParseIP("255.255.255.0"),
		RangeStart:     net.ParseIP("192.0.2.100"),
		RangeEnd:       net.ParseIP("192.0.2.200"),
		LeaseTime:      time.Hour,
		Router:         net.ParseIP("192.0.2.254"),
		DNSServers:     []net.IP{net.ParseIP("8.8.8.8"), net.ParseIP("8.8.4.4")},
		TFTPServerName: "pxeserver",
		TFTPServerIP:   net.ParseIP("192.0.2.1"),
		BootFilename:   "ipxe.efi",
	}

	server, err := NewDHCPServer(config, logging.DefaultLogger())
	require.NoError(t, err)
	assert.NotNil(t, server)
}

// TestDHCPServer_isIPXEClient_WithIPXEUserClass tests iPXE client detection.
func TestDHCPServer_isIPXEClient_WithIPXEUserClass(t *testing.T) {
	config := &DHCPConfig{
		ServerIP:     net.ParseIP("192.0.2.1"),
		BroadcastIP:  net.ParseIP("192.0.2.255"),
		SubnetMask:   net.ParseIP("255.255.255.0"),
		RangeStart:   net.ParseIP("192.0.2.100"),
		RangeEnd:     net.ParseIP("192.0.2.200"),
		LeaseTime:    time.Hour,
		BootFilename: "ipxe.efi",
	}

	server, err := NewDHCPServer(config, logging.DefaultLogger())
	require.NoError(t, err)

	// Create a request with iPXE user class
	req, err := dhcpv4.NewDiscovery(net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55})
	require.NoError(t, err)

	// Add iPXE user class option
	req.UpdateOption(dhcpv4.OptUserClass("iPXE"))

	result := server.isIPXEClient(req)
	assert.True(t, result, "should detect iPXE client by user class")
}
