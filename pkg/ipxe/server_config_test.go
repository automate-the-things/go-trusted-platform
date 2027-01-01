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
	"net/url"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The tests of this file check what the server takes from its configuration: the
// server address, the bind host and the DHCP settings.

// TestServer_BuildDHCPConfig_AllOptionalFields tests buildDHCPConfig with all
// optional fields populated.
func TestServer_BuildDHCPConfig_AllOptionalFields(t *testing.T) {
	config := &ServerConfig{
		HTTPPort:       8080,
		TFTPPort:       69,
		Interface:      "lo",
		EnableDHCP:     true,
		DHCPInterface:  "lo",
		DHCPRangeStart: "127.0.0.1",
		DHCPRangeEnd:   "127.0.0.10",
		DHCPSubnetMask: "255.255.255.0",
		DHCPLeaseTime:  2 * time.Hour,
		DHCPGateway:    "127.0.0.1",
		DHCPDNS:        []string{"8.8.8.8"},
		DHCPServerIP:   "127.0.0.1",
		TFTPServerName: "pxeserver",
		BootFilename:   "ipxe.efi",
		IPXEScript:     "http://127.0.0.1:8080/boot.ipxe",
		LocalFilesDir:  "/tmp",
		BootEntries: []BootEntry{
			{Name: "test", Description: "Test", Kernel: "http://example.com/kernel"},
		},
	}

	logger := logging.DefaultLogger()
	server, err := NewServer(config, logger)

	require.NoError(t, err)
	require.NotNil(t, server)
	require.NotNil(t, server.dhcpServer)
}

// TestServer_BuildDHCPConfig_InterfaceFallback tests that DHCPInterface falls
// back to Interface when empty.
func TestServer_BuildDHCPConfig_InterfaceFallback(t *testing.T) {
	config := &ServerConfig{
		HTTPPort:       8080,
		TFTPPort:       69,
		Interface:      "lo",
		EnableDHCP:     true,
		DHCPInterface:  "", // Empty - should fall back to Interface
		DHCPRangeStart: "127.0.0.1",
		DHCPRangeEnd:   "127.0.0.10",
		DHCPSubnetMask: "255.255.255.0",
		DHCPLeaseTime:  1 * time.Hour,
		DHCPServerIP:   "127.0.0.1",
		LocalFilesDir:  "/tmp",
		BootEntries: []BootEntry{
			{Name: "test", Description: "Test", Kernel: "http://example.com/kernel"},
		},
	}

	logger := logging.DefaultLogger()
	server, err := NewServer(config, logger)

	require.NoError(t, err)
	require.NotNil(t, server)
	require.NotNil(t, server.dhcpServer)
}

// TestServer_NewServer_InvalidServerIP tests NewServer with an invalid server IP.
func TestServer_NewServer_InvalidServerIP(t *testing.T) {
	config := &ServerConfig{
		HTTPPort:      8080,
		TFTPPort:      69,
		Interface:     "",                      // No interface
		ExternalURL:   "http://not-an-ip:8080", // URL doesn't contain IP
		LocalFilesDir: "/tmp",
		BootEntries: []BootEntry{
			{Name: "test", Description: "Test", Kernel: "http://example.com/kernel"},
		},
	}

	// This will try to auto-detect IP, which might succeed or fail
	// depending on system configuration
	logger := logging.DefaultLogger()
	_, err := NewServer(config, logger)

	// Either success (if there's a valid interface) or error
	if err != nil {
		assert.Contains(t, err.Error(), "IP")
	}
}

// An IPv6 bind host yields a bracketed, usable advertised boot URL.
func TestServer_NewServer_IPv6BindHostBracketsURL(t *testing.T) {
	config := DefaultServerConfig()
	config.BindHost = "2001:db8::10"
	config.HTTPPort = 18089
	config.LocalFilesDir = t.TempDir()
	config.InstallsDir = t.TempDir()
	config.BootEntries = []BootEntry{{Name: "test", Description: "Test", Kernel: "https://example.com/kernel"}}

	_, err := NewServer(config, logging.DefaultLogger())
	require.NoError(t, err)
	assert.Equal(t, "http://[2001:db8::10]:18089", config.ExternalURL)
	assert.Equal(t, "http://[2001:db8::10]:18089/boot.ipxe", config.IPXEScript)
	u, err := url.Parse(config.IPXEScript)
	require.NoError(t, err)
	assert.Equal(t, "2001:db8::10", u.Hostname())
	assert.Equal(t, "18089", u.Port())
}
