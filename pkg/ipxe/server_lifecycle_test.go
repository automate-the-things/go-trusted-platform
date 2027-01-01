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
	"context"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The tests of this file check how the server starts, becomes ready, reports
// errors and stops.

// TestServer_StartWithDHCPEnabled tests the server start with DHCP enabled.
// When running as non-root, DHCP will fail to bind to port 67 which is expected
// and the server should handle this gracefully.
func TestServer_StartWithDHCPEnabled(t *testing.T) {
	isRoot := os.Getuid() == 0

	config := &ServerConfig{
		LocalFilesDir:   t.TempDir(),
		FirmwareDir:     writeStartupFirmware(t, nil),
		FirmwareOffline: true,
		EnableDHCP:      true,
		DHCPInterface:   "lo",
		DHCPRangeStart:  "127.0.0.1",
		DHCPRangeEnd:    "127.0.0.10",
		DHCPSubnetMask:  "255.255.255.0",
		DHCPLeaseTime:   1 * time.Hour,
		DHCPServerIP:    "127.0.0.1",
		BootEntries: []BootEntry{
			{Name: "test", Description: "Test Entry", Kernel: "http://example.com/kernel"},
		},
	}
	held := holdLoopback(t, config)

	logger := logging.DefaultLogger()

	server, err := NewServer(config, logger)
	require.NoError(t, err)
	require.NotNil(t, server.dhcpServer, "DHCP server should be created when enabled")
	held.into(server)

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	// Start server in goroutine. returned is closed as well as errChan being
	// sent, so the wait below can observe Start finishing WITHOUT consuming
	// its error — the assertions further down still need it.
	errChan := make(chan error, 1)
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		errChan <- server.Start(ctx)
	}()

	// Wait for readiness OR for Start to return. Ready() closes only when
	// EVERY listener binds, and when not running as root the DHCP listener
	// cannot bind to port 67 — which this test explicitly tolerates — so
	// waiting on Ready() alone would hang until the deadline (#260).
	select {
	case <-server.Ready():
	case <-returned:
		// A listener failed to bind; the assertions below cover both cases.
	case <-time.After(ipxeDeadline):
		t.Fatalf("server neither became ready nor failed within %s", ipxeDeadline)
	}

	// When running as root, DHCP binds successfully and server should be running.
	// When not running as root, DHCP fails to bind to port 67 and server stops,
	// which is expected behavior - the server gracefully handles DHCP failure.
	if isRoot {
		assert.True(t, server.IsRunning(), "server should be running when DHCP can bind")
	}
	// Note: When not root, IsRunning() may be false because DHCP failure stops the server

	// Stop the server
	err = server.Stop()
	assert.NoError(t, err)

	// Wait for Start to complete
	select {
	case err := <-errChan:
		if isRoot {
			// When root, expect clean shutdown with no error
			assert.NoError(t, err)
		}
		// When not root, DHCP failure error is expected
	case <-time.After(2 * time.Second):
		t.Error("Start() did not complete after Stop()")
	}
}

// TestServer_Stop_ShutdownTimeout tests that Stop handles timeout gracefully.
func TestServer_Stop_ShutdownTimeout(t *testing.T) {
	config := &ServerConfig{
		LocalFilesDir:   t.TempDir(),
		FirmwareDir:     writeStartupFirmware(t, nil),
		FirmwareOffline: true,
		EnableDHCP:      false,
		BootEntries: []BootEntry{
			{Name: "test", Description: "Test Entry", Kernel: "http://example.com/kernel"},
		},
	}
	held := holdLoopback(t, config)

	logger := logging.DefaultLogger()
	server, err := NewServer(config, logger)
	require.NoError(t, err)

	held.into(server)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Start server
	returned := startServer(ctx, server)

	// DHCP is disabled in this config, so Ready() closes once HTTP and TFTP
	// have bound.
	awaitReady(t, server, returned)

	// Stop should complete even if services are slow to stop
	err = server.Stop()
	assert.NoError(t, err)
}

// TestServer_WaitForHTTPReady_NotReady tests waitForHTTPReady when server
// is not ready.
func TestServer_WaitForHTTPReady_NotReady(t *testing.T) {
	// The deadline runs on synctest time (#284).
	synctest.Test(t, func(t *testing.T) {
		config := createMinimalConfig(t)
		// Bound but never listening: every dial is refused, whatever else
		// runs on the host.
		config.HTTPPort = refusingTCPPort(t)

		logger := logging.DefaultLogger()
		server, err := NewServer(config, logger)
		require.NoError(t, err)

		// Don't start the server - it should not be ready
		deadline := time.Now().Add(100 * time.Millisecond)
		ready := server.waitForHTTPReady(deadline)

		assert.False(t, ready, "server should not be ready when not started")
	})
}

// TestServer_ErrorChannel tests that server error channel handles errors.
func TestServer_ErrorChannel(t *testing.T) {
	// This test verifies the error channel monitoring path in Start()
	config := &ServerConfig{
		HTTPPort:      39980,
		TFTPPort:      31069,
		LocalFilesDir: t.TempDir(),
		EnableDHCP:    false,
		BootEntries: []BootEntry{
			{Name: "test", Description: "Test Entry", Kernel: "http://example.com/kernel"},
		},
	}

	logger := logging.DefaultLogger()
	server, err := NewServer(config, logger)
	require.NoError(t, err)

	// Verify error channel is properly initialized
	assert.NotNil(t, server.errChan)
	assert.Equal(t, 3, cap(server.errChan))
}
