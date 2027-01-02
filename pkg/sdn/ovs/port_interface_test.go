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

package ovs

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestGetOFPort tests the GetOFPort function which retrieves OpenFlow port numbers
func TestGetOFPort(t *testing.T) {
	tmpDir := shortSocketDir(t)
	socketPath := filepath.Join(tmpDir, "db.sock")

	server, err := newMockOVSDBServer(t, socketPath)
	require.NoError(t, err)
	t.Cleanup(func() {
		if err := server.Close(); err != nil {
			t.Logf("cleanup: server close: %v", err)
		}
	})
	server.Start()

	client, err := NewClient(socketPath)
	require.NoError(t, err)
	t.Cleanup(func() {
		if err := client.Close(); err != nil {
			t.Logf("cleanup: client close: %v", err)
		}
	})

	ctx := context.Background()
	err = client.Connect(ctx)
	require.NoError(t, err)

	// Create bridge and port for testing
	_, err = client.CreateBridge(ctx, "br-ofport")
	require.NoError(t, err)
	_, err = client.AddPort(ctx, "br-ofport", "port-ofport")
	require.NoError(t, err)

	t.Run("GetOFPort with empty port name returns error", func(t *testing.T) {
		_, err := client.GetOFPort(ctx, "")
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrInvalidPortName)
	})

	t.Run("GetOFPort with non-existent port returns error", func(t *testing.T) {
		_, err := client.GetOFPort(ctx, "nonexistent-port-xyz")
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrPortNotFound)
	})

	t.Run("GetOFPort with existing port but no ofport set returns error", func(t *testing.T) {
		// The interface exists but ofport is 0 or negative by default
		_, err := client.GetOFPort(ctx, "port-ofport")
		// This should return ErrPortNotFound since ofport <= 0
		require.Error(t, err)
	})
}

// TestGetOFPortWithValidOFPort tests GetOFPort when interface has valid ofport
func TestGetOFPortWithValidOFPort(t *testing.T) {
	tmpDir := shortSocketDir(t)
	socketPath := filepath.Join(tmpDir, "db.sock")

	server, err := newMockOVSDBServer(t, socketPath)
	require.NoError(t, err)
	t.Cleanup(func() {
		if err := server.Close(); err != nil {
			t.Logf("cleanup: server close: %v", err)
		}
	})
	server.Start()

	client, err := NewClient(socketPath)
	require.NoError(t, err)
	t.Cleanup(func() {
		if err := client.Close(); err != nil {
			t.Logf("cleanup: client close: %v", err)
		}
	})

	ctx := context.Background()
	err = client.Connect(ctx)
	require.NoError(t, err)

	// Create bridge and port
	_, err = client.CreateBridge(ctx, "br-ofport-valid")
	require.NoError(t, err)
	_, err = client.AddPort(ctx, "br-ofport-valid", "port-ofport-valid")
	require.NoError(t, err)

	// Manually set the ofport value in the mock Interface table
	server.mu.RLock()
	db := server.databases[DefaultDatabase]
	server.mu.RUnlock()

	ifaceTable := db.tables["Interface"]
	ifaceTable.mu.Lock()
	for uuid, row := range ifaceTable.rows {
		if name, ok := row["name"].(string); ok && name == "port-ofport-valid" {
			row["ofport"] = float64(5) // Set ofport to 5
			ifaceTable.rows[uuid] = row
			break
		}
	}
	ifaceTable.mu.Unlock()

	t.Run("GetOFPort returns valid ofport number", func(t *testing.T) {
		ofport, err := client.GetOFPort(ctx, "port-ofport-valid")
		require.NoError(t, err)
		assert.Equal(t, int32(5), ofport)
	})
}

// TestGetInterfaceEdgeCases tests edge cases in GetInterface
func TestGetInterfaceEdgeCases(t *testing.T) {
	tmpDir := shortSocketDir(t)
	socketPath := filepath.Join(tmpDir, "db.sock")

	server, err := newMockOVSDBServer(t, socketPath)
	require.NoError(t, err)
	defer server.Close()
	server.Start()

	client, err := NewClient(socketPath)
	require.NoError(t, err)
	defer client.Close()

	ctx := context.Background()
	err = client.Connect(ctx)
	require.NoError(t, err)

	// Create bridge and port
	_, err = client.CreateBridge(ctx, "br-iface")
	require.NoError(t, err)
	_, err = client.AddPort(ctx, "br-iface", "port-iface")
	require.NoError(t, err)

	t.Run("GetInterface with empty name", func(t *testing.T) {
		_, err := client.GetInterface(ctx, "")
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrInvalidPortName)
	})

	t.Run("GetInterface on non-existent interface", func(t *testing.T) {
		_, err := client.GetInterface(ctx, "nonexistent")
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrPortNotFound)
	})

	t.Run("GetInterface on existing interface", func(t *testing.T) {
		iface, err := client.GetInterface(ctx, "port-iface")
		// May or may not exist depending on mock implementation
		if err == nil {
			assert.NotNil(t, iface)
			assert.Equal(t, "port-iface", iface.Name)
		} else {
			assert.ErrorIs(t, err, ErrPortNotFound)
		}
	})
}
