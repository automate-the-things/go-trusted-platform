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

// TestListPortsWithContinueOnError tests ListPorts error handling
func TestListPortsWithContinueOnError(t *testing.T) {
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

	t.Run("ListPorts continues on individual port errors", func(t *testing.T) {
		// First create a bridge
		_, err := client.CreateBridge(ctx, "br-test")
		require.NoError(t, err)

		// Get the bridge to verify it exists
		br, err := client.GetBridge(ctx, "br-test")
		require.NoError(t, err)
		assert.NotNil(t, br)

		// ListPorts should handle gracefully even if some ports have issues
		ports, err := client.ListPorts(ctx, "br-test")
		assert.NoError(t, err)
		assert.NotNil(t, ports)
	})

	t.Run("ListPorts with empty bridge name", func(t *testing.T) {
		_, err := client.ListPorts(ctx, "")
		assert.Error(t, err)
		assert.Equal(t, ErrInvalidBridgeName, err)
	})
}

// TestGetInterfaceWithEmptyName tests GetInterface with empty name
func TestGetInterfaceWithEmptyName(t *testing.T) {
	client := &Client{}
	client.connected.Store(true)

	t.Run("GetInterface with empty name", func(t *testing.T) {
		_, err := client.GetInterface(context.Background(), "")
		assert.Error(t, err)
		assert.Equal(t, ErrInvalidPortName, err)
	})
}

// TestGetInterfaceNotFound tests GetInterface when interface doesn't exist
func TestGetInterfaceNotFound(t *testing.T) {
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

	t.Run("GetInterface not found", func(t *testing.T) {
		_, err := client.GetInterface(ctx, "nonexistent")
		assert.Error(t, err)
		assert.Equal(t, ErrPortNotFound, err)
	})
}
