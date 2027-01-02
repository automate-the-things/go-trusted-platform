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
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/openflow"
)

// TestDispatcherNetworkErrors tests dispatcher error handling on connection close
func TestDispatcherNetworkErrors(t *testing.T) {
	tmpDir := shortSocketDir(t)
	socketPath := filepath.Join(tmpDir, "db.sock")

	server, err := newMockOVSDBServer(t, socketPath)
	require.NoError(t, err)
	defer server.Close()
	server.Start()

	t.Run("dispatcher handles connection close", func(t *testing.T) {
		client, err := NewClient(socketPath)
		require.NoError(t, err)

		ctx := context.Background()
		err = client.Connect(ctx)
		require.NoError(t, err)

		// Verify connected
		assert.True(t, client.IsConnected())

		// Close the server connection to simulate network error
		server.mu.Lock()
		if server.conn != nil {
			if err := server.conn.Close(); err != nil {
				t.Logf("cleanup: server conn close: %v", err)
			}
		}
		server.mu.Unlock()

		// Attempt an operation -- the dispatcher will detect the broken
		// connection when it tries to read the response
		shortCtx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		_, _ = client.ListDatabases(shortCtx)

		// Closing should always work, regardless of connection state
		err = client.Close()
		assert.NoError(t, err)
	})
}

// TestCallContextCancellation tests call with context cancellation
func TestCallContextCancellation(t *testing.T) {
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

	t.Run("call with cancelled context", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel() // Cancel immediately

		_, err := client.call(ctx, "test_method", nil)
		assert.Error(t, err)
		assert.Equal(t, context.Canceled, err)
	})
}

// TestCloseOpenFlowClient tests closeOpenFlowClient functionality
func TestCloseOpenFlowClient(t *testing.T) {
	client := &Client{
		ofClients: make(map[string]*openflow.Client),
	}

	t.Run("closeOpenFlowClient with non-existent bridge", func(t *testing.T) {
		// Should not panic when closing non-existent client
		client.closeOpenFlowClient("nonexistent")
		assert.Len(t, client.ofClients, 0)
	})
}

// TestDisconnectWithOpenFlowClients tests Disconnect cleanup of OpenFlow clients
func TestDisconnectWithOpenFlowClients(t *testing.T) {
	tmpDir := shortSocketDir(t)
	socketPath := filepath.Join(tmpDir, "db.sock")

	server, err := newMockOVSDBServer(t, socketPath)
	require.NoError(t, err)
	defer server.Close()
	server.Start()

	client, err := NewClient(socketPath)
	require.NoError(t, err)

	ctx := context.Background()
	err = client.Connect(ctx)
	require.NoError(t, err)

	t.Run("Disconnect cleans up OpenFlow clients map", func(t *testing.T) {
		err := client.Disconnect()
		assert.NoError(t, err)
		assert.Len(t, client.ofClients, 0)
	})
}

// TestCallNotConnected tests call when not connected
func TestCallNotConnected(t *testing.T) {
	client := &Client{}

	t.Run("call when not connected", func(t *testing.T) {
		ctx := context.Background()
		_, err := client.call(ctx, "test", nil)
		assert.Error(t, err)
		assert.ErrorIs(t, err, ErrConnectionFailed)
	})
}

// TestGetOpenVSwitchUUIDNoRows tests getOpenVSwitchUUID with no rows
func TestGetOpenVSwitchUUIDNoRows(t *testing.T) {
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

	t.Run("getOpenVSwitchUUID handles no rows error", func(t *testing.T) {
		// Clear the Open_vSwitch table to simulate no rows
		server.databases[DefaultDatabase].tables["Open_vSwitch"].mu.Lock()
		server.databases[DefaultDatabase].tables["Open_vSwitch"].rows = make(map[string]map[string]interface{})
		server.databases[DefaultDatabase].tables["Open_vSwitch"].mu.Unlock()

		_, err := client.getOpenVSwitchUUID(ctx)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "no Open_vSwitch row found")
	})
}
