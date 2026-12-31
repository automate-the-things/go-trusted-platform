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
	"sync"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/openflow"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCloseOpenFlowClientWithExistingClient tests closeOpenFlowClient when client exists
func TestCloseOpenFlowClientWithExistingClient(t *testing.T) {
	t.Run("closeOpenFlowClient removes and closes existing client", func(t *testing.T) {
		// Create a mock OpenFlow client
		ofClient, err := openflow.NewClient("test-bridge",
			openflow.WithSocketDir("/tmp/nonexistent"))
		require.NoError(t, err)

		client := &Client{
			ofClients:   make(map[string]*openflow.Client),
			ofClientsMu: sync.RWMutex{},
		}

		// Add the OpenFlow client to the map
		client.ofClients["test-bridge"] = ofClient

		// Verify client exists
		assert.Len(t, client.ofClients, 1)

		// Close the OpenFlow client
		client.closeOpenFlowClient("test-bridge")

		// Verify client was removed
		assert.Len(t, client.ofClients, 0)
	})

	t.Run("closeOpenFlowClient with multiple clients", func(t *testing.T) {
		client := &Client{
			ofClients:   make(map[string]*openflow.Client),
			ofClientsMu: sync.RWMutex{},
		}

		// Create multiple mock clients
		for _, name := range []string{"br0", "br1", "br2"} {
			ofClient, err := openflow.NewClient(name,
				openflow.WithSocketDir("/tmp/nonexistent"))
			require.NoError(t, err)
			client.ofClients[name] = ofClient
		}

		assert.Len(t, client.ofClients, 3)

		// Close one specific client
		client.closeOpenFlowClient("br1")
		assert.Len(t, client.ofClients, 2)
		assert.NotContains(t, client.ofClients, "br1")
		assert.Contains(t, client.ofClients, "br0")
		assert.Contains(t, client.ofClients, "br2")
	})
}

// TestGetOpenFlowClientErrorPaths tests various error paths in getOpenFlowClient
func TestGetOpenFlowClientErrorPaths(t *testing.T) {
	ctx := context.Background()

	t.Run("getOpenFlowClient with disconnected stale client", func(t *testing.T) {
		client := &Client{
			ofClients:   make(map[string]*openflow.Client),
			ofClientsMu: sync.RWMutex{},
			ofSocketDir: "/tmp/nonexistent-socket-dir",
		}
		client.connected.Store(true)

		// Create a client that's not connected
		staleClient, err := openflow.NewClient("stale-bridge",
			openflow.WithSocketDir("/tmp/nonexistent"))
		require.NoError(t, err)

		// Add the stale client (not connected)
		client.ofClients["stale-bridge"] = staleClient

		// Trying to get the client should attempt reconnection, which fails
		_, err = client.getOpenFlowClient(ctx, "stale-bridge")
		assert.Error(t, err)
	})

	t.Run("getOpenFlowClient creates new client on first call", func(t *testing.T) {
		client := &Client{
			ofClients:   make(map[string]*openflow.Client),
			ofClientsMu: sync.RWMutex{},
			ofSocketDir: "/tmp/nonexistent-socket-dir",
		}
		client.connected.Store(true)

		// First call for a new bridge should attempt to create and connect
		_, err := client.getOpenFlowClient(ctx, "new-bridge")
		assert.Error(t, err) // Will fail because socket doesn't exist
	})
}

// TestClientCloseOpenFlowClient tests closeOpenFlowClient
func TestClientCloseOpenFlowClient(t *testing.T) {
	tmpDir := shortSocketDir(t)
	socketPath := filepath.Join(tmpDir, "db.sock")

	server, err := newMockOVSDBServer(t, socketPath)
	require.NoError(t, err)
	defer func() {
		if err := server.Close(); err != nil {
			t.Logf("cleanup: %v", err)
		}
	}()
	server.Start()

	t.Run("closeOpenFlowClient with no clients", func(t *testing.T) {
		client, err := NewClient(socketPath)
		require.NoError(t, err)

		// Should not panic when closing non-existent client
		client.closeOpenFlowClient("nonexistent-bridge")
	})

	t.Run("closeOpenFlowClient removes client from map", func(t *testing.T) {
		client, err := NewClient(socketPath)
		require.NoError(t, err)
		defer func() {
			if err := client.Close(); err != nil {
				t.Logf("cleanup: %v", err)
			}
		}()

		// Simulate having an OpenFlow client (we can't really create one without real OVS)
		// But we can test the cleanup path
		client.ofClientsMu.Lock()
		initialCount := len(client.ofClients)
		client.ofClientsMu.Unlock()

		// Try to close non-existent - should be safe
		client.closeOpenFlowClient("test-bridge")

		client.ofClientsMu.Lock()
		finalCount := len(client.ofClients)
		client.ofClientsMu.Unlock()

		assert.Equal(t, initialCount, finalCount)
	})
}

// TestGetOpenFlowClient_StaleClient verifies that getOpenFlowClient handles
// a disconnected cached client by trying to create a new one.
func TestGetOpenFlowClient_StaleClient(t *testing.T) {
	tmpDir := shortSocketDir(t)
	socketPath := filepath.Join(tmpDir, "db.sock")

	server, err := newMockOVSDBServer(t, socketPath)
	require.NoError(t, err)
	defer server.Close()
	server.Start()

	client, err := NewClient(socketPath, WithOpenFlowSocketDir(tmpDir))
	require.NoError(t, err)
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	require.NoError(t, client.Connect(ctx))

	mockOF := &openflow.Client{}
	client.ofClientsMu.Lock()
	client.ofClients["br-test"] = mockOF
	client.ofClientsMu.Unlock()

	_, err = client.getOpenFlowClient(ctx, "br-test")
	assert.Error(t, err)
}

// TestCloseOpenFlowClient_Empty verifies closeOpenFlowClient is a no-op
// when there are no OpenFlow clients for the given bridge.
func TestCloseOpenFlowClient_Empty(t *testing.T) {
	c := &Client{
		ofClients: make(map[string]*openflow.Client),
	}
	c.closeOpenFlowClient("nonexistent-bridge")
}
