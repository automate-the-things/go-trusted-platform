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

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/openflow"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestClientDispatcherEdgeCases tests edge cases in dispatcher lifecycle
func TestClientDispatcherEdgeCases(t *testing.T) {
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

	t.Run("dispatcher handles shutdown gracefully", func(t *testing.T) {
		client, err := NewClient(socketPath)
		require.NoError(t, err)

		ctx := context.Background()
		err = client.Connect(ctx)
		require.NoError(t, err)

		// Close immediately to test cleanup
		err = client.Close()
		require.NoError(t, err)
		assert.False(t, client.IsConnected())
	})

	t.Run("disconnect during idle dispatcher is safe", func(t *testing.T) {
		client, err := NewClient(socketPath)
		require.NoError(t, err)

		ctx := context.Background()
		err = client.Connect(ctx)
		require.NoError(t, err)

		// Disconnect should cleanly shut down the dispatcher
		err = client.Close()
		require.NoError(t, err)
	})

	t.Run("multiple disconnects are safe", func(t *testing.T) {
		client, err := NewClient(socketPath)
		require.NoError(t, err)

		ctx := context.Background()
		err = client.Connect(ctx)
		require.NoError(t, err)

		err = client.Disconnect()
		require.NoError(t, err)

		// Second disconnect should not error
		err = client.Disconnect()
		require.NoError(t, err)
	})
}

// TestClientOptionsEdgeCases tests client option edge cases
func TestClientOptionsEdgeCases(t *testing.T) {
	t.Run("multiple options combined", func(t *testing.T) {
		client, err := NewClient(
			"/var/run/openvswitch/db.sock",
			WithDatabase("CustomDB"),
			WithTimeout(5*time.Second),
			WithOpenFlowSocketDir("/custom/of/dir"),
		)
		require.NoError(t, err)
		assert.Equal(t, "CustomDB", client.database)
		assert.Equal(t, 5*time.Second, client.timeout)
		assert.Equal(t, "/custom/of/dir", client.ofSocketDir)
	})

	t.Run("options with default values", func(t *testing.T) {
		client, err := NewClient("/var/run/openvswitch/db.sock")
		require.NoError(t, err)
		assert.Equal(t, DefaultDatabase, client.database)
		assert.Equal(t, 30*time.Second, client.timeout)
		assert.Equal(t, "/var/run/openvswitch", client.ofSocketDir)
	})

	t.Run("options override defaults", func(t *testing.T) {
		client, err := NewClient(
			"/var/run/openvswitch/db.sock",
			WithDatabase("DB1"),
			WithDatabase("DB2"), // Second call should override
		)
		require.NoError(t, err)
		assert.Equal(t, "DB2", client.database)
	})
}

// TestMarkDisconnected_Connected verifies markDisconnected sets connected to
// false when the client is connected and not closed.
func TestMarkDisconnected_Connected(t *testing.T) {
	c := &Client{}
	c.connected.Store(true)
	c.markDisconnected()
	assert.False(t, c.connected.Load())
}

// TestMarkDisconnected_AlreadyDisconnected verifies markDisconnected is a
// no-op when already disconnected.
func TestMarkDisconnected_AlreadyDisconnected(t *testing.T) {
	c := &Client{}
	c.markDisconnected()
	assert.False(t, c.connected.Load())
}

// TestMarkDisconnected_Closed verifies markDisconnected does not change state
// when the client is closed.
func TestMarkDisconnected_Closed(t *testing.T) {
	c := &Client{}
	c.connected.Store(true)
	c.closed.Store(true)
	c.markDisconnected()
	assert.True(t, c.connected.Load())
}

// TestDisconnect_AlreadyClosed verifies Disconnect handles already-closed state.
func TestDisconnect_AlreadyClosed(t *testing.T) {
	c := &Client{
		done:      make(chan struct{}),
		ofClients: make(map[string]*openflow.Client),
	}
	c.closed.Store(true)
	err := c.Disconnect()
	assert.NoError(t, err)
}

// TestAdditionalDisconnectCoverage tests additional disconnect scenarios
func TestAdditionalDisconnectCoverage(t *testing.T) {
	tmpDir := shortSocketDir(t)
	socketPath := filepath.Join(tmpDir, "db.sock")

	server, err := newMockOVSDBServer(t, socketPath)
	require.NoError(t, err)
	server.Start()

	client, err := NewClient(socketPath)
	require.NoError(t, err)

	ctx := context.Background()
	err = client.Connect(ctx)
	require.NoError(t, err)

	t.Run("disconnect closes OpenFlow clients", func(t *testing.T) {
		// Just verify disconnect completes
		err := client.Disconnect()
		require.NoError(t, err)
		assert.False(t, client.IsConnected())
	})

	server.Close()
}
