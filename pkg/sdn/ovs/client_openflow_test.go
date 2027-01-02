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
	"io"
	"net"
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

// fakeSwitch serves the OpenFlow management sockets of bridges: it answers
// the handshake of every connection and reports each one its peer closes.
type fakeSwitch struct {
	dir    string
	closed chan string

	// beforeReply, when set before serve, runs before a message of this type
	// is answered: a test holds the answer back by not returning from it.
	beforeReply func(bridgeName string, msgType uint8)
}

// newFakeSwitch returns a switch without bridges, its sockets in dir.
func newFakeSwitch(dir string) *fakeSwitch {
	return &fakeSwitch{dir: dir, closed: make(chan string, 16)}
}

// serve opens the management socket of a bridge until the test ends.
func (f *fakeSwitch) serve(t *testing.T, bridgeName string) {
	t.Helper()
	listener, err := net.Listen("unix", filepath.Join(f.dir, bridgeName+".mgmt"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go f.handle(conn, bridgeName)
		}
	}()
}

// handle answers one connection until the peer closes it.
func (f *fakeSwitch) handle(conn net.Conn, bridgeName string) {
	defer func() {
		_ = conn.Close()
		f.closed <- bridgeName
	}()
	for {
		raw := make([]byte, openflow.HeaderSize)
		if _, err := io.ReadFull(conn, raw); err != nil {
			return
		}
		var header openflow.Header
		if err := header.UnmarshalBinary(raw); err != nil {
			return
		}
		if _, err := io.CopyN(io.Discard, conn, int64(header.Length)-openflow.HeaderSize); err != nil {
			return
		}

		if f.beforeReply != nil {
			f.beforeReply(bridgeName, header.Type)
		}

		var reply []byte
		var err error
		switch header.Type {
		case openflow.OFPTBarrierRequest:
			reply, err = openflow.NewHeader(openflow.OFPTBarrierReply, openflow.HeaderSize, header.Xid).MarshalBinary()
		case openflow.OFPTHello:
			reply, err = openflow.NewHello(header.Xid).MarshalBinary()
		case openflow.OFPTFeaturesRequest:
			const length = 32
			reply, err = openflow.NewHeader(openflow.OFPTFeaturesReply, length, header.Xid).MarshalBinary()
			reply = append(reply, make([]byte, length-openflow.HeaderSize)...)
		case openflow.OFPTGetConfigRequest:
			config := openflow.SwitchConfig{
				Header:      *openflow.NewHeader(openflow.OFPTGetConfigReply, 0, header.Xid),
				MissSendLen: openflow.OFPCMLNoBuffer,
			}
			reply, err = config.MarshalBinary()
		}
		if err != nil {
			return
		}
		if _, err := conn.Write(reply); err != nil {
			return
		}
	}
}

// cachedOpenFlowClient returns the OpenFlow client the map holds for a
// bridge, nil when it holds none.
func cachedOpenFlowClient(c *Client, bridgeName string) *openflow.Client {
	c.ofClientsMu.RLock()
	defer c.ofClientsMu.RUnlock()
	return c.ofClients[bridgeName]
}

// startClientWithSwitch connects a client to a mock OVSDB server and points
// it at a fake switch.
func startClientWithSwitch(t *testing.T) (*mockOVSDBServer, *Client, *fakeSwitch) {
	t.Helper()
	server, client := startUnoccupiedDeleteServer(t)
	client.ofSocketDir = shortSocketDir(t)
	return server, client, newFakeSwitch(client.ofSocketDir)
}

// holdFirstReply makes the switch hold back its first answer to a message of
// this type from the bridge. The first channel closes when that message is
// there; the switch answers it once the second one is closed.
func (f *fakeSwitch) holdFirstReply(bridgeName string, msgType uint8) (<-chan struct{}, chan<- struct{}) {
	held, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	f.beforeReply = func(name string, got uint8) {
		if name != bridgeName || got != msgType {
			return
		}
		first := false
		once.Do(func() { first = true })
		if first {
			close(held)
			<-release
		}
	}
	return held, release
}

// openFlowClientResult is what getOpenFlowClient returned.
type openFlowClientResult struct {
	client *openflow.Client
	err    error
}

// requestOpenFlowClient calls getOpenFlowClient in the background.
func requestOpenFlowClient(ctx context.Context, c *Client, bridgeName string) <-chan openFlowClientResult {
	done := make(chan openFlowClientResult, 1)
	go func() {
		ofClient, err := c.getOpenFlowClient(ctx, bridgeName)
		done <- openFlowClientResult{client: ofClient, err: err}
	}()
	return done
}

// While a bridge connects, a second request for it waits only as long as its
// own context allows, and a request for another bridge does not wait.
func TestGetOpenFlowClient_WaitsOnlyForItsOwnBridge(t *testing.T) {
	ctx := context.Background()
	_, client, ofSwitch := startClientWithSwitch(t)
	connecting, release := ofSwitch.holdFirstReply("br-slow", openflow.OFPTHello)
	ofSwitch.serve(t, "br-slow")
	ofSwitch.serve(t, "br-fast")
	slow := requestOpenFlowClient(ctx, client, "br-slow")
	<-connecting

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	_, err := client.getOpenFlowClient(canceled, "br-slow")
	require.ErrorIs(t, err, context.Canceled)
	_, err = client.getOpenFlowClient(ctx, "br-fast")
	require.NoError(t, err)
	assert.Empty(t, slow, "the request for br-slow is still connecting")

	second := requestOpenFlowClient(ctx, client, "br-slow")
	close(release)
	first := <-slow
	require.NoError(t, first.err)
	shared := <-second
	require.NoError(t, shared.err)
	assert.Same(t, first.client, shared.client)
}

// A request that is connecting when the client disconnects fails, and its
// connection is closed.
func TestDisconnect_EndsAConnectingOpenFlowRequest(t *testing.T) {
	_, client, ofSwitch := startClientWithSwitch(t)
	connecting, release := ofSwitch.holdFirstReply("br-slow", openflow.OFPTHello)
	ofSwitch.serve(t, "br-slow")
	slow := requestOpenFlowClient(context.Background(), client, "br-slow")
	<-connecting

	require.NoError(t, client.Disconnect())
	assert.Empty(t, slow, "Disconnect does not wait for the connecting request")
	close(release)

	require.ErrorIs(t, (<-slow).err, ErrConnectionClosed)
	assert.Equal(t, "br-slow", <-ofSwitch.closed)
	assert.Nil(t, cachedOpenFlowClient(client, "br-slow"))
}

// Disconnect closes the OpenFlow client of every bridge and its socket.
func TestDisconnect_ClosesEveryOpenFlowClient(t *testing.T) {
	_, client, ofSwitch := startClientWithSwitch(t)
	bridges := []string{"br-a", "br-b"}
	ofClients := make([]*openflow.Client, 0, len(bridges))
	for _, name := range bridges {
		ofSwitch.serve(t, name)
		ofClient, err := client.getOpenFlowClient(context.Background(), name)
		require.NoError(t, err)
		ofClients = append(ofClients, ofClient)
	}

	require.NoError(t, client.Disconnect())

	assert.Empty(t, client.ofClients)
	for i, name := range bridges {
		assert.Nil(t, cachedOpenFlowClient(client, name))
		require.False(t, ofClients[i].IsConnected())
	}
	assert.ElementsMatch(t, bridges, []string{<-ofSwitch.closed, <-ofSwitch.closed})
}
