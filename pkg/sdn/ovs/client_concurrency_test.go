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
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// serveOVSDB listens on a new socket and hands every accepted connection to
// serve. It returns the socket path.
func serveOVSDB(t *testing.T, serve func(net.Conn)) string {
	t.Helper()
	socketPath := filepath.Join(shortSocketDir(t), "db.sock")
	listener, err := net.Listen("unix", socketPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			serve(conn)
		}
	}()
	return socketPath
}

// TestClient_ConcurrentConnectOpensOneConnection pins that calls that find a
// dropped connection at the same time open one new connection between them.
func TestClient_ConcurrentConnectOpensOneConnection(t *testing.T) {
	const callers = 8
	accepted := make(chan net.Conn, callers+1)
	socketPath := serveOVSDB(t, func(conn net.Conn) { accepted <- conn })

	client, err := NewClient(socketPath)
	require.NoError(t, err)
	require.NoError(t, client.Connect(context.Background()))
	defer client.Close()
	defer (<-accepted).Close()
	client.markDisconnected()

	// The old dispatcher is still busy, so every caller has to wait for it.
	client.wg.Add(1)
	var callersDone sync.WaitGroup
	errs := make(chan error, callers)
	for range callers {
		callersDone.Add(1)
		go func() {
			defer callersDone.Done()
			errs <- client.Connect(context.Background())
		}()
	}
	time.Sleep(50 * time.Millisecond)
	client.wg.Done()
	callersDone.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}

	// The listener accepts in order, so a connection made after the callers
	// is accepted after every connection they opened.
	last, err := net.Dial("unix", socketPath)
	require.NoError(t, err)
	defer last.Close()
	_, err = last.Write([]byte("last"))
	require.NoError(t, err)

	opened := 0
	for {
		conn := <-accepted
		defer conn.Close()
		require.NoError(t, conn.SetReadDeadline(time.Now().Add(100*time.Millisecond)))
		if n, _ := conn.Read(make([]byte, 4)); n > 0 {
			break
		}
		opened++
	}
	assert.Equal(t, 1, opened)
}

// TestClient_CallWhileReconnecting pins, under the race detector, that a call
// reads the request channels together with the connection they belong to.
func TestClient_CallWhileReconnecting(t *testing.T) {
	// Every connection is dropped on its first request.
	socketPath := serveOVSDB(t, func(conn net.Conn) {
		_, _ = conn.Read(make([]byte, 1))
		_ = conn.Close()
	})
	client, err := NewClient(socketPath)
	require.NoError(t, err)
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	var callersDone sync.WaitGroup
	for range 8 {
		callersDone.Add(1)
		go func() {
			defer callersDone.Done()
			for ctx.Err() == nil {
				_, err := client.ListDatabases(ctx)
				assert.Error(t, err)
			}
		}()
	}
	callersDone.Wait()
}
