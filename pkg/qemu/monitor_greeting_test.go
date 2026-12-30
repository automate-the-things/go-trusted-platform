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

package qemu

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

const (
	greetingEvent = `{"event":"RESUME","timestamp":{"seconds":1,"microseconds":2}}`

	// greetingLongTimeout is a monitor timeout that no test waits for.
	greetingLongTimeout = time.Minute
	// greetingSoon is the limit for whatever must happen without that timeout.
	greetingSoon = 20 * time.Second
)

// greetingServer is a QMP server that begins each connection as the test says.
type greetingServer struct {
	path string
	// opened and closed get the number of each connection, from zero, when the
	// server accepts it and when the client has closed it.
	opened chan int
	closed chan int
}

// startGreetingServer serves QMP on a Unix socket. opening returns what the
// server sends first on connection n. After that it answers query-status with
// "paused" and every other command with an empty return, or, when mute is
// true, nothing.
func startGreetingServer(t *testing.T, mute bool, opening func(n int) string) *greetingServer {
	t.Helper()
	dir, err := os.MkdirTemp("", "qmpgreet")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(dir)) })

	srv := &greetingServer{
		path:   filepath.Join(dir, "qmp.sock"),
		opened: make(chan int, 1024),
		closed: make(chan int, 1024),
	}
	listener, err := net.Listen("unix", srv.path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	go func() {
		for n := 0; ; n++ {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			srv.opened <- n
			go func() {
				defer func() {
					_ = conn.Close()
					srv.closed <- n
				}()
				// A failed write means the client is gone, which Decode reports.
				_, _ = io.WriteString(conn, opening(n))
				dec := json.NewDecoder(conn)
				for {
					var req qmpRequest
					if err := dec.Decode(&req); err != nil {
						return
					}
					reply := `{"return":{}}`
					if req.Execute == "query-status" {
						reply = `{"return":{"running":false,"singlestep":false,"status":"paused"}}`
					}
					if !mute {
						_, _ = io.WriteString(conn, reply+"\n")
					}
				}
			}()
		}
	}()
	return srv
}

// requireNothingLeft checks that the client closed every connection it opened
// and that no more go-qemu listeners run than before.
func (srv *greetingServer) requireNothingLeft(t *testing.T, listeners int) {
	t.Helper()
	require.Eventually(t, func() bool {
		return len(srv.opened) > 0 && len(srv.closed) == len(srv.opened)
	}, greetingSoon, 5*time.Millisecond, "a refused connection is still open")
	require.Eventually(t, func() bool {
		return qmpListeners() <= listeners
	}, greetingSoon, 5*time.Millisecond, "a go-qemu listener still runs")
}

// qmpListeners counts the goroutines that read a QMP connection.
func qmpListeners() int {
	buf := make([]byte, 4<<20)
	buf = buf[:runtime.Stack(buf, true)]
	return strings.Count(string(buf), "qmp.(*SocketMonitor).listen(")
}

func eventFirst(int) string { return greetingEvent + "\n" + qmpGreeting + "\n" }

// TestMonitor_ConnectAgainWhenAnEventComesFirst: a connection that begins with
// an event is closed, and the next one gives each command its own reply.
func TestMonitor_ConnectAgainWhenAnEventComesFirst(t *testing.T) {
	listeners := qmpListeners()
	srv := startGreetingServer(t, false, func(n int) string {
		if n == 0 {
			return eventFirst(n)
		}
		return qmpGreeting + "\n"
	})
	m := NewMonitor(srv.path, greetingLongTimeout, logging.DefaultLogger())
	require.NoError(t, m.Connect(context.Background()))
	t.Cleanup(func() { _ = m.Close() })

	version, err := m.Version()
	require.NoError(t, err)
	assert.Equal(t, "8.2.1", version.String())

	status, err := m.Status(context.Background())
	require.NoError(t, err)
	assert.Equal(t, VMStatusPaused, status)

	assert.Len(t, srv.opened, 2)
	select {
	case n := <-srv.closed:
		assert.Equal(t, 0, n)
		srv.closed <- n
	case <-time.After(greetingSoon):
		t.Fatal("the refused connection is still open")
	}

	require.NoError(t, m.Close())
	srv.requireNothingLeft(t, listeners)
}

// TestMonitor_ConnectWithoutGreeting: a server that never begins with a
// greeting gives the typed error within the timeout.
func TestMonitor_ConnectWithoutGreeting(t *testing.T) {
	cases := map[string]func(int) string{
		"event before every greeting": eventFirst,
		"event and no greeting":       func(int) string { return greetingEvent + "\n" },
		"silent server":               func(int) string { return "" },
	}
	for name, opening := range cases {
		t.Run(name, func(t *testing.T) {
			listeners := qmpListeners()
			srv := startGreetingServer(t, name != "event before every greeting", opening)
			m := NewMonitor(srv.path, 300*time.Millisecond, logging.DefaultLogger())

			err := connectSoon(context.Background(), t, m)
			var target ErrMonitorNoGreeting
			require.ErrorAs(t, err, &target)
			assert.Equal(t, srv.path, target.SocketPath)
			assert.Contains(t, err.Error(), srv.path)
			assert.False(t, m.IsConnected())
			srv.requireNothingLeft(t, listeners)
		})
	}
}

// TestMonitor_ConnectGreetedButNoHandshakeReply: a server that greets and then
// falls silent is a failed handshake, not a missing greeting.
func TestMonitor_ConnectGreetedButNoHandshakeReply(t *testing.T) {
	listeners := qmpListeners()
	srv := startGreetingServer(t, true, func(int) string { return qmpGreeting + "\n" })
	m := NewMonitor(srv.path, 300*time.Millisecond, logging.DefaultLogger())

	err := connectSoon(context.Background(), t, m)
	var failed ErrMonitorHandshakeFailed
	require.ErrorAs(t, err, &failed)
	var timeout ErrMonitorTimeout
	require.ErrorAs(t, err, &timeout)
	assert.Len(t, srv.opened, 1)
	srv.requireNothingLeft(t, listeners)
}

// TestMonitor_ConnectEndsWithItsContext: a cancelled context ends the pause
// between two connections, and a handshake that waits for the server.
func TestMonitor_ConnectEndsWithItsContext(t *testing.T) {
	t.Run("during the pause", func(t *testing.T) {
		listeners := qmpListeners()
		srv := startGreetingServer(t, false, eventFirst)
		m := NewMonitor(srv.path, greetingLongTimeout, logging.DefaultLogger())
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		// The pause begins when the client has closed the connection.
		go func() {
			n := <-srv.closed
			cancel()
			srv.closed <- n
		}()

		require.ErrorIs(t, connectSoon(ctx, t, m), context.Canceled)
		assert.False(t, m.IsConnected())
		srv.requireNothingLeft(t, listeners)
	})

	t.Run("during the handshake", func(t *testing.T) {
		listeners := qmpListeners()
		srv := startGreetingServer(t, true, func(int) string { return "" })
		m := NewMonitor(srv.path, greetingLongTimeout, logging.DefaultLogger())
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			n := <-srv.opened
			cancel()
			srv.opened <- n
		}()

		require.ErrorIs(t, connectSoon(ctx, t, m), context.Canceled)
		srv.requireNothingLeft(t, listeners)
	})
}

// connectSoon returns the result of Connect, and fails the test when Connect
// does not return soon.
func connectSoon(ctx context.Context, t *testing.T, m *Monitor) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- m.Connect(ctx) }()
	select {
	case err := <-done:
		return err
	case <-time.After(greetingSoon):
		t.Fatal("Connect did not return")
		return nil
	}
}
