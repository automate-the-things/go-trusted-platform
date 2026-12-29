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

package swtpm

import (
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// bindUnix binds a Unix socket at path without listening on it, the state
// swtpm's socket is in between its bind and its listen, and returns its
// descriptor.
func bindUnix(t *testing.T, path string) int {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	require.NoError(t, err)
	t.Cleanup(func() {
		if err := syscall.Close(fd); err != nil {
			t.Logf("cleanup: %v", err)
		}
	})
	require.NoError(t, syscall.Bind(fd, &syscall.SockaddrUnix{Name: path}))
	return fd
}

// startBoundStandIn starts a stand-in daemon whose socket is bound but does
// not listen, and returns it with the socket's descriptor.
func startBoundStandIn(t *testing.T) (*SWTPM, int) {
	t.Helper()
	s := startStandIn(t, "echo ready; exec cat")
	t.Cleanup(func() { require.NoError(t, s.Stop()) })
	s.config.SocketPath = filepath.Join(s.config.StateDir, "s.sock")
	return s, bindUnix(t, s.config.SocketPath)
}

func TestWaitForSocket_WaitsUntilTheBoundSocketListens(t *testing.T) {
	s, fd := startBoundStandIn(t)
	done := make(chan error, 1)
	go func() { done <- s.WaitForSocket(time.Minute) }()

	// Every look at the socket narrows its mode. Seeing it narrowed again
	// after it was widened proves that the wait looked at the bound socket
	// and went on waiting.
	poll := time.NewTicker(time.Millisecond)
	defer poll.Stop()
	for range 3 {
		require.NoError(t, os.Chmod(s.config.SocketPath, 0o777))
		for narrowed := false; !narrowed; {
			select {
			case err := <-done:
				t.Fatalf("WaitForSocket returned (%v) before the socket listens", err)
			case <-poll.C:
				info, err := os.Stat(s.config.SocketPath)
				require.NoError(t, err)
				narrowed = info.Mode().Perm() == fs.FileMode(0o600)
			}
		}
	}

	require.NoError(t, syscall.Listen(fd, 1))
	require.NoError(t, <-done)
	conn, err := net.Dial("unix", s.config.SocketPath)
	require.NoError(t, err, "a ready socket accepts connections")
	require.NoError(t, conn.Close())
}

func TestWaitForSocket_BoundSocketNeverListens(t *testing.T) {
	s, _ := startBoundStandIn(t)

	err := s.WaitForSocket(300 * time.Millisecond)

	require.ErrorIs(t, err, ErrSocketNotReady)
	assert.Contains(t, err.Error(), "socket does not accept connections after 300ms")
}

// A socket whose state cannot be read is never reported ready.
func TestWaitForSocket_UnreadableSocketState(t *testing.T) {
	s := startStandIn(t, "echo ready; exec cat")
	t.Cleanup(func() { require.NoError(t, s.Stop()) })
	s.config.SocketPath = filepath.Join(s.config.StateDir, "s.sock")
	listenUnix(t, s.config.SocketPath)
	s.pid = 0 // no process has this ID, so there is no /proc entry to read

	err := s.WaitForSocket(300 * time.Millisecond)

	require.ErrorIs(t, err, ErrSocketNotReady)
	assert.Contains(t, err.Error(), "/proc/0/net/unix")
}

func TestListensOn(t *testing.T) {
	const header = "Num       RefCount Protocol Flags    Type St Inode Path\n"
	tests := []struct {
		name  string
		table string
		want  bool
	}{
		{name: "listening", table: "0000000000000000: 00000002 00000000 00010000 0001 01 878067242 /run/s.sock\n", want: true},
		{name: "listening, padded inode", table: "0000000000000000: 00000002 00000000 00010000 0001 01    42 /run/s.sock\n", want: true},
		{name: "bound only", table: "0000000000000000: 00000002 00000000 00000000 0001 01 878067242 /run/s.sock\n"},
		{name: "another path", table: "0000000000000000: 00000002 00000000 00010000 0001 01 878067242 /run/s.sock2\n"},
		{name: "path as a suffix", table: "0000000000000000: 00000002 00000000 00010000 0001 01 878067242 /a /run/s.sock\n"},
		{name: "abstract name", table: "0000000000000000: 00000002 00000000 00010000 0001 01 878067242 @a /run/s.sock\n"},
		{name: "unnamed", table: "0000000000000000: 00000002 00000000 00010000 0001 01 878067242\n"},
		{name: "unreadable flags", table: "0000000000000000: 00000002 00000000 zzzz 0001 01 878067242 /run/s.sock\n"},
		{name: "empty table"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, listensOn(header+tt.table, "/run/s.sock"))
		})
	}

	assert.True(t, listensOn(header+"0000000000000000: 00000002 00000000 00010000 0001 01 7 /run/my vm/s.sock\n", "/run/my vm/s.sock"),
		"a path may contain spaces")
}
