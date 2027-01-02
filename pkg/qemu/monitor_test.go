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
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/digitalocean/go-qemu/qmp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewMonitor(t *testing.T) {
	t.Run("creates monitor with valid parameters", func(t *testing.T) {
		socketPath := "/tmp/qmp.sock"
		timeout := 5 * time.Second

		mon := NewMonitor(socketPath, timeout, nil)

		require.NotNil(t, mon)
		assert.Equal(t, socketPath, mon.GetSocketPath())
		assert.Equal(t, timeout, mon.timeout)
		assert.NotNil(t, mon.logger)
		assert.False(t, mon.IsConnected())
	})

	t.Run("creates monitor with nil logger uses default", func(t *testing.T) {
		mon := NewMonitor("/tmp/test.sock", time.Second, nil)

		require.NotNil(t, mon)
		assert.NotNil(t, mon.logger)
	})
}

func TestMonitorConnectErrors(t *testing.T) {
	t.Run("connect fails with non-existent socket", func(t *testing.T) {
		mon := NewMonitor("/nonexistent/path/to/qmp.sock", time.Second, nil)
		ctx := context.Background()

		err := mon.Connect(ctx)

		require.Error(t, err)
		var socketErr ErrMonitorSocketNotFound
		assert.ErrorAs(t, err, &socketErr)
		assert.Equal(t, "/nonexistent/path/to/qmp.sock", socketErr.SocketPath)
	})

	t.Run("operations fail when not connected", func(t *testing.T) {
		mon := NewMonitor("/tmp/test.sock", time.Second, nil)
		ctx := context.Background()

		// Status
		_, err := mon.Status(ctx)
		require.Error(t, err)
		var notConnected ErrMonitorNotConnected
		assert.ErrorAs(t, err, &notConnected)

		// SystemPowerdown
		err = mon.SystemPowerdown(ctx)
		require.Error(t, err)
		assert.ErrorAs(t, err, &notConnected)

		// SystemReset
		err = mon.SystemReset(ctx)
		require.Error(t, err)
		assert.ErrorAs(t, err, &notConnected)

		// Pause
		err = mon.Pause(ctx)
		require.Error(t, err)
		assert.ErrorAs(t, err, &notConnected)

		// Resume
		err = mon.Resume(ctx)
		require.Error(t, err)
		assert.ErrorAs(t, err, &notConnected)

		// BlockDevices
		_, err = mon.BlockDevices(ctx)
		require.Error(t, err)
		assert.ErrorAs(t, err, &notConnected)

		// Version
		_, err = mon.Version()
		require.Error(t, err)
		assert.ErrorAs(t, err, &notConnected)

		// Capabilities
		_, err = mon.Capabilities()
		require.Error(t, err)
		assert.ErrorAs(t, err, &notConnected)

		// QueryCommands
		_, err = mon.QueryCommands(ctx)
		require.Error(t, err)
		assert.ErrorAs(t, err, &notConnected)

		// Run
		_, err = mon.Run(ctx, "test-cmd", nil)
		require.Error(t, err)
		assert.ErrorAs(t, err, &notConnected)

		// SubscribeEvents
		err = mon.SubscribeEvents(ctx, func(event qmp.Event) {})
		require.Error(t, err)
		assert.ErrorAs(t, err, &notConnected)
	})
}

func TestMonitorClose(t *testing.T) {
	t.Run("close on unconnected monitor returns nil", func(t *testing.T) {
		mon := NewMonitor("/tmp/test.sock", time.Second, nil)

		err := mon.Close()

		assert.NoError(t, err)
	})
}

func TestMonitorUnsubscribeEvents(t *testing.T) {
	t.Run("unsubscribe on unsubscribed monitor is safe", func(t *testing.T) {
		mon := NewMonitor("/tmp/test.sock", time.Second, nil)

		// Should not panic
		mon.UnsubscribeEvents()
		assert.Nil(t, mon.eventHandler)
	})
}

func TestMonitorIsConnected(t *testing.T) {
	t.Run("returns false for new monitor", func(t *testing.T) {
		mon := NewMonitor("/tmp/test.sock", time.Second, nil)

		assert.False(t, mon.IsConnected())
	})
}

func TestParseVMStatus(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected VMStatus
	}{
		{"running", "running", VMStatus("running")},
		{"paused", "paused", VMStatus("paused")},
		{"shutdown", "shutdown", VMStatus("shutdown")},
		{"prelaunch", "prelaunch", VMStatus("prelaunch")},
		{"io-error", "io-error", VMStatus("io-error")},
		{"internal-error", "internal-error", VMStatus("internal-error")},
		{"suspended", "suspended", VMStatus("suspended")},
		{"guest-panicked", "guest-panicked", VMStatus("guest-panicked")},
		{"unknown status", "some-random-status", VMStatus("unknown")},
		{"empty string", "", VMStatus("unknown")},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := parseVMStatus(tt.input)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestMonitorErrors(t *testing.T) {
	t.Run("ErrMonitorConnectionFailed error message", func(t *testing.T) {
		err := ErrMonitorConnectionFailed{
			SocketPath: "/tmp/test.sock",
			Cause:      assert.AnError,
		}
		assert.Contains(t, err.Error(), "/tmp/test.sock")
		assert.Contains(t, err.Error(), "failed to connect")
		assert.Equal(t, assert.AnError, err.Unwrap())
	})

	t.Run("ErrMonitorConnectionFailed without cause", func(t *testing.T) {
		err := ErrMonitorConnectionFailed{
			SocketPath: "/tmp/test.sock",
		}
		assert.Contains(t, err.Error(), "/tmp/test.sock")
		assert.Nil(t, err.Unwrap())
	})

	t.Run("ErrMonitorNotConnected error message", func(t *testing.T) {
		err := ErrMonitorNotConnected{}
		assert.Contains(t, err.Error(), "not connected")
	})

	t.Run("ErrMonitorAlreadyConnected error message", func(t *testing.T) {
		err := ErrMonitorAlreadyConnected{}
		assert.Contains(t, err.Error(), "already connected")
	})

	t.Run("ErrMonitorHandshakeFailed error message", func(t *testing.T) {
		err := ErrMonitorHandshakeFailed{Cause: assert.AnError}
		assert.Contains(t, err.Error(), "handshake failed")
		assert.Equal(t, assert.AnError, err.Unwrap())
	})

	t.Run("ErrMonitorHandshakeFailed without cause", func(t *testing.T) {
		err := ErrMonitorHandshakeFailed{}
		assert.Contains(t, err.Error(), "handshake failed")
		assert.Nil(t, err.Unwrap())
	})

	t.Run("ErrMonitorCommandFailed error message", func(t *testing.T) {
		err := ErrMonitorCommandFailed{
			Command: "query-status",
			Cause:   assert.AnError,
		}
		assert.Contains(t, err.Error(), "query-status")
		assert.Contains(t, err.Error(), "failed")
		assert.Equal(t, assert.AnError, err.Unwrap())
	})

	t.Run("ErrMonitorCommandFailed without cause", func(t *testing.T) {
		err := ErrMonitorCommandFailed{
			Command: "test-cmd",
		}
		assert.Contains(t, err.Error(), "test-cmd")
		assert.Nil(t, err.Unwrap())
	})

	t.Run("ErrMonitorTimeout error message", func(t *testing.T) {
		err := ErrMonitorTimeout{Operation: "connect"}
		assert.Contains(t, err.Error(), "connect")
		assert.Contains(t, err.Error(), "timed out")
	})

	t.Run("ErrMonitorSocketNotFound error message", func(t *testing.T) {
		err := ErrMonitorSocketNotFound{SocketPath: "/tmp/missing.sock"}
		assert.Contains(t, err.Error(), "/tmp/missing.sock")
		assert.Contains(t, err.Error(), "not found")
	})

	t.Run("ErrMonitorInvalidResponse error message", func(t *testing.T) {
		err := ErrMonitorInvalidResponse{
			Command: "query-block",
			Cause:   assert.AnError,
		}
		assert.Contains(t, err.Error(), "query-block")
		assert.Contains(t, err.Error(), "invalid")
		assert.Equal(t, assert.AnError, err.Unwrap())
	})

	t.Run("ErrMonitorInvalidResponse without cause", func(t *testing.T) {
		err := ErrMonitorInvalidResponse{
			Command: "test-cmd",
		}
		assert.Contains(t, err.Error(), "test-cmd")
		assert.Nil(t, err.Unwrap())
	})

	t.Run("ErrMonitorEventsNotSupported error message", func(t *testing.T) {
		err := ErrMonitorEventsNotSupported{}
		assert.Contains(t, err.Error(), "not supported")
	})

	t.Run("ErrMonitorDisconnected error message", func(t *testing.T) {
		err := ErrMonitorDisconnected{}
		assert.Contains(t, err.Error(), "closed")
	})
}

func TestGetSocketPath(t *testing.T) {
	t.Run("returns configured socket path", func(t *testing.T) {
		socketPath := "/var/run/qemu/vm1.sock"
		mon := NewMonitor(socketPath, time.Second, nil)

		assert.Equal(t, socketPath, mon.GetSocketPath())
	})
}

// qmpGreeting is the banner a QEMU QMP server sends on every new connection.
const qmpGreeting = `{"QMP":{"version":{"qemu":{"major":8,"minor":2,"micro":1},"package":""},"capabilities":["oob"]}}`

// qmpRequest is one command the fake QMP server received.
type qmpRequest struct {
	Execute   string                 `json:"execute"`
	Arguments map[string]interface{} `json:"arguments"`
	ID        json.RawMessage        `json:"id"`
}

// withID copies the id of the command into its reply, as QEMU does.
func (r qmpRequest) withID(reply string) string {
	if body, ok := strings.CutPrefix(reply, "{"); ok && len(r.ID) > 0 {
		return `{"id":` + string(r.ID) + `,` + body
	}
	return reply
}

// fakeQMP is an in-process QMP server on a temporary unix socket. It answers
// each command with the reply registered for it, or {"return":{}}.
type fakeQMP struct {
	path     string
	listener net.Listener
	// handshake is set only before serve starts (see withHandshake).
	handshake string

	mu       sync.Mutex
	replies  map[string]string
	requests []qmpRequest
	// onCommand, when set, runs before the server replies to a command.
	onCommand func(execute string)
}

// newFakeQMP starts a fake QMP server. The socket directory is kept short
// because unix socket paths are limited to 108 bytes.
func newFakeQMP(t *testing.T, replies map[string]string, opts ...fakeQMPOption) *fakeQMP {
	t.Helper()
	dir, err := os.MkdirTemp("", "qmp964")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(dir)) })

	path := filepath.Join(dir, "qmp.sock")
	listener, err := net.Listen("unix", path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	if replies == nil {
		replies = map[string]string{}
	}
	f := &fakeQMP{path: path, listener: listener, handshake: `{"return":{}}`, replies: replies}
	// Options are applied before the server goroutine starts, so the
	// fields they set are never written while it reads them.
	for _, opt := range opts {
		opt(f)
	}
	go f.serve()
	return f
}

// fakeQMPOption configures a fakeQMP before it starts serving.
type fakeQMPOption func(f *fakeQMP)

// withHandshake sets the reply the server sends to qmp_capabilities.
func withHandshake(reply string) fakeQMPOption {
	return func(f *fakeQMP) { f.handshake = reply }
}

// setOnCommand installs a hook that runs before the server replies to a
// command. It takes f.mu because the server may already be serving.
func (f *fakeQMP) setOnCommand(hook func(execute string)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.onCommand = hook
}

func (f *fakeQMP) serve() {
	for {
		conn, err := f.listener.Accept()
		if err != nil {
			return
		}
		go f.handle(conn)
	}
}

func (f *fakeQMP) handle(conn net.Conn) {
	defer conn.Close()
	if _, err := io.WriteString(conn, qmpGreeting+"\n"); err != nil {
		return
	}
	dec := json.NewDecoder(conn)
	for {
		var req qmpRequest
		if err := dec.Decode(&req); err != nil {
			return
		}
		reply := f.handshake
		if req.Execute != "qmp_capabilities" {
			f.mu.Lock()
			// Only the check of a new connection has an id; it is no command
			// of the test.
			if len(req.ID) == 0 {
				f.requests = append(f.requests, req)
			}
			r, ok := f.replies[req.Execute]
			onCommand := f.onCommand
			f.mu.Unlock()
			if onCommand != nil {
				onCommand(req.Execute)
			}
			reply = `{"return":{}}`
			if ok {
				reply = r
			}
		}
		if _, err := io.WriteString(conn, req.withID(reply)+"\n"); err != nil {
			return
		}
	}
}

// last returns the most recent non-handshake command the server received.
func (f *fakeQMP) last(t *testing.T) qmpRequest {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	require.NotEmpty(t, f.requests)
	return f.requests[len(f.requests)-1]
}

// connectFakeMonitor starts a fake QMP server and returns a connected Monitor.
func connectFakeMonitor(t *testing.T, replies map[string]string) (*Monitor, *fakeQMP) {
	t.Helper()
	srv := newFakeQMP(t, replies)
	m := NewMonitor(srv.path, 2*time.Second, logging.DefaultLogger())
	require.NoError(t, m.Connect(context.Background()))
	t.Cleanup(func() { require.NoError(t, m.Close()) })
	return m, srv
}

const qmpGenericError = `{"error":{"class":"GenericError","desc":"boom"}}`

func TestMonitor964_ConnectReportsVersionAndCapabilities(t *testing.T) {
	m, _ := connectFakeMonitor(t, nil)

	assert.True(t, m.IsConnected())
	v, err := m.Version()
	require.NoError(t, err)
	assert.Equal(t, "8.2.1", v.String())
	caps, err := m.Capabilities()
	require.NoError(t, err)
	assert.Equal(t, []string{"oob"}, caps)

	var already ErrMonitorAlreadyConnected
	assert.True(t, errors.As(m.Connect(context.Background()), &already))
}

func TestMonitor964_ConnectFailures(t *testing.T) {
	t.Run("handshake rejected", func(t *testing.T) {
		srv := newFakeQMP(t, nil, withHandshake(qmpGenericError))
		m := NewMonitor(srv.path, 2*time.Second, nil)

		var target ErrMonitorHandshakeFailed
		assert.True(t, errors.As(m.Connect(context.Background()), &target))
		assert.False(t, m.IsConnected())
	})

	t.Run("path is not a socket", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "plain-file")
		require.NoError(t, os.WriteFile(path, []byte("x"), 0o600))
		m := NewMonitor(path, time.Second, nil)

		var target ErrMonitorConnectionFailed
		assert.True(t, errors.As(m.Connect(context.Background()), &target))
	})
}

func TestMonitor964_StatusAndQueries(t *testing.T) {
	m, _ := connectFakeMonitor(t, map[string]string{
		"query-status":     `{"return":{"running":false,"singlestep":false,"status":"paused"}}`,
		"query-commands":   `{"return":[{"name":"stop"},{"name":"cont"}]}`,
		"query-block":      `{"return":[{"device":"drive0","locked":false,"removable":false}]}`,
		"query-blockstats": `{"return":[{"device":"drive0"}]}`,
	})
	ctx := context.Background()

	status, err := m.Status(ctx)
	require.NoError(t, err)
	assert.Equal(t, VMStatusPaused, status)

	cmds, err := m.QueryCommands(ctx)
	require.NoError(t, err)
	assert.Equal(t, []string{"stop", "cont"}, cmds)

	devs, err := m.BlockDevices(ctx)
	require.NoError(t, err)
	require.Len(t, devs, 1)
	assert.Equal(t, "drive0", devs[0].Device)

	stats, err := m.BlockStats(ctx)
	require.NoError(t, err)
	assert.Len(t, stats, 1)
}

func TestMonitor964_InvalidResponses(t *testing.T) {
	m, _ := connectFakeMonitor(t, map[string]string{
		"query-status":     `{"return":"not-an-object"}`,
		"query-commands":   `{"return":{}}`,
		"query-block":      `{"return":{}}`,
		"query-blockstats": `{"return":{}}`,
	})
	ctx := context.Background()

	calls := map[string]func() error{
		"query-status":     func() error { _, err := m.Status(ctx); return err },
		"query-commands":   func() error { _, err := m.QueryCommands(ctx); return err },
		"query-block":      func() error { _, err := m.BlockDevices(ctx); return err },
		"query-blockstats": func() error { _, err := m.BlockStats(ctx); return err },
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			var target ErrMonitorInvalidResponse
			require.True(t, errors.As(call(), &target))
			assert.Equal(t, name, target.Command)
		})
	}
}

func TestMonitor964_CommandsSendExpectedExecute(t *testing.T) {
	m, srv := connectFakeMonitor(t, nil)
	ctx := context.Background()

	tests := []struct {
		execute string
		call    func() error
		args    map[string]interface{}
	}{
		{"stop", func() error { return m.Pause(ctx) }, nil},
		{"cont", func() error { return m.Resume(ctx) }, nil},
		{"system_powerdown", func() error { return m.SystemPowerdown(ctx) }, nil},
		{"system_reset", func() error { return m.SystemReset(ctx) }, nil},
		{"blockdev-del", func() error { return m.BlockdevDel(ctx, "node0") }, map[string]interface{}{"node-name": "node0"}},
		{"device_del", func() error { return m.DeviceDel(ctx, "disk0") }, map[string]interface{}{"id": "disk0"}},
		{"device_add", func() error { return m.AddVirtioBlkDevice(ctx, "disk0", "node0", "rp1") },
			map[string]interface{}{"driver": "virtio-blk-pci", "drive": "node0", "id": "disk0", "bus": "rp1"}},
		{"block_resize", func() error { return m.BlockResize(ctx, "node0", "", 2048) },
			map[string]interface{}{"node-name": "node0", "size": float64(2048)}},
		{"block_resize", func() error { return m.BlockResize(ctx, "", "drive0", 4096) },
			map[string]interface{}{"device": "drive0", "size": float64(4096)}},
	}
	for _, tt := range tests {
		t.Run(tt.execute, func(t *testing.T) {
			require.NoError(t, tt.call())
			req := srv.last(t)
			assert.Equal(t, tt.execute, req.Execute)
			if tt.args != nil {
				assert.Equal(t, tt.args, req.Arguments)
			}
		})
	}

	t.Run("blockdev-add", func(t *testing.T) {
		require.NoError(t, m.BlockdevAddQcow2(ctx, "node0", "/images/a.qcow2"))
		req := srv.last(t)
		assert.Equal(t, "blockdev-add", req.Execute)
		assert.Equal(t, "qcow2", req.Arguments["driver"])
		assert.Equal(t, map[string]interface{}{"driver": "file", "filename": "/images/a.qcow2"}, req.Arguments["file"])
	})
}

func TestMonitor964_CommandErrorIsTyped(t *testing.T) {
	m, _ := connectFakeMonitor(t, map[string]string{
		"stop":         qmpGenericError,
		"query-status": qmpGenericError,
	})

	var target ErrMonitorCommandFailed
	require.True(t, errors.As(m.Pause(context.Background()), &target))
	assert.Equal(t, "stop", target.Command)

	status, err := m.Status(context.Background())
	assert.Equal(t, VMStatusUnknown, status)
	assert.True(t, errors.As(err, &target))
}

func TestMonitor964_SubscribeEventsDeliversEvents(t *testing.T) {
	m, _ := connectFakeMonitor(t, map[string]string{
		"x-emit": `{"event":"STOP","data":{},"timestamp":{"seconds":1,"microseconds":0}}` + "\n" + `{"return":{}}`,
	})

	var target ErrMonitorCommandFailed
	assert.True(t, errors.As(m.SubscribeEvents(context.Background(), nil), &target))

	got := make(chan qmp.Event, 1)
	require.NoError(t, m.SubscribeEvents(context.Background(), func(e qmp.Event) { got <- e }))

	_, err := m.Run(context.Background(), "x-emit", nil)
	require.NoError(t, err)

	select {
	case e := <-got:
		assert.Equal(t, "STOP", e.Event)
	case <-time.After(5 * time.Second):
		t.Fatal("event was not delivered to the handler")
	}

	m.UnsubscribeEvents()
	assert.Nil(t, m.eventCancel)
	assert.Nil(t, m.eventHandler)
}

func TestMonitor964_CloseStopsEventsAndDisconnects(t *testing.T) {
	srv := newFakeQMP(t, nil)
	m := NewMonitor(srv.path, 2*time.Second, nil)
	require.NoError(t, m.Connect(context.Background()))
	require.NoError(t, m.SubscribeEvents(context.Background(), func(qmp.Event) {}))

	require.NoError(t, m.Close())
	assert.False(t, m.IsConnected())
	assert.Nil(t, m.eventCancel)
	assert.Nil(t, m.monitor)

	var notConnected ErrMonitorNotConnected
	_, err := m.Run(context.Background(), "stop", nil)
	assert.True(t, errors.As(err, &notConnected))
}
