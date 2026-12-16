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

package ipxe

import (
	"context"
	"errors"
	"net"
	"strconv"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// otherLoopback is a second loopback address. Linux routes all of
// 127.0.0.0/8 to lo, so it binds without any host configuration. A bind
// on it at a server's port succeeds only when the server holds one
// address, not the unspecified one: that is how these tests tell a
// configured bind host from every interface.
const otherLoopback = "127.0.0.2"

// unassignedHost is a TEST-NET-1 address (RFC 5737) no host holds, so
// binding it fails with EADDRNOTAVAIL.
const unassignedHost = "192.0.2.1"

func TestServerConfig_ListenAddr(t *testing.T) {
	tests := []struct {
		name     string
		bindHost string
		want     string
	}{
		{name: "default is every interface", bindHost: DefaultBindHost, want: ":8080"},
		{name: "IPv4 host", bindHost: "192.0.2.1", want: "192.0.2.1:8080"},
		{name: "IPv6 host", bindHost: "fd00::1", want: "[fd00::1]:8080"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &ServerConfig{BindHost: tc.bindHost}
			assert.Equal(t, tc.want, cfg.listenAddr(8080))
		})
	}
}

func TestDefaultServerConfig_BindHost(t *testing.T) {
	assert.Equal(t, DefaultBindHost, DefaultServerConfig().BindHost)
}

func TestServerConfig_Validate_BindHost(t *testing.T) {
	tests := []struct {
		name     string
		bindHost string
		wantErr  bool
	}{
		{name: "empty", bindHost: "", wantErr: false},
		{name: "IPv4", bindHost: "192.0.2.1", wantErr: false},
		{name: "IPv6", bindHost: "fd00::1", wantErr: false},
		{name: "unspecified", bindHost: "0.0.0.0", wantErr: false},
		{name: "hostname", bindHost: "pxe.example.com", wantErr: true},
		{name: "truncated address", bindHost: "10.4.5", wantErr: true},
		{name: "host and port", bindHost: "192.0.2.1:8080", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultServerConfig()
			cfg.BindHost = tc.bindHost
			cfg.BootEntries = []BootEntry{{Name: "test", Description: "Test", Kernel: "http://example.com/kernel"}}

			err := cfg.Validate()
			if tc.wantErr {
				require.Error(t, err)
				assert.True(t, errors.Is(err, ErrInvalidBindHost), "got %v", err)
				return
			}
			assert.NoError(t, err)
		})
	}
}

func TestServerConfig_GetServerIP_BindHost(t *testing.T) {
	t.Run("a specific bind host is the server IP", func(t *testing.T) {
		cfg := &ServerConfig{BindHost: "192.0.2.1"}
		ip, err := cfg.GetServerIP()
		require.NoError(t, err)
		assert.Equal(t, "192.0.2.1", ip)
	})

	t.Run("an explicit DHCP server IP wins over the bind host", func(t *testing.T) {
		cfg := &ServerConfig{BindHost: "192.0.2.1", DHCPServerIP: "192.0.2.2"}
		ip, err := cfg.GetServerIP()
		require.NoError(t, err)
		assert.Equal(t, "192.0.2.2", ip)
	})

	t.Run("the unspecified address falls through to the interface", func(t *testing.T) {
		cfg := &ServerConfig{BindHost: "0.0.0.0", Interface: "no-such-iface0"}
		_, err := cfg.GetServerIP()
		assert.Error(t, err)
	})
}

// startHTTPServer starts an HTTP server on cfg through the production
// bind, on port 0 so the OS picks a port no one else holds, and returns
// once it is bound with the port it got, or with the Start error when the
// bind fails.
func startHTTPServer(t *testing.T, cfg *ServerConfig) (int, error) {
	t.Helper()
	cfg.HTTPPort = 0
	ctx, cancel := context.WithCancel(context.Background())
	server := NewHTTPServer(cfg, logging.DefaultLogger())
	port := make(chan int, 1)
	server.listen = func(network, address string) (net.Listener, error) {
		ln, err := net.Listen(network, address)
		if err == nil {
			port <- ln.Addr().(*net.TCPAddr).Port
		}
		return ln, err
	}
	bound := newBoundSignal()
	errCh := make(chan error, 1)
	go func() { errCh <- server.Start(ctx, bound) }()

	select {
	case <-bound:
	case err := <-errCh:
		cancel()
		return 0, err
	}
	t.Cleanup(func() {
		cancel()
		<-errCh
	})
	return <-port, nil
}

// startTFTPServer is startHTTPServer for the TFTP server, with the
// required firmware preloaded and downloads forbidden.
func startTFTPServer(t *testing.T, cfg *ServerConfig) (int, error) {
	t.Helper()
	cfg.TFTPPort = 0
	cfg.FirmwareDir = t.TempDir()
	cfg.FirmwareOffline = true
	server := NewTFTPServer(cfg, net.ParseIP("127.0.0.1"), logging.DefaultLogger())
	server.firmwareMu.Lock()
	server.firmware["ipxe.efi"] = []byte("test firmware")
	server.firmwareMu.Unlock()
	port := make(chan int, 1)
	server.listenPacket = func(network, address string) (net.PacketConn, error) {
		conn, err := net.ListenPacket(network, address)
		if err == nil {
			port <- conn.LocalAddr().(*net.UDPAddr).Port
		}
		return conn, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	bound := newBoundSignal()
	errCh := make(chan error, 1)
	go func() { errCh <- server.Start(ctx, bound) }()

	select {
	case <-bound:
	case err := <-errCh:
		cancel()
		return 0, err
	}
	t.Cleanup(func() {
		cancel()
		<-errCh
	})
	return <-port, nil
}

func TestHTTPServer_BindsBindHost(t *testing.T) {
	tests := []struct {
		name          string
		bindHost      string
		otherBindFree bool
	}{
		{name: "configured host only", bindHost: "127.0.0.1", otherBindFree: true},
		{name: "default holds every interface", bindHost: DefaultBindHost, otherBindFree: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultServerConfig()
			cfg.BindHost = tc.bindHost
			port, err := startHTTPServer(t, cfg)
			require.NoError(t, err)

			conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
			require.NoError(t, err, "the server answers on 127.0.0.1")
			require.NoError(t, conn.Close())

			other, err := net.Listen("tcp", net.JoinHostPort(otherLoopback, strconv.Itoa(port)))
			if tc.otherBindFree {
				require.NoError(t, err, "a server bound to %s must leave %s free", tc.bindHost, otherLoopback)
				require.NoError(t, other.Close())
				return
			}
			require.Error(t, err, "a server on every interface holds %s too", otherLoopback)
		})
	}
}

func TestHTTPServer_BindHostNotOnHost(t *testing.T) {
	cfg := DefaultServerConfig()
	cfg.BindHost = unassignedHost
	_, err := startHTTPServer(t, cfg)
	assert.Error(t, err, "binding an address the host does not hold must fail")
}

// TestHTTPServer_StartReleasesPortOnReturn pins the shutdown contract a
// restart depends on: once Start has returned after its context was
// cancelled, its listener is closed and the port free again. Cancelling
// straight after the bind signal is the race that left the listener open:
// Shutdown ran before Serve had tracked the listener, so only Serve's own
// deferred Close, still pending when Start returned, released the port.
// Each iteration hands Start a socket the test holds, so the check is on
// that very listener rather than on a re-bind another process could win.
func TestHTTPServer_StartReleasesPortOnReturn(t *testing.T) {
	for i := 0; i < 50; i++ {
		cfg := DefaultServerConfig()
		held := holdLoopback(t, cfg)
		ctx, cancel := context.WithCancel(context.Background())
		server := held.intoHTTP(NewHTTPServer(cfg, logging.DefaultLogger()))
		bound := newBoundSignal()
		errCh := make(chan error, 1)
		go func() { errCh <- server.Start(ctx, bound) }()

		select {
		case <-bound:
		case err := <-errCh:
			cancel()
			require.NoError(t, err, "iteration %d: Start failed before binding", i)
		}
		cancel()
		require.NoError(t, <-errCh, "iteration %d: Start must shut down cleanly", i)

		require.ErrorIs(t, held.tcp.Close(), net.ErrClosed,
			"iteration %d: the listener must be closed once Start has returned", i)
	}
}

// TestHTTPServer_StartBindConflict covers the error path: a port that is
// already held fails Start synchronously, before any bind signal.
func TestHTTPServer_StartBindConflict(t *testing.T) {
	held, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, held.Close()) })

	cfg := DefaultServerConfig()
	cfg.BindHost = "127.0.0.1"
	cfg.HTTPPort = held.Addr().(*net.TCPAddr).Port

	err = NewHTTPServer(cfg, logging.DefaultLogger()).Start(context.Background(), newBoundSignal())
	require.Error(t, err)
	require.Contains(t, err.Error(), "failed to bind")
}

func TestTFTPServer_BindsBindHost(t *testing.T) {
	tests := []struct {
		name          string
		bindHost      string
		otherBindFree bool
	}{
		{name: "configured host only", bindHost: "127.0.0.1", otherBindFree: true},
		{name: "default holds every interface", bindHost: DefaultBindHost, otherBindFree: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &ServerConfig{BindHost: tc.bindHost}
			port, err := startTFTPServer(t, cfg)
			require.NoError(t, err)

			other, err := net.ListenPacket("udp", net.JoinHostPort(otherLoopback, strconv.Itoa(port)))
			if tc.otherBindFree {
				require.NoError(t, err, "a server bound to %s must leave %s free", tc.bindHost, otherLoopback)
				require.NoError(t, other.Close())
				return
			}
			require.Error(t, err, "a server on every interface holds %s too", otherLoopback)
		})
	}
}

func TestTFTPServer_BindHostNotOnHost(t *testing.T) {
	cfg := &ServerConfig{BindHost: unassignedHost}
	_, err := startTFTPServer(t, cfg)
	assert.Error(t, err, "binding an address the host does not hold must fail")
}
