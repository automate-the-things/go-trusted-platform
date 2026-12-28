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

// Package ipxetest gives tests an iPXE server whose sockets no other process
// or test can take: the kernel chooses each port at the moment the server
// binds it.
package ipxetest

import (
	"fmt"
	"net"
	"strconv"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/internal/ipxehook"
	"github.com/jeremyhahn/go-trusted-platform/pkg/ipxe"
)

const (
	loopbackHost = "127.0.0.1"
	anyPort      = loopbackHost + ":0"
)

// Listeners are the sockets the iPXE servers of one config opened.
type Listeners struct {
	httpAsked string
	tftpAsked string

	mu       sync.Mutex
	httpBind string
	http     net.Listener
}

// Attach makes every iPXE server built from cfg listen on 127.0.0.1, on ports
// the kernel chooses when the server binds. The ports in cfg stay what the
// server must ask for, so a server that ignores its config fails to start,
// but nothing binds them. Call it after the ports of cfg are set and before a
// server is built.
func Attach(t *testing.T, cfg *ipxe.ServerConfig) *Listeners {
	t.Helper()
	cfg.BindHost = loopbackHost
	l := &Listeners{
		httpAsked: net.JoinHostPort(loopbackHost, strconv.Itoa(cfg.HTTPPort)),
		tftpAsked: net.JoinHostPort(loopbackHost, strconv.Itoa(cfg.TFTPPort)),
		httpBind:  anyPort,
	}
	ipxehook.SetListeners(cfg, l.listenHTTP, l.listenTFTP)
	return l
}

func (l *Listeners) listenHTTP(network, address string) (net.Listener, error) {
	if address != l.httpAsked {
		return nil, fmt.Errorf("the HTTP server asked for %s, its config says %s", address, l.httpAsked)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	ln, err := net.Listen(network, l.httpBind)
	if err != nil {
		return nil, err
	}
	l.http = ln
	return ln, nil
}

func (l *Listeners) listenTFTP(network, address string) (net.PacketConn, error) {
	if address != l.tftpAsked {
		return nil, fmt.Errorf("the TFTP server asked for %s, its config says %s", address, l.tftpAsked)
	}
	return net.ListenPacket(network, anyPort)
}

// BindHTTPTo makes the next HTTP binds use addr, for a test that holds addr
// and needs the bind to fail. BindHTTPToAnyPort undoes it.
func (l *Listeners) BindHTTPTo(addr string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.httpBind = addr
}

// BindHTTPToAnyPort lets the kernel choose the port of the next HTTP binds.
func (l *Listeners) BindHTTPToAnyPort() { l.BindHTTPTo(anyPort) }

func (l *Listeners) lastHTTP(t *testing.T) net.Listener {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	require.NotNil(t, l.http, "no iPXE server has bound its HTTP listener")
	return l.http
}

// RequireHTTPServing requires the HTTP listener opened last to accept a
// connection.
func (l *Listeners) RequireHTTPServing(t *testing.T) {
	t.Helper()
	conn, err := net.Dial("tcp", l.lastHTTP(t).Addr().String())
	require.NoError(t, err, "the iPXE HTTP listener must accept connections")
	require.NoError(t, conn.Close())
}

// RequireHTTPClosed requires the server to have closed the HTTP listener it
// opened last. It asks that socket, not its port: by now another process may
// hold the port.
func (l *Listeners) RequireHTTPClosed(t *testing.T) {
	t.Helper()
	require.ErrorIs(t, l.lastHTTP(t).Close(), net.ErrClosed, "the iPXE HTTP listener is still open")
}
