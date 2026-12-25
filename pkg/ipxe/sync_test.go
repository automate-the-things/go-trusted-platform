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
	"fmt"
	"net"
	"sync"
	"syscall"
	"testing"
	"time"
)

// ipxeDeadline bounds how long a test waits for a listener that must eventually
// bind. It is a liveness backstop, not a timing assumption: these tests advance
// on the bind signal itself, so a loaded machine only makes them slower, and the
// deadline is reached only when a listener has genuinely failed to come up.
const ipxeDeadline = 10 * time.Second

// newBoundSignal returns the channel to hand to a sub-server's Start as its
// bound argument. It must be buffered: signalBound sends without blocking and
// drops the signal if nobody is ready to receive, so an unbuffered channel would
// silently lose the very event the caller is waiting for.
func newBoundSignal() chan struct{} {
	return make(chan struct{}, 1)
}

// awaitBound blocks until a sub-server reports its listener bound.
//
// DHCPServer, HTTPServer and TFTPServer have all taken a `bound chan<- struct{}`
// since they were written, and each signals it at the exact point its listener
// is up. The tests passed nil and slept instead — "give server time to start",
// 50 to 500ms — which is what made them fail under load on PRs that touched
// nothing here (issue #260).
func awaitBound(t *testing.T, bound <-chan struct{}, what string) {
	t.Helper()

	select {
	case <-bound:
	case <-time.After(ipxeDeadline):
		t.Fatalf("%s did not bind within %s", what, ipxeDeadline)
	}
}

// startServer runs s.Start(ctx) in the background and returns the channel
// its result arrives on, for awaitReady and the test's own shutdown check.
func startServer(ctx context.Context, s *Server) <-chan error {
	returned := make(chan error, 1)
	go func() { returned <- s.Start(ctx) }()
	return returned
}

// awaitReady blocks until every listener of a composite Server has bound.
// Server.Ready() has always exposed this; the tests slept past it. A Start
// that returns first (a bind failure) fails the test at once with its
// error, instead of after the full deadline.
func awaitReady(t *testing.T, s *Server, returned <-chan error) {
	t.Helper()

	select {
	case <-s.Ready():
	case err := <-returned:
		t.Fatalf("PXE server returned before it was ready: %v", err)
	case <-time.After(ipxeDeadline):
		t.Fatalf("PXE server did not become ready within %s", ipxeDeadline)
	}
}

// loopbackSockets are a TCP listener and a UDP socket the test already
// holds on 127.0.0.1, handed to the servers through their listen seams.
//
// Tests used to start the servers on fixed wildcard ports, or on a port a
// helper picked and closed again, so any other listener on the host (a
// daemon, another package's test, a second copy of this one) made Start
// fail with "address already in use" (#3129). A socket the test binds
// itself, on an OS-chosen port, cannot be taken by anyone else.
type loopbackSockets struct {
	tcp net.Listener
	udp net.PacketConn
}

// holdLoopback binds 127.0.0.1:0 for TCP and UDP and points cfg at them:
// BindHost 127.0.0.1, HTTPPort and TFTPPort the bound ports. Sockets a
// server never took over are closed when the test ends.
func holdLoopback(t *testing.T, cfg *ServerConfig) *loopbackSockets {
	t.Helper()

	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("hold a loopback TCP socket: %v", err)
	}
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		_ = tcp.Close()
		t.Fatalf("hold a loopback UDP socket: %v", err)
	}
	t.Cleanup(func() {
		_ = tcp.Close()
		_ = udp.Close()
	})

	cfg.BindHost = "127.0.0.1"
	cfg.HTTPPort = tcp.Addr().(*net.TCPAddr).Port
	cfg.TFTPPort = udp.LocalAddr().(*net.UDPAddr).Port
	return &loopbackSockets{tcp: tcp, udp: udp}
}

// httpAddr and tftpAddr are the held sockets' host:port.
func (l *loopbackSockets) httpAddr() string { return l.tcp.Addr().String() }
func (l *loopbackSockets) tftpAddr() string { return l.udp.LocalAddr().String() }

// intoHTTP makes s listen on the held TCP socket.
func (l *loopbackSockets) intoHTTP(s *HTTPServer) *HTTPServer {
	s.listen = handOver(l.tcp, l.httpAddr())
	return s
}

// intoTFTP makes s listen on the held UDP socket.
func (l *loopbackSockets) intoTFTP(s *TFTPServer) *TFTPServer {
	s.listenPacket = handOver(l.udp, l.tftpAddr())
	return s
}

// into makes a composite Server's HTTP and TFTP servers listen on the
// held sockets.
func (l *loopbackSockets) into(s *Server) *Server {
	l.intoHTTP(s.httpServer)
	l.intoTFTP(s.tftpServer)
	return s
}

// handOver returns a listen seam that hands over sock once. The server must
// ask for the address the socket is bound to: a config that drifted from
// the held socket fails here rather than serving somewhere unexpected.
func handOver[S any](sock S, addr string) func(network, address string) (S, error) {
	var once sync.Once
	return func(network, address string) (S, error) {
		var zero S
		if address != addr {
			return zero, fmt.Errorf("listen %s %s: the test holds %s", network, address, addr)
		}
		handed := false
		once.Do(func() { handed = true })
		if !handed {
			return zero, fmt.Errorf("listen %s %s: the held socket was already handed over", network, address)
		}
		return sock, nil
	}
}

// refusingTCPPort returns a 127.0.0.1 TCP port the test holds bound but
// never listens on, so every connection to it is refused until the test
// ends: a dial target that cannot be answered by anyone else.
func refusingTCPPort(t *testing.T) int {
	t.Helper()

	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatalf("refusing port socket: %v", err)
	}
	t.Cleanup(func() { _ = syscall.Close(fd) })
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatalf("refusing port bind: %v", err)
	}
	sa, err := syscall.Getsockname(fd)
	if err != nil {
		t.Fatalf("refusing port getsockname: %v", err)
	}
	return sa.(*syscall.SockaddrInet4).Port
}
