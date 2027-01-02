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

//go:build nbd

package nbd

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"sync"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil"
)

// serveInBackground runs Serve on a loopback listener and returns its
// address and the channel Serve's result arrives on.
func serveInBackground(t *testing.T, ctx context.Context, server *Server) (string, <-chan error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	result := make(chan error, 1)
	go func() { result <- server.Serve(ctx, ln) }()
	return ln.Addr().String(), result
}

func TestServe_CloseEndsOpenSessions(t *testing.T) {
	bundle := testutil.GenerateTestTLSBundle(t)
	server := newTestServer(t, testConfig(t, bundle))
	addr, result := serveInBackground(t, t.Context(), server)

	c := attach(t, addr, bundle)
	c.request(cmdFlush, 0, 1, 0, 0, nil)
	if code := c.simpleReply(1); code != errNone {
		t.Fatalf("FLUSH error = %d", code)
	}

	if err := server.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := awaitResult(t, result); err != nil {
		t.Fatalf("Serve = %v, want nil on Close", err)
	}
	c.expectClosed()
	if err := server.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestServe_ContextCancelStopsTheServer(t *testing.T) {
	bundle := testutil.GenerateTestTLSBundle(t)
	server := newTestServer(t, testConfig(t, bundle))
	ctx, cancel := context.WithCancel(t.Context())
	addr, result := serveInBackground(t, ctx, server)

	c := dialClient(t, addr, clientFlagFixedNewstyle|clientFlagNoZeroes)
	cancel()
	if err := awaitResult(t, result); err != nil {
		t.Fatalf("Serve = %v, want nil on cancel", err)
	}
	c.expectClosed()
	if _, err := net.Dial("tcp", addr); err == nil {
		t.Fatal("the listener still accepts after shutdown")
	}
}

func TestServe_ListenerFailureIsReported(t *testing.T) {
	bundle := testutil.GenerateTestTLSBundle(t)
	server := newTestServer(t, testConfig(t, bundle))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	if err := ln.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	var failed ErrServeFailed
	if err := server.Serve(t.Context(), ln); !errors.As(err, &failed) || !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Serve = %v, want ErrServeFailed wrapping net.ErrClosed", err)
	}
}

func TestClose_WaitsForTheListenerAndTheAcceptLoop(t *testing.T) {
	bundle := testutil.GenerateTestTLSBundle(t)
	server := newTestServer(t, testConfig(t, bundle))
	ln := newGatedListener()
	result := make(chan error, 1)
	go func() { result <- server.Serve(t.Context(), ln) }()
	awaitSignal(t, ln.accepting, "Serve never reached its accept loop")

	closed := make(chan error, 1)
	go func() { closed <- server.Close() }()
	awaitSignal(t, ln.closing, "Close never closed the listener")
	awaitSignal(t, ln.acceptDone, "the accept loop never saw the listener close")
	select {
	case err := <-closed:
		t.Fatalf("Close returned (%v) while the listener was still closing", err)
	default:
	}

	close(ln.release)
	if err := awaitResult(t, closed); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := awaitResult(t, result); err != nil {
		t.Fatalf("Serve = %v, want nil on Close", err)
	}
}

func TestServe_AfterCloseClosesTheListenerWithoutAccepting(t *testing.T) {
	bundle := testutil.GenerateTestTLSBundle(t)
	server := newTestServer(t, testConfig(t, bundle))
	if err := server.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	ln := newGatedListener()
	close(ln.release)

	if err := server.Serve(t.Context(), ln); err != nil {
		t.Fatalf("Serve after Close = %v, want nil", err)
	}
	select {
	case <-ln.closing:
	default:
		t.Fatal("Serve after Close left the listener open")
	}
	select {
	case <-ln.accepting:
		t.Fatal("Serve after Close accepted connections")
	default:
	}
}

// gatedListener is an in-memory net.Listener whose Close blocks until
// release is closed, so a test can hold the listener mid-close and see
// what its owner does meanwhile.
type gatedListener struct {
	accepting  chan struct{} // closed when Accept is first entered
	acceptDone chan struct{} // closed when Accept returns
	closing    chan struct{} // closed when Close is entered
	release    chan struct{} // Close returns once this is closed
	acceptOnce sync.Once
	closeOnce  sync.Once
}

func newGatedListener() *gatedListener {
	return &gatedListener{
		accepting:  make(chan struct{}),
		acceptDone: make(chan struct{}),
		closing:    make(chan struct{}),
		release:    make(chan struct{}),
	}
}

func (l *gatedListener) Accept() (net.Conn, error) {
	l.acceptOnce.Do(func() { close(l.accepting) })
	<-l.closing
	close(l.acceptDone)
	return nil, net.ErrClosed
}

func (l *gatedListener) Close() error {
	l.closeOnce.Do(func() { close(l.closing) })
	<-l.release
	return nil
}

func (l *gatedListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}
}

func awaitSignal(t *testing.T, signal <-chan struct{}, failure string) {
	t.Helper()
	select {
	case <-signal:
	case <-untilDeadline(t):
		t.Fatal(failure)
	}
}

func TestNewServer_RejectsInvalidConfig(t *testing.T) {
	bundle := testutil.GenerateTestTLSBundle(t)
	cfg := testConfig(t, bundle)
	cfg.Anchor = nil

	var invalid ErrInvalidConfig
	if _, err := NewServer(cfg); !errors.As(err, &invalid) || invalid.Field != "Anchor" {
		t.Fatalf("NewServer = %v, want ErrInvalidConfig for Anchor", err)
	}
}

func TestNewServer_AppliesDefaultsAndFoldsIdentities(t *testing.T) {
	bundle := testutil.GenerateTestTLSBundle(t)
	cfg := testConfig(t, bundle)
	cfg.Identities = []string{"Node-01"}
	cfg.Logger = nil

	server := newTestServer(t, cfg)
	if server.handshakeTimeout != DefaultHandshakeTimeout {
		t.Fatalf("handshake timeout = %v", server.handshakeTimeout)
	}
	if server.logger == nil {
		t.Fatal("no default logger")
	}
	if _, ok := server.identities["node-01"]; !ok {
		t.Fatalf("identities = %v, want the lowercased hostname", server.identities)
	}
	if !server.tlsConfig.SessionTicketsDisabled {
		t.Fatal("a listener that checks client certificates issues session tickets")
	}
}

// The two nodes of the ServePlain tests, told apart by the loopback address
// each one dials from.
const (
	plainNodeA = "node-a"
	plainNodeB = "node-b"
	addrNodeA  = "127.0.0.2"
	addrNodeB  = "127.0.0.3"
)

var errNoAssociation = errors.New("no association for the address")

// peersByAddress is a PeerIdentity over a fixed table.
func peersByAddress(nodes map[string]string) PeerIdentity {
	return func(_ context.Context, conn net.Conn) (string, error) {
		host, _, err := net.SplitHostPort(conn.RemoteAddr().String())
		if err != nil {
			return "", err
		}
		name, ok := nodes[host]
		if !ok {
			return "", errNoAssociation
		}
		return name, nil
	}
}

func plainConfig(t *testing.T) Config {
	t.Helper()
	cfg := testConfig(t, testutil.GenerateTestTLSBundle(t))
	cfg.Identities = []string{plainNodeA, plainNodeB}
	return cfg
}

// servePlainInBackground is serveInBackground for ServePlain.
func servePlainInBackground(t *testing.T, server *Server, peers PeerIdentity) (string, <-chan error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	result := make(chan error, 1)
	go func() { result <- server.ServePlain(t.Context(), ln, peers) }()
	return ln.Addr().String(), result
}

// dialFrom connects to addr from the loopback address source and reads
// nothing.
func dialFrom(t *testing.T, source, addr string) *testClient {
	t.Helper()
	dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(source)}}
	conn, err := dialer.DialContext(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatalf("dial from %s: %v", source, err)
	}
	t.Cleanup(func() {
		if err := conn.Close(); err != nil && !isClosedError(err) {
			t.Logf("client close: %v", err)
		}
	})
	return &testClient{t: t, conn: conn}
}

// openFrom is dialFrom, then the greeting and the client flags.
func openFrom(t *testing.T, source, addr string) *testClient {
	t.Helper()
	c := dialFrom(t, source, addr)
	c.readFull(18)
	c.write(binary.BigEndian.AppendUint32(nil, clientFlagFixedNewstyle|clientFlagNoZeroes))
	return c
}

func TestServePlain_IdentityFromThePeer(t *testing.T) {
	cfg := plainConfig(t)
	server := newTestServer(t, cfg)
	// The hostname a transport reports is compared without regard to case.
	addr, result := servePlainInBackground(t, server, peersByAddress(map[string]string{
		addrNodeA: "Node-A",
		addrNodeB: plainNodeB,
	}))

	for source, node := range map[string]string{addrNodeA: plainNodeA, addrNodeB: plainNodeB} {
		c := openFrom(t, source, addr)
		c.sendOption(optStartTLS, nil)
		if reply := c.readReply(); reply.replyType != repErrUnsup {
			t.Fatalf("%s: STARTTLS reply type = %#x, want UNSUP", node, reply.replyType)
		}
		// The default export is the peer's own.
		replies := c.describe(optGo, "", infoName)
		if len(replies) != 3 || replies[2].replyType != repAck {
			t.Fatalf("%s: GO replies = %+v, want INFO export, name and ACK", node, replies)
		}
		if name := string(replies[1].data[2:]); name != node {
			t.Fatalf("export = %q, want %q", name, node)
		}
		c.request(cmdWrite, 0, 1, 0, uint32(len(node)), []byte(node))
		if code := c.simpleReply(1); code != errNone {
			t.Fatalf("%s: WRITE error = %d", node, code)
		}

		path, err := cfg.Volumes.Attach(node)
		if err != nil {
			t.Fatalf("Attach(%s): %v", node, err)
		}
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read volume: %v", err)
		}
		if got := string(content[:len(node)]); got != node {
			t.Fatalf("volume of %s starts with %q", node, got)
		}
	}

	if err := server.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := awaitResult(t, result); err != nil {
		t.Fatalf("ServePlain = %v, want nil on Close", err)
	}
}

func TestServePlain_UnknownPeerRefused(t *testing.T) {
	const addrNoName, addrNotEnrolled, addrNoPeer = "127.0.0.4", "127.0.0.5", "127.0.0.6"
	server := newTestServer(t, plainConfig(t))
	addr, _ := servePlainInBackground(t, server, peersByAddress(map[string]string{
		addrNodeA:       plainNodeA,
		addrNoName:      "",
		addrNotEnrolled: "node-c",
	}))

	// Each is closed without one byte, the greeting included.
	for _, source := range []string{addrNoPeer, addrNoName, addrNotEnrolled} {
		dialFrom(t, source, addr).expectClosed()
	}
	// The refusals leave the server serving the enrolled node.
	openFrom(t, addrNodeA, addr)
	if err := server.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestServePlain_AnotherNodesExportRefused(t *testing.T) {
	cfg := plainConfig(t)
	server := newTestServer(t, cfg)
	addr, _ := servePlainInBackground(t, server, peersByAddress(map[string]string{addrNodeA: plainNodeA}))

	// node-b is enrolled and node-c is not: the peer cannot tell which.
	names := []string{plainNodeB, "node-c"}
	for _, option := range []uint32{optGo, optInfo} {
		for _, name := range names {
			c := openFrom(t, addrNodeA, addr)
			replies := c.describe(option, name)
			if len(replies) != 1 || replies[0].replyType != repErrPolicy || len(replies[0].data) != 0 {
				t.Fatalf("option %d for %q: replies = %+v, want one bare POLICY error", option, name, replies)
			}
		}
	}
	for _, name := range names {
		c := openFrom(t, addrNodeA, addr)
		c.sendOption(optExportName, []byte(name))
		c.expectClosed()
	}
	for _, name := range names {
		if _, err := cfg.Volumes.Attach(name); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("the volume of %q was touched: %v", name, err)
		}
	}
	if err := server.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestServePlain_WithoutPeerIdentityIsAnError(t *testing.T) {
	server := newTestServer(t, plainConfig(t))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	var invalid ErrInvalidConfig
	if err := server.ServePlain(t.Context(), ln, nil); !errors.As(err, &invalid) || invalid.Field != "PeerIdentity" {
		t.Fatalf("ServePlain = %v, want ErrInvalidConfig for PeerIdentity", err)
	}
	if err := ln.Close(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("second listener close = %v, want net.ErrClosed: ServePlain left it open", err)
	}
}

// A plain listener on the same server changes nothing for the TLS one, also
// for a peer the plain one would name.
func TestServe_TLSUnchanged(t *testing.T) {
	bundle := testutil.GenerateTestTLSBundle(t)
	server := newTestServer(t, testConfig(t, bundle))
	peers := peersByAddress(map[string]string{"127.0.0.1": testIdentity})
	plainAddr, plainResult := servePlainInBackground(t, server, peers)
	openFrom(t, "127.0.0.1", plainAddr)
	addr, result := serveInBackground(t, t.Context(), server)

	c := openFrom(t, "127.0.0.1", addr)
	if replies := c.describe(optGo, ""); replies[0].replyType != repErrTLSReqd {
		t.Fatalf("GO before STARTTLS reply type = %#x, want TLS_REQD", replies[0].replyType)
	}
	c = openFrom(t, "127.0.0.1", addr)
	c.sendOption(optExportName, nil)
	c.expectClosed()

	c = attach(t, addr, bundle)
	c.request(cmdFlush, 0, 1, 0, 0, nil)
	if code := c.simpleReply(1); code != errNone {
		t.Fatalf("FLUSH error = %d", code)
	}

	if err := server.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	for _, ended := range []<-chan error{result, plainResult} {
		if err := awaitResult(t, ended); err != nil {
			t.Fatalf("serve = %v, want nil on Close", err)
		}
	}
}
