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

package ipc

import (
	"slices"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/rib"
)

func requireLost(t *testing.T, owner *fakeRoutes, want rib.Producer) {
	t.Helper()
	select {
	case got := <-owner.lost:
		if got != want {
			t.Fatalf("lost %v, want %v", got, want)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("the end of the connection of %v was not reported", want)
	}
}

func requireNotLost(t *testing.T, owner *fakeRoutes, why string) {
	t.Helper()
	select {
	case got := <-owner.lost:
		t.Fatalf("%v is reported as lost: %s", got, why)
	case <-time.After(300 * time.Millisecond):
	}
}

// The end of the connection a producer registered on is the loss of the
// producer, reported once, however often it registered there.
func TestRouteSession_EndOfTheConnectionLosesTheProducer(t *testing.T) {
	requirePidfs(t)
	ctx := testContext(t)
	owner := newFakeRoutes()
	client := serveRoutes(t, owner, "routing")
	for range 2 {
		if err := client.RegisterRoutes(ctx); err != nil {
			t.Fatalf("RegisterRoutes: %v", err)
		}
	}
	requireNotLost(t, owner, "its connection is open")
	if err := client.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	requireLost(t, owner, rib.BGP)
	requireNotLost(t, owner, "the loss was reported before")
}

// A producer that registered on a newer connection is not lost with the
// older one.
func TestRouteSession_EndOfAnOlderConnectionLosesNothing(t *testing.T) {
	requirePidfs(t)
	ctx := testContext(t)
	owner := newFakeRoutes()
	older := serveRoutes(t, owner, "datapath")
	newer, err := Dial(older.path)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = newer.Close() })
	for _, client := range []*Client{older, newer} {
		if err := client.RegisterRoutes(ctx); err != nil {
			t.Fatalf("RegisterRoutes: %v", err)
		}
	}
	if err := older.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	requireNotLost(t, owner, "it registered on a newer connection")
	if err := newer.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	requireLost(t, owner, rib.Tunnels)
}

// A registration on a new connection can come before the end of the older one
// was handled. The route owner then hears of the loss first, and only once.
func TestRouteSession_LossComesBeforeTheNextRegistration(t *testing.T) {
	owner := newFakeRoutes()
	server := NewServer(&fakeNode{}, Policy{})
	server.SetServices(Services{Routes: func() (RouteOwner, error) { return owner, nil }})
	register := func(conn *boundConn) {
		t.Helper()
		ctx := peer.NewContext(testContext(t), &peer.Peer{AuthInfo: boundAuthInfo{conn: conn}})
		if _, err := server.registerProducer(ctx, owner, rib.BGP); err != nil {
			t.Fatalf("registerProducer: %v", err)
		}
	}
	older, newer := &boundConn{ended: make(chan struct{})}, &boundConn{ended: make(chan struct{})}
	// The older connection has ended, and nothing has waited for it yet.
	close(older.ended)
	server.routes.conns = map[rib.Producer]*boundConn{rib.BGP: older}
	owner.registered[rib.BGP] = true

	register(newer)
	want := []string{"lost bgp", "start bgp"}
	if !slices.Equal(owner.calls, want) {
		t.Fatalf("the route owner got %q, want %q", owner.calls, want)
	}
	// The wait for the older connection finds its loss reported.
	server.awaitProducerEnd(rib.BGP, older)
	if !slices.Equal(owner.calls, want) {
		t.Fatalf("the route owner got %q, want %q", owner.calls, want)
	}
	if server.routes.conns[rib.BGP] != newer {
		t.Fatal("the newer connection is not the producer's")
	}

	// One that is still open is replaced without a loss.
	last := &boundConn{ended: make(chan struct{})}
	register(last)
	if want = append(want, "start bgp"); !slices.Equal(owner.calls, want) {
		t.Fatalf("the route owner got %q, want %q", owner.calls, want)
	}
	close(newer.ended)
	close(last.ended)
}

// A connection whose producer never registered, or was refused, ends without
// a loss.
func TestRouteSession_EndWithoutARegistrationLosesNothing(t *testing.T) {
	requirePidfs(t)
	ctx := testContext(t)
	owner := newFakeRoutes()
	owner.err = rib.ErrNotStarted
	client := serveRoutes(t, owner, "datapath")
	if err := client.RegisterRoutes(ctx); err == nil {
		t.Fatal("RegisterRoutes succeeded, want the route owner's error")
	}
	if err := client.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	requireNotLost(t, owner, "it was never registered")
}

// A registration that arrives as its connection ends reaches no route owner:
// nothing would report its loss.
func TestRouteSession_EndedConnectionRegistersNothing(t *testing.T) {
	owner := newFakeRoutes()
	conn := &boundConn{ended: make(chan struct{})}
	close(conn.ended)
	server := NewServer(&fakeNode{}, Policy{})
	ctx := peer.NewContext(testContext(t), &peer.Peer{AuthInfo: boundAuthInfo{conn: conn}})
	_, err := server.registerProducer(ctx, owner, rib.Tunnels)
	requireCode(t, err, codes.Unavailable, "ended connection")
	_, err = server.registerProducer(testContext(t), owner, rib.Tunnels)
	requireCode(t, err, codes.PermissionDenied, "unbound connection")
	if len(owner.registered) != 0 {
		t.Fatalf("registered %v, want none", owner.registered)
	}
}
