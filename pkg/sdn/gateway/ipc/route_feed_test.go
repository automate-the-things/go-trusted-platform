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
	"context"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"

	ipcv1 "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/ipc/gen"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/rib"
)

// readFeed collects a feed until it ends.
func readFeed(ctx context.Context, c *Client) (events []rib.FeedEvent, err error) {
	err = c.WatchInstalled(ctx, func(event rib.FeedEvent) error {
		events = append(events, event)
		return nil
	})
	return events, err
}

// feedOf serves a registered producer whose feed is events and then end.
func feedOf(t *testing.T, ctx context.Context, end error, events ...rib.FeedEvent) *Client {
	t.Helper()
	owner := newFakeRoutes()
	owner.feed, owner.feedErr = events, end
	client := serveRoutes(t, owner, "routing")
	if err := client.RegisterRoutes(ctx); err != nil {
		t.Fatalf("RegisterRoutes: %v", err)
	}
	return client
}

// TestRouteFeed_CarriesEveryEvent proves each kind of message arrives whole,
// numbered, and that the caller learns why rib ended the feed.
func TestRouteFeed_CarriesEveryEvent(t *testing.T) {
	requirePidfs(t)
	ctx := testContext(t)
	want := []rib.FeedEvent{
		{Sequence: 1, Route: &rib.RouteStatus{
			Producer: rib.BGP, Installed: true, Stale: true,
			Route: rib.Route{
				Table: rib.MainTable, Prefix: netip.MustParsePrefix("2001:db8::/32"), Internal: true,
				NextHops: []rib.NextHop{{Gateway: netip.MustParseAddr("fe80::1"), Interface: "eth0"}},
			},
		}},
		{Sequence: 2, SnapshotEnd: true},
		{Sequence: 3, Route: &rib.RouteStatus{
			Producer: rib.BGP, Reason: "the kernel no longer has the route",
			Route: rib.Route{
				Table: rib.MainTable, Prefix: netip.MustParsePrefix("192.0.2.0/24"),
				NextHops: []rib.NextHop{{Interface: "eth0"}},
			},
		}},
		{Sequence: 4, Removed: &rib.RouteKey{Table: rib.MainTable, Prefix: netip.MustParsePrefix("192.0.2.0/24")}},
	}
	for name, tc := range map[string]struct {
		end  error
		code codes.Code
	}{
		"behind":      {&rib.ErrFeedBehind{Producer: rib.BGP, Bound: 2}, codes.ResourceExhausted},
		"session end": {&rib.ErrNotRegistered{Producer: rib.BGP}, codes.FailedPrecondition},
		"rib stops":   {rib.ErrNotStarted, codes.Unavailable},
	} {
		got, err := readFeed(ctx, feedOf(t, ctx, tc.end, want...))
		requireCode(t, err, tc.code, name)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: feed = %+v, want %+v", name, got, want)
		}
	}
}

// TestRouteFeed_EndsOnAnyDoubt proves the caller never takes a feed with a
// gap or an unreadable message for a whole one.
func TestRouteFeed_EndsOnAnyDoubt(t *testing.T) {
	requirePidfs(t)
	ctx := testContext(t)

	got, err := readFeed(ctx, feedOf(t, ctx, nil, rib.FeedEvent{Sequence: 1, SnapshotEnd: true}, rib.FeedEvent{Sequence: 3, SnapshotEnd: true}))
	var gap *ErrFeedGap
	if !errors.As(err, &gap) || *gap != (ErrFeedGap{Want: 2, Got: 3}) || len(got) != 1 {
		t.Fatalf("a gap: %d messages, err = %v, want *ErrFeedGap after one", len(got), err)
	}

	// rib sends no message it cannot express.
	bad := &rib.RouteKey{Table: -1, Prefix: netip.MustParsePrefix("192.0.2.0/24")}
	_, err = readFeed(ctx, feedOf(t, ctx, nil, rib.FeedEvent{Sequence: 1, Removed: bad}))
	requireCode(t, err, codes.InvalidArgument, "a removed route with a bad table")
	badRoute := &rib.RouteStatus{Route: rib.Route{Table: -1, Prefix: bad.Prefix}}
	_, err = readFeed(ctx, feedOf(t, ctx, nil, rib.FeedEvent{Sequence: 1, Route: badRoute}))
	requireCode(t, err, codes.InvalidArgument, "a route with a bad table")
	_, err = readFeed(ctx, feedOf(t, ctx, nil, rib.FeedEvent{Sequence: 1}))
	requireCode(t, err, codes.Internal, "a message without an event")

	for name, w := range map[string]*ipcv1.WatchInstalledResponse{
		"no event":               {Sequence: 1},
		"a route without prefix": {Sequence: 1, Event: &ipcv1.WatchInstalledResponse_Route{Route: &ipcv1.RouteState{}}},
		"a key without prefix":   {Sequence: 1, Event: &ipcv1.WatchInstalledResponse_Removed{Removed: &ipcv1.RouteKey{}}},
	} {
		var document *ErrDocument
		if _, err := feedEventFromWire(w); !errors.As(err, &document) {
			t.Fatalf("%s: err = %v, want *ErrDocument", name, err)
		}
	}
}

// TestRouteFeed_StopDoesNotWaitForIt proves the server stops under an open
// feed, whether its producer waits for a message or reads none.
func TestRouteFeed_StopDoesNotWaitForIt(t *testing.T) {
	requirePidfs(t)
	// More than any flow control window, so the server blocks in Send.
	flood := make([]rib.FeedEvent, 4000)
	reason := strings.Repeat("x", 8<<10)
	for i := range flood {
		flood[i] = rib.FeedEvent{Sequence: uint64(i) + 1, Route: &rib.RouteStatus{
			Producer: rib.BGP, Reason: reason,
			Route: rib.Route{Table: rib.MainTable, Prefix: netip.MustParsePrefix("192.0.2.0/24")},
		}}
	}
	for name, tc := range map[string]struct {
		events []rib.FeedEvent
		reads  bool
	}{
		"idle":    {[]rib.FeedEvent{{Sequence: 1, SnapshotEnd: true}}, true},
		"blocked": {flood, false},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := testContext(t)
			owner := newFakeRoutes()
			owner.feed = tc.events
			server, client := routeServer(t, owner, "routing")
			if err := client.RegisterRoutes(ctx); err != nil {
				t.Fatalf("RegisterRoutes: %v", err)
			}
			opened, stopped := make(chan struct{}), make(chan struct{})
			release, ended := make(chan struct{}), make(chan error, 1)
			go func() {
				var once sync.Once
				ended <- client.WatchInstalled(ctx, func(rib.FeedEvent) error {
					once.Do(func() { close(opened) })
					if !tc.reads {
						<-release
					}
					return nil
				})
			}()
			<-opened
			go func() { server.Stop(); close(stopped) }()
			select {
			case <-stopped:
			case <-time.After(5 * feedStopWait):
				t.Error("the server waits for the feed")
			}
			close(release)
			requireCode(t, <-ended, codes.Unavailable, "the feed of a server that stopped")
		})
	}
}

// TestRouteFeed_TheCallerEndsIt proves the feed ends on both sides when the
// caller has enough, and stays open until then.
func TestRouteFeed_TheCallerEndsIt(t *testing.T) {
	requirePidfs(t)
	ctx := testContext(t)
	client := feedOf(t, ctx, nil, rib.FeedEvent{Sequence: 1, SnapshotEnd: true})
	enough := errors.New("enough")
	if err := client.WatchInstalled(ctx, func(rib.FeedEvent) error { return enough }); !errors.Is(err, enough) {
		t.Fatalf("WatchInstalled = %v, want the caller's error", err)
	}
	watching, cancel := context.WithCancel(ctx)
	defer cancel()
	err := client.WatchInstalled(watching, func(rib.FeedEvent) error { cancel(); return nil })
	requireCode(t, err, codes.Canceled, "a feed whose context ended")

	// The producer comes from the connection: one that has not registered
	// gets no message.
	events, err := readFeed(ctx, serveRoutes(t, newFakeRoutes(), "datapath"))
	requireCode(t, err, codes.FailedPrecondition, "a feed before Register")
	if len(events) != 0 {
		t.Fatalf("a refused feed gave %+v", events)
	}
}
