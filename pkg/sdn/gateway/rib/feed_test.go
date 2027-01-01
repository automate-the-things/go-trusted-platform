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

package rib

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
)

// feedWithin bounds the wait for one message of a feed.
const feedWithin = 10 * time.Second

// testFeed reads one feed, which hands over a message only when it is asked.
type testFeed struct {
	t      *testing.T
	events chan FeedEvent
	ended  chan error
	next   uint64
}

func watchFeed(t *testing.T, r *RIB, p Producer) *testFeed {
	t.Helper()
	f := &testFeed{t: t, events: make(chan FeedEvent), ended: make(chan error, 1)}
	go func() {
		f.ended <- r.WatchInstalled(t.Context(), p, func(e FeedEvent) error {
			select {
			case f.events <- e:
				return nil
			case <-t.Context().Done():
				return t.Context().Err()
			}
		})
	}()
	return f
}

// read returns the next message and checks its number.
func (f *testFeed) read() FeedEvent {
	f.t.Helper()
	select {
	case e := <-f.events:
		f.next++
		require.Equal(f.t, f.next, e.Sequence, "the messages have a gap")
		return e
	case err := <-f.ended:
		require.FailNow(f.t, "the feed ended", "%v", err)
	case <-time.After(feedWithin):
		require.FailNow(f.t, "no message of the feed")
	}
	return FeedEvent{}
}

// route returns the next message, which is about a route rib holds.
func (f *testFeed) route() RouteStatus {
	f.t.Helper()
	e := f.read()
	require.NotNil(f.t, e.Route, "got %+v", e)
	assert.Nil(f.t, e.Removed)
	assert.False(f.t, e.SnapshotEnd)
	return *e.Route
}

func (f *testFeed) snapshotEnd() {
	f.t.Helper()
	require.Equal(f.t, FeedEvent{Sequence: f.next + 1, SnapshotEnd: true}, f.read())
}

func (f *testFeed) end() error {
	f.t.Helper()
	select {
	case err := <-f.ended:
		return err
	case e := <-f.events:
		require.FailNow(f.t, "the feed goes on", "%+v", e)
	case <-time.After(feedWithin):
		require.FailNow(f.t, "the feed did not end")
	}
	return nil
}

func TestFeed_SnapshotThenContiguousDeltas(t *testing.T) {
	const adopted, other = "10.2.0.0/16", "10.3.0.0/16"
	nl := &fakeNetlink{routes: []netlink.Route{inKernel(adopted, "192.0.2.9", protocolBGP, 20)}}
	r := started(t, nl, Tunnels, BGP)
	t.Cleanup(r.Close)
	_, err := r.AddRoutes(BGP, []Route{via(dest, "192.0.2.1", false)}, nil)
	require.NoError(t, err)
	_, err = r.AddRoutes(Tunnels, []Route{via(other, "192.0.2.3", false)}, nil)
	require.NoError(t, err)

	// The snapshot: this producer's routes, the adopted one included.
	feed := watchFeed(t, r, BGP)
	st := feed.route()
	assert.Equal(t, RouteStatus{Producer: BGP, Route: via(dest, "192.0.2.1", false), Installed: true}, st)
	st = feed.route()
	assert.Equal(t, adopted, st.Route.Prefix.String())
	assert.True(t, st.Installed && st.Stale, "%+v", st)
	feed.snapshotEnd()

	// Another producer's route takes the place, and gives it back.
	_, err = r.AddRoutes(Tunnels, []Route{via(dest, "192.0.2.3", false)}, nil)
	require.NoError(t, err)
	st = feed.route()
	assert.False(t, st.Installed)
	assert.Contains(t, st.Reason, "lower distance")
	require.NoError(t, r.WithdrawRoutes(Tunnels, []RouteKey{destKey()}, nil))
	st = feed.route()
	assert.True(t, st.Installed)
	assert.Empty(t, st.Reason)

	// A request that changes nothing gives no message; the next one is about
	// the new next hop.
	_, err = r.AddRoutes(BGP, []Route{via(dest, "192.0.2.1", false)}, nil)
	require.NoError(t, err)
	_, err = r.AddRoutes(BGP, []Route{via(dest, "192.0.2.2", false)}, nil)
	require.NoError(t, err)
	assert.Equal(t, via(dest, "192.0.2.2", false), feed.route().Route)

	// A failed write: its interface does not exist.
	missing := via(dest, "192.0.2.2", false)
	missing.NextHops[0].Interface = "eth9"
	_, err = r.AddRoutes(BGP, []Route{missing}, nil)
	require.NoError(t, err)
	st = feed.route()
	assert.False(t, st.Installed)
	assert.Contains(t, st.Reason, "eth9")

	// The producer's own withdrawal, and the end of its sync.
	require.NoError(t, r.WithdrawRoutes(BGP, []RouteKey{destKey()}, nil))
	key := destKey()
	assert.Equal(t, FeedEvent{Sequence: feed.next + 1, Removed: &key}, feed.read())
	require.NoError(t, r.EndOfSync(BGP))
	e := feed.read()
	require.NotNil(t, e.Removed)
	assert.Equal(t, adopted, e.Removed.Prefix.String())
}

func TestFeed_BeforeRegisterRefused(t *testing.T) {
	r, err := newRIB(configOf(BGP), &fakeNetlink{}, &fakeClock{})
	require.NoError(t, err)
	refuse := func(p Producer) error {
		return r.WatchInstalled(t.Context(), p, func(e FeedEvent) error {
			assert.Fail(t, "a refused feed sent a message", "%+v", e)
			return nil
		})
	}
	require.ErrorIs(t, refuse(BGP), ErrNotStarted)

	require.NoError(t, r.Start())
	t.Cleanup(r.Close)
	var unregistered *ErrNotRegistered
	require.ErrorAs(t, refuse(BGP), &unregistered)
	assert.Equal(t, BGP, unregistered.Producer)
	var unknown *ErrUnknownProducer
	require.ErrorAs(t, refuse(Tunnels), &unknown)
	assert.Empty(t, r.feeds)

	require.NoError(t, r.Register(BGP))
	watchFeed(t, r, BGP).snapshotEnd()
}

func TestFeed_QueueBoundEndsStream(t *testing.T) {
	r := started(t, &fakeNetlink{}, Tunnels, BGP)
	t.Cleanup(r.Close)
	r.feedBound = 2
	routes := []Route{
		via("10.1.0.0/16", "192.0.2.1", false), via("10.2.0.0/16", "192.0.2.1", false), via("10.3.0.0/16", "192.0.2.1", false),
	}
	// A snapshot larger than the bound is sent whole.
	_, err := r.AddRoutes(BGP, routes, nil)
	require.NoError(t, err)
	slow, other := watchFeed(t, r, BGP), watchFeed(t, r, Tunnels)
	for range routes {
		slow.route()
	}
	slow.snapshotEnd()
	other.snapshotEnd()

	// The bound holds what is queued.
	f, err := r.openFeed(BGP)
	require.NoError(t, err)
	require.NoError(t, r.WithdrawRoutes(BGP, []RouteKey{{MainTable, routes[0].Prefix}, {MainTable, routes[1].Prefix}}, nil))
	require.NoError(t, f.ended)
	require.Len(t, f.changes, 2)
	require.NoError(t, r.WithdrawRoutes(BGP, []RouteKey{{MainTable, routes[2].Prefix}}, nil))
	_, err = r.nextEvent(t.Context(), f)
	var behind *ErrFeedBehind
	require.ErrorAs(t, err, &behind)
	assert.Equal(t, ErrFeedBehind{Producer: BGP, Bound: 2}, *behind)

	// The producer opens the feed again, and no other feed ended with it.
	watchFeed(t, r, BGP).snapshotEnd()
	_, err = r.AddRoutes(Tunnels, routes[:1], nil)
	require.NoError(t, err)
	assert.True(t, other.route().Installed)
}

func TestFeed_EndsWithItsSession(t *testing.T) {
	for name, tc := range map[string]struct {
		end  func(*RIB) error
		want error
	}{
		"lost":    {func(r *RIB) error { return r.Lost(BGP) }, &ErrNotRegistered{Producer: BGP}},
		"stopped": {func(r *RIB) error { return r.Stopped(BGP) }, &ErrNotRegistered{Producer: BGP}},
		"closed":  {func(r *RIB) error { r.Close(); return nil }, ErrNotStarted},
	} {
		t.Run(name, func(t *testing.T) {
			r := started(t, &fakeNetlink{}, BGP)
			t.Cleanup(r.Close)
			feed := watchFeed(t, r, BGP)
			feed.snapshotEnd()
			require.NoError(t, tc.end(r))
			assert.Equal(t, tc.want, feed.end())
		})
	}

	r := started(t, &fakeNetlink{}, BGP)
	t.Cleanup(r.Close)
	refused := errors.New("the stream is broken")
	require.ErrorIs(t, r.WatchInstalled(t.Context(), BGP, func(FeedEvent) error { return refused }), refused)
	ctx, cancel := context.WithCancel(t.Context())
	require.ErrorIs(t, r.WatchInstalled(ctx, BGP, func(FeedEvent) error { cancel(); return nil }), context.Canceled)
	assert.Empty(t, r.feeds, "a feed that ended is still filled")
}

// TestFeed_LinkDeletedNamesItsRoutes: the only message of the kernel is about
// the link.
func TestFeed_LinkDeletedNamesItsRoutes(t *testing.T) {
	const other = "10.2.0.0/16"
	nl := &fakeNetlink{links: []string{"wg0", "eth0"}}
	clk := &fakeClock{}
	r, err := newRIB(configOf(Tunnels, BGP), nl, clk)
	require.NoError(t, err)
	require.NoError(t, r.Start())
	t.Cleanup(r.Close)
	require.NoError(t, r.Register(Tunnels))
	require.NoError(t, r.Register(BGP))
	require.NoError(t, r.EndOfSync(Tunnels))
	require.NoError(t, r.EndOfSync(BGP))
	on := func(prefix, link string) Route {
		route := via(prefix, "192.0.2.1", false)
		route.NextHops = []NextHop{{Interface: link}}
		return route
	}
	_, err = r.AddRoutes(Tunnels, []Route{on(dest, "wg0"), on(other, "wg0")}, nil)
	require.NoError(t, err)
	_, err = r.AddRoutes(BGP, []Route{on(dest, "eth0")}, nil)
	require.NoError(t, err)
	tunnels, bgp := watchFeed(t, r, Tunnels), watchFeed(t, r, BGP)
	tunnels.route()
	tunnels.route()
	tunnels.snapshotEnd()
	require.False(t, bgp.route().Installed)
	bgp.snapshotEnd()

	// The kernel sends the notification before it has removed every route:
	// the second comparison finds the rest.
	last := nl.routes[1]
	require.Equal(t, other, prefixOf(&last).String())
	nl.routes = nl.routes[1:]
	nl.notices.send(kernelNotice{linkLost: true})
	st := tunnels.route()
	assert.Equal(t, dest, st.Route.Prefix.String())
	assert.False(t, st.Installed)
	assert.Equal(t, reasonLost, st.Reason)
	// The next best route takes the place, and its producer hears of it.
	assert.True(t, bgp.route().Installed)

	r.mu.Lock()
	require.NoError(t, nl.RouteDel(&last))
	require.Equal(t, clk.at+flushWait, clk.due)
	r.mu.Unlock()
	clk.advanceTo(clk.at + flushWait)
	st = tunnels.route()
	assert.Equal(t, other, st.Route.Prefix.String())
	assert.False(t, st.Installed)
	assert.False(t, r.uncompared, "the comparisons do not end")

	// rib puts a lost route back only when its producer sends it again.
	_, err = r.AddRoutes(BGP, []Route{on(other, "eth0")}, nil)
	require.NoError(t, err)
	assert.True(t, bgp.route().Installed)
	_, err = r.AddRoutes(Tunnels, []Route{on(other, "wg0")}, nil)
	require.NoError(t, err)
	assert.True(t, tunnels.route().Installed)
	assert.False(t, bgp.route().Installed)
}
