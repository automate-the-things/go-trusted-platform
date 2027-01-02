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
	"errors"
	"maps"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

const (
	// announced is a prefix the node originates, with a static route behind it.
	announced = "198.51.100.0/24"
	dest6     = "2001:db8:1::/48"
)

func routeKey(table int, prefix string) RouteKey {
	return RouteKey{Table: table, Prefix: netip.MustParsePrefix(prefix)}
}

func advertised(prefix, gateway string) Route {
	route := via(prefix, gateway, false)
	route.Advertised = true
	return route
}

// preservedLife is a rib whose BGP producer is in sync. It advertises dest,
// dest6 and announced, and holds one route it does not advertise.
type preservedLife struct {
	*RIB
	t   *testing.T
	nl  *fakeNetlink
	clk *fakeClock
}

const unadvertised = "10.77.0.0/16"

func inSync(t *testing.T, kernel ...netlink.Route) *preservedLife {
	t.Helper()
	return inSyncOn(t, &fakeNetlink{routes: kernel})
}

func inSyncOn(t *testing.T, nl *fakeNetlink) *preservedLife {
	t.Helper()
	nl.routes = append([]netlink.Route{inKernel(announced, "192.0.2.9", unix.RTPROT_STATIC, 0)}, nl.routes...)
	clk := &fakeClock{at: time.Hour}
	r, err := newRIB(configOf(Tunnels, BGP), nl, clk)
	require.NoError(t, err)
	require.NoError(t, r.Start())
	t.Cleanup(r.Close)
	require.NoError(t, r.Register(Tunnels))
	l := &preservedLife{RIB: r, t: t, nl: nl, clk: clk}
	require.Empty(t, l.register().Preserved)
	l.sync(announced)
	return l
}

// sync sends BGP's whole set and ends its synchronization.
func (l *preservedLife) sync(originated ...string) {
	l.t.Helper()
	missing, err := l.AddRoutes(BGP, []Route{
		advertised(dest, "192.0.2.1"), advertised(dest6, "2001:db8::1"), via(unadvertised, "192.0.2.1", false),
	}, nil)
	require.NoError(l.t, err)
	require.Empty(l.t, missing)
	prefixes := make([]netip.Prefix, 0, len(originated))
	for _, prefix := range originated {
		prefixes = append(prefixes, netip.MustParsePrefix(prefix))
	}
	require.NoError(l.t, l.EndOfSyncOriginating(BGP, prefixes))
}

func (l *preservedLife) lose() {
	l.t.Helper()
	require.NoError(l.t, l.Lost(BGP))
}

func (l *preservedLife) register() Session {
	l.t.Helper()
	session, err := l.StartSession(BGP)
	require.NoError(l.t, err)
	return session
}

// processed waits until the watcher has handled everything it was sent: it
// takes the empty notice only after the ones before it.
func (l *preservedLife) processed() {
	l.t.Helper()
	l.nl.notices.send()
	require.Eventually(l.t, func() bool { return len(l.nl.notices.queue) == 0 }, feedWithin, time.Millisecond)
}

// told is what the kernel says when a route of another program changes.
func told(deleted bool, key RouteKey) kernelNotice {
	return kernelNotice{deleted: deleted, key: kernelKey{RouteKey: key}, protocol: unix.RTPROT_STATIC}
}

func TestPreserved_UntouchedFamily(t *testing.T) {
	l := inSync(t)
	l.lose()
	l.clk.at += time.Second
	session := l.register()
	assert.Equal(t, []Family{IPv4, IPv6}, session.Preserved)
	assert.Equal(t, l.clk.at+DefaultSelectionDeferral+DefaultSelectionAllowance, session.Deadline)

	// Each loss counts from a new synchronization.
	l.sync(announced)
	l.lose()
	assert.Equal(t, []Family{IPv4, IPv6}, l.register().Preserved)
}

func TestPreserved_ChangeUndoneStillCounts(t *testing.T) {
	l := inSync(t)
	l.lose()
	// The kernel's routes are the same as before.
	l.nl.notices.send(bgpNotice(true, protocolBGP), bgpNotice(false, protocolBGP))
	l.processed()
	assert.Equal(t, []Family{IPv6}, l.register().Preserved)
}

func TestPreserved_OtherProducersEntryCounts(t *testing.T) {
	t.Run("a route of tunnels takes the place", func(t *testing.T) {
		l := inSync(t)
		l.lose()
		// The write counts by itself: the fake kernel sends no notification.
		_, err := l.AddRoutes(Tunnels, []Route{via(dest6, "2001:db8::3", false)}, nil)
		require.NoError(t, err)
		require.NoError(t, l.WithdrawRoutes(Tunnels, []RouteKey{routeKey(MainTable, dest6)}, nil))
		assert.Equal(t, []Family{IPv4}, l.register().Preserved)
	})
	t.Run("another program's route behind an originated prefix", func(t *testing.T) {
		l := inSync(t)
		l.lose()
		l.nl.notices.send(told(true, routeKey(MainTable, announced)))
		l.processed()
		assert.Equal(t, []Family{IPv6}, l.register().Preserved)
	})
}

func TestPreserved_AnnouncePrefixWithoutEntry(t *testing.T) {
	const address = "203.0.113.7/32"
	local := inKernel(address, "192.0.2.9", unix.RTPROT_KERNEL, 0)
	local.Table = unix.RT_TABLE_LOCAL
	for name, tc := range map[string]struct {
		kernel     []netlink.Route
		originated []string
		want       []Family
	}{
		"no entry":                {nil, []string{announced, address}, []Family{IPv6}},
		"no entry of IPv6":        {nil, []string{announced, "2001:db8:2::/48"}, []Family{IPv4}},
		"an address of the node":  {[]netlink.Route{local}, []string{announced, address}, []Family{IPv4, IPv6}},
		"a less specific route":   {nil, []string{"198.51.100.0/25"}, []Family{IPv6}},
		"nothing originated":      {nil, nil, []Family{IPv4, IPv6}},
		"an entry of its own set": {nil, []string{dest}, []Family{IPv4, IPv6}},
	} {
		t.Run(name, func(t *testing.T) {
			l := inSync(t, tc.kernel...)
			l.sync(tc.originated...)
			l.lose()
			assert.Equal(t, tc.want, l.register().Preserved)
		})
	}

	// The same holds for a learned route the kernel does not have.
	l := inSync(t)
	l.mu.Lock()
	l.nl.routes = l.nl.routes[:1]
	l.mu.Unlock()
	l.lose()
	assert.Empty(t, l.register().Preserved)

	l = inSync(t)
	var invalid *ErrInvalidRoute
	require.ErrorAs(t, l.EndOfSyncOriginating(BGP, []netip.Prefix{netip.MustParsePrefix("10.0.0.1/8")}), &invalid)
}

func TestPreserved_ChangeOutsideTheSetIgnored(t *testing.T) {
	l := inSync(t)
	l.lose()
	l.nl.notices.send(
		told(true, routeKey(MainTable, unadvertised)),
		told(true, routeKey(MainTable, "10.1.2.0/24")),
		told(false, routeKey(100, dest)),
		kernelNotice{linkLost: true, link: 7},
	)
	l.processed()
	_, err := l.AddRoutes(Tunnels, []Route{via("10.88.0.0/16", "192.0.2.3", false)}, nil)
	require.NoError(t, err)
	assert.Equal(t, []Family{IPv4, IPv6}, l.register().Preserved)
}

// TestPreserved_LinkUnderAnEntry: the kernel takes IPv4 routes with their
// link or their source address and sends no message for each.
func TestPreserved_LinkUnderAnEntry(t *testing.T) {
	const onLink, twoLinks = "203.0.113.0/24", "2001:db8:9::/48"
	source := netip.MustParseAddr("203.0.113.1")
	connected := inKernel(onLink, "192.0.2.9", unix.RTPROT_KERNEL, 0)
	connected.Gw, connected.LinkIndex, connected.Src = nil, 3, net.IP(source.AsSlice())
	multi := inKernel(twoLinks, "2001:db8::9", unix.RTPROT_STATIC, 0)
	multi.Gw, multi.MultiPath = nil, []*netlink.NexthopInfo{{LinkIndex: 4}, {LinkIndex: 5}}
	unknownLink := inKernel(onLink, "192.0.2.9", unix.RTPROT_STATIC, 0)
	unknownLink.Type = unix.RTN_UNICAST
	for name, tc := range map[string]struct {
		kernel []netlink.Route
		notice kernelNotice
		want   []Family
	}{
		"its link":          {[]netlink.Route{connected, multi}, kernelNotice{linkLost: true, link: 3}, []Family{IPv6}},
		"its source":        {[]netlink.Route{connected, multi}, kernelNotice{linkLost: true, link: 9, source: source}, []Family{IPv6}},
		"one of two links":  {[]netlink.Route{connected, multi}, kernelNotice{linkLost: true, link: 5}, []Family{IPv4}},
		"another link":      {[]netlink.Route{connected, multi}, kernelNotice{linkLost: true, link: 9}, []Family{IPv4, IPv6}},
		"no link named":     {[]netlink.Route{connected, multi}, kernelNotice{linkLost: true}, nil},
		"an unknown device": {[]netlink.Route{unknownLink, multi}, kernelNotice{}, []Family{IPv6}},
	} {
		t.Run(name, func(t *testing.T) {
			l := inSync(t, tc.kernel...)
			l.sync(onLink, twoLinks)
			l.lose()
			// With a route to compare, a link notice is followed by others
			// that say nothing new; every one of them is read.
			l.nl.notices.send(tc.notice)
			l.processed()
			assert.Equal(t, tc.want, l.register().Preserved)
		})
	}
}

// TestPreserved_ReadsEveryNotice: a link notice leads to one comparison for
// all that wait behind it, and those are evidence all the same.
func TestPreserved_ReadsEveryNotice(t *testing.T) {
	l := inSync(t)
	l.lose()
	l.mu.Lock()
	l.nl.notices.send(kernelNotice{linkLost: true, link: 9})
	l.nl.notices.send(told(true, routeKey(MainTable, announced)))
	l.mu.Unlock()
	l.processed()
	assert.Equal(t, []Family{IPv6}, l.register().Preserved)
}

func TestPreserved_EnobufsLosesEveryFamily(t *testing.T) {
	l := inSync(t)
	l.lose()
	l.nl.notices.fail(unix.ENOBUFS)
	l.processed()
	assert.Empty(t, l.register().Preserved)

	// After the registration, each family is a message of its own.
	l = inSync(t)
	l.lose()
	require.Len(t, l.register().Preserved, 2)
	feed := watchFeed(t, l.RIB, BGP)
	for range 3 {
		feed.route()
	}
	feed.snapshotEnd()
	l.nl.notices.fail(unix.ENOBUFS)
	assert.Equal(t, FeedEvent{Sequence: 5, PreservedLost: IPv4}, feed.read())
	assert.Equal(t, FeedEvent{Sequence: 6, PreservedLost: IPv6}, feed.read())
}

// TestPreserved_RegistrationReadsWhatWaits: a registration can come before the
// watcher is woken for a change that was made earlier. The answer counts it.
func TestPreserved_RegistrationReadsWhatWaits(t *testing.T) {
	for name, tc := range map[string]struct {
		waits func(*fakeWatch)
		want  []Family
	}{
		"nothing":     {func(*fakeWatch) {}, []Family{IPv4, IPv6}},
		"a deletion":  {func(w *fakeWatch) { w.send(told(true, routeKey(MainTable, announced))) }, []Family{IPv6}},
		"lost notice": {func(w *fakeWatch) { w.fail(unix.ENOBUFS) }, nil},
		"a change undone": {func(w *fakeWatch) {
			w.send(bgpNotice(true, protocolBGP))
			w.send(bgpNotice(false, protocolBGP))
		}, []Family{IPv6}},
		"one after another family's": {func(w *fakeWatch) {
			w.send(told(true, routeKey(MainTable, dest6)))
			w.send(told(true, routeKey(MainTable, announced)))
		}, nil},
		"more than it reads": {func(w *fakeWatch) { w.endless = true }, nil},
	} {
		t.Run(name, func(t *testing.T) {
			l := inSyncOn(t, &fakeNetlink{asleep: true})
			l.lose()
			tc.waits(l.nl.notices)
			assert.Equal(t, tc.want, l.register().Preserved)
		})
	}
}

// TestPreserved_RegistrationFindsTheLostRoute: what a registration reads leads
// to the same comparison with the kernel as what the watcher reads.
func TestPreserved_RegistrationFindsTheLostRoute(t *testing.T) {
	l := inSyncOn(t, &fakeNetlink{asleep: true})
	l.lose()
	l.nl.routes = l.nl.routes[:1]
	l.nl.notices.send(bgpNotice(true, protocolBGP))
	l.register()
	list, err := l.ListRoutes()
	require.NoError(t, err)
	require.NotEmpty(t, list)
	for _, st := range list {
		assert.False(t, st.Installed, "%s", st.Route.Prefix)
	}
}

// TestPreserved_LossReadsWhatWaits: notifications lost before the producer are
// no gap that the evidence can begin in, as the kernel drops more of them
// until the queue was empty once.
func TestPreserved_LossReadsWhatWaits(t *testing.T) {
	for name, waits := range map[string]func(*fakeWatch){
		"lost notifications": func(w *fakeWatch) { w.fail(unix.ENOBUFS) },
		"more than it reads": func(w *fakeWatch) { w.endless = true },
	} {
		t.Run(name, func(t *testing.T) {
			l := inSyncOn(t, &fakeNetlink{asleep: true})
			waits(l.nl.notices)
			l.lose()
			l.nl.notices.endless = false
			assert.Empty(t, l.nl.notices.queue)
			assert.Empty(t, l.register().Preserved)
		})
	}
}

func TestPreserved_NewRibPreservesNothing(t *testing.T) {
	l := inSync(t)
	l.lose()
	l.Close()
	next, err := newRIB(configOf(Tunnels, BGP), l.nl, l.clk)
	require.NoError(t, err)
	require.NoError(t, next.Start())
	t.Cleanup(next.Close)
	n := &preservedLife{RIB: next, t: t, nl: l.nl, clk: l.clk}
	assert.Empty(t, n.register().Preserved)

	// One that starts again has another socket, too.
	n.sync(announced)
	n.lose()
	n.Close()
	require.NoError(t, n.Start())
	assert.Empty(t, n.register().Preserved)
}

// TestPreserved_OnlyFromALossInSync: without a loss, or with one before the
// producer had told everything it advertises, there is nothing to show.
func TestPreserved_OnlyFromALossInSync(t *testing.T) {
	for name, before := range map[string]func(*preservedLife){
		"no loss":            func(*preservedLife) {},
		"registered already": func(l *preservedLife) { l.lose(); require.Len(l.t, l.register().Preserved, 2) },
		"a planned stop":     func(l *preservedLife) { require.NoError(l.t, l.Stopped(BGP)) },
		"lost before a sync": func(l *preservedLife) { l.register(); l.lose() },
		"originated prefixes not named": func(l *preservedLife) {
			require.NoError(l.t, l.EndOfSync(BGP))
			l.lose()
		},
		"routes not readable": func(l *preservedLife) {
			l.mu.Lock()
			l.nl.listErr = errors.New("no memory")
			l.mu.Unlock()
			l.lose()
		},
		"past the recovery deadline": func(l *preservedLife) {
			l.lose()
			// The timer is late.
			l.clk.at += DefaultRestartTime
		},
	} {
		t.Run(name, func(t *testing.T) {
			l := inSync(t)
			before(l)
			assert.Empty(t, l.register().Preserved)
		})
	}
}

// TestPreserved_ChangeJustBeforeTheLoss: rib learns of a producer's end a
// moment late, so a change shortly before it counts.
func TestPreserved_ChangeJustBeforeTheLoss(t *testing.T) {
	for name, tc := range map[string]struct {
		tell func(*fakeWatch)
		ago  time.Duration
		want []Family
	}{
		"an advertised route":   {func(w *fakeWatch) { w.send(told(true, destKey())) }, 0, []Family{IPv6}},
		"an originated prefix":  {func(w *fakeWatch) { w.send(told(true, routeKey(MainTable, announced))) }, 0, []Family{IPv6}},
		"its own write":         {func(w *fakeWatch) { w.send(bgpNotice(false, protocolBGP)) }, 0, []Family{IPv4, IPv6}},
		"outside the set":       {func(w *fakeWatch) { w.send(told(true, routeKey(MainTable, unadvertised))) }, 0, []Family{IPv4, IPv6}},
		"a link":                {func(w *fakeWatch) { w.send(kernelNotice{linkLost: true, link: 7}) }, 0, nil},
		"lost notifications":    {func(w *fakeWatch) { w.fail(unix.ENOBUFS) }, 0, nil},
		"a change of some time": {func(w *fakeWatch) { w.send(told(true, destKey())) }, lossMargin, []Family{IPv4, IPv6}},
	} {
		t.Run(name, func(t *testing.T) {
			l := inSync(t)
			tc.tell(l.nl.notices)
			l.processed()
			l.mu.Lock()
			l.clk.at += tc.ago
			l.mu.Unlock()
			l.lose()
			assert.Equal(t, tc.want, l.register().Preserved)
		})
	}
}

func TestPreserved_LossIsSentOnceAndNeverTakenBack(t *testing.T) {
	l := inSync(t)
	l.lose()
	require.Equal(t, []Family{IPv4, IPv6}, l.register().Preserved)

	// Lost before the feed is open: the message waits for the feed.
	l.nl.notices.send(told(true, routeKey(MainTable, announced)))
	l.processed()
	feed := watchFeed(t, l.RIB, BGP)
	for range 3 {
		feed.route()
	}
	feed.snapshotEnd()
	assert.Equal(t, FeedEvent{Sequence: 5, PreservedLost: IPv4}, feed.read())

	// The entry is back and goes again: nothing more about IPv4. What the
	// producer changes itself is no loss either.
	l.nl.notices.send(told(false, routeKey(MainTable, announced)), told(true, routeKey(MainTable, announced)))
	l.processed()
	_, err := l.AddRoutes(BGP, []Route{advertised(dest6, "2001:db8::2")}, nil)
	require.NoError(t, err)
	assert.Equal(t, "2001:db8::2", feed.route().Route.NextHops[0].Gateway.String())
	l.nl.notices.fail(unix.ENOBUFS)
	assert.Equal(t, FeedEvent{Sequence: 7, PreservedLost: IPv6}, feed.read())

	// A second registration in the same life preserves nothing.
	assert.Empty(t, l.register().Preserved)

	// In sync, no family is preserved and none is lost.
	l = inSync(t)
	l.lose()
	require.Len(t, l.register().Preserved, 2)
	l.sync(announced)
	l.nl.notices.fail(unix.ENOBUFS)
	l.processed()
	feed = watchFeed(t, l.RIB, BGP)
	for range 3 {
		feed.route()
	}
	feed.snapshotEnd()
	require.NoError(t, l.WithdrawRoutes(BGP, []RouteKey{destKey()}, nil))
	assert.NotNil(t, feed.read().Removed)
}

// events is what a feed opened now has waiting after its snapshot.
func (l *preservedLife) events(f *feed) []FeedEvent {
	l.t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	require.NoError(l.t, f.ended)
	require.True(l.t, f.snapshot[len(f.snapshot)-1].SnapshotEnd)
	return slices.Clone(f.changes)
}

// TestPreserved_ReopenedFeedRepeatsTheLoss: a message that was queued may never
// have reached the producer, so each new feed has the losses so far.
func TestPreserved_ReopenedFeedRepeatsTheLoss(t *testing.T) {
	behind := routeKey(MainTable, announced)
	open := func(l *preservedLife) *feed {
		f, err := l.openFeed(BGP)
		require.NoError(l.t, err)
		return f
	}
	want := []FeedEvent{{PreservedLost: IPv4}}
	for name, over := range map[string]func(*preservedLife, *feed){
		"closed before it was read": func(l *preservedLife, f *feed) { l.closeFeed(f) },
		"ended as the producer was behind": func(l *preservedLife, f *feed) {
			l.mu.Lock()
			l.feedBound = 1
			l.mu.Unlock()
			_, err := l.AddRoutes(BGP, []Route{advertised(dest6, "2001:db8::2")}, nil)
			require.NoError(l.t, err)
			l.mu.Lock()
			defer l.mu.Unlock()
			var behind *ErrFeedBehind
			require.ErrorAs(l.t, f.ended, &behind)
		},
	} {
		t.Run(name, func(t *testing.T) {
			l := inSync(t)
			l.lose()
			require.Len(t, l.register().Preserved, 2)
			first := open(l)
			assert.Empty(t, l.events(first))
			l.preservedNow(told(true, behind))
			require.Equal(t, want, l.events(first))
			over(l, first)
			second := open(l)
			assert.Equal(t, want, l.events(second))
			l.closeFeed(second)
			assert.Equal(t, want, l.events(open(l)))
		})
	}

	t.Run("lost with no feed open", func(t *testing.T) {
		l := inSync(t)
		l.lose()
		require.Len(t, l.register().Preserved, 2)
		l.preservedNow(told(true, behind))
		first := open(l)
		assert.Equal(t, want, l.events(first))
		l.closeFeed(first)
		assert.Equal(t, want, l.events(open(l)))
	})
	t.Run("lost before the registration", func(t *testing.T) {
		l := inSync(t)
		l.lose()
		l.preservedNow(told(true, behind))
		// The answer to the registration said so.
		require.Equal(t, []Family{IPv6}, l.register().Preserved)
		assert.Empty(t, l.events(open(l)))
	})
	t.Run("in sync again", func(t *testing.T) {
		l := inSync(t)
		l.lose()
		require.Len(t, l.register().Preserved, 2)
		l.preservedNow(told(true, behind))
		l.sync(announced)
		assert.Empty(t, l.events(open(l)))
	})
}

// TestPreserved_WithdrawalOfItsOwnIsNoLoss: the producer's requests take
// their prefixes out of the evidence, a whole table's included.
func TestPreserved_WithdrawalOfItsOwnIsNoLoss(t *testing.T) {
	l := inSync(t)
	l.lose()
	require.Len(t, l.register().Preserved, 2)
	require.NoError(t, l.WithdrawRoutes(BGP, []RouteKey{destKey()}, nil))
	_, err := l.SyncRoutes(BGP, MainTable, []Route{via(unadvertised, "192.0.2.1", false)}, nil)
	require.NoError(t, err)
	l.nl.notices.send(told(true, destKey()), told(true, routeKey(MainTable, dest6)))
	l.processed()
	l.mu.Lock()
	defer l.mu.Unlock()
	assert.Equal(t, map[Family]bool{IPv4: true, IPv6: true}, l.evidence[BGP].preserved)
}

// preservedNow is what rib holds as preserved for BGP after it has handled
// the notices.
func (l *preservedLife) preservedNow(notices ...kernelNotice) map[Family]bool {
	l.t.Helper()
	l.nl.notices.send(notices...)
	l.processed()
	l.mu.Lock()
	defer l.mu.Unlock()
	return maps.Clone(l.evidence[BGP].preserved)
}

// TestPreserved_WithdrawalKeepsTheOriginatedWatch: a prefix the producer
// originates is watched until the sync ends, whatever it withdraws.
func TestPreserved_WithdrawalKeepsTheOriginatedWatch(t *testing.T) {
	both, onlyIPv6 := map[Family]bool{IPv4: true, IPv6: true}, map[Family]bool{IPv6: true}
	behind := routeKey(MainTable, announced)

	t.Run("a route it does not hold", func(t *testing.T) {
		l := inSync(t)
		l.lose()
		require.Len(t, l.register().Preserved, 2)
		require.NoError(t, l.WithdrawRoutes(BGP, []RouteKey{behind}, nil))
		assert.Equal(t, both, l.preservedNow())
		assert.Equal(t, onlyIPv6, l.preservedNow(told(true, behind)))
	})
	t.Run("the route behind it", func(t *testing.T) {
		l := inSync(t)
		l.sync(dest)
		l.lose()
		require.Len(t, l.register().Preserved, 2)
		// Sent again first: that alone is no change.
		_, err := l.AddRoutes(BGP, []Route{advertised(dest, "192.0.2.1")}, nil)
		require.NoError(t, err)
		assert.Equal(t, both, l.preservedNow())
		require.NoError(t, l.WithdrawRoutes(BGP, []RouteKey{destKey()}, nil))
		assert.Equal(t, onlyIPv6, l.preservedNow())
	})
}

// TestPreserved_RefusedWithdrawalKeepsTheWatch: a learned route is watched
// until the kernel has given it up.
func TestPreserved_RefusedWithdrawalKeepsTheWatch(t *testing.T) {
	both, onlyIPv6 := map[Family]bool{IPv4: true, IPv6: true}, map[Family]bool{IPv6: true}
	withdraw := map[string]func(*preservedLife) error{
		"by key": func(l *preservedLife) error { return l.WithdrawRoutes(BGP, []RouteKey{destKey()}, nil) },
		"by a whole table": func(l *preservedLife) error {
			_, err := l.SyncRoutes(BGP, MainTable, []Route{advertised(dest6, "2001:db8::1")}, nil)
			return err
		},
	}
	for name, withdraw := range withdraw {
		t.Run(name, func(t *testing.T) {
			l := inSync(t)
			l.lose()
			require.Len(t, l.register().Preserved, 2)
			l.setDelErr(unix.ENOBUFS)
			require.ErrorIs(t, withdraw(l), unix.ENOBUFS)
			assert.Equal(t, both, l.preservedNow())
			assert.Equal(t, onlyIPv6, l.preservedNow(bgpNotice(true, protocolBGP)))
		})
		t.Run(name+", given up at the second request", func(t *testing.T) {
			l := inSync(t)
			l.lose()
			require.Len(t, l.register().Preserved, 2)
			l.setDelErr(unix.ENOBUFS)
			require.ErrorIs(t, withdraw(l), unix.ENOBUFS)
			l.setDelErr(nil)
			require.NoError(t, withdraw(l))
			assert.Equal(t, both, l.preservedNow(told(false, destKey())))
		})
	}
}

func (l *preservedLife) setDelErr(err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.nl.delErr = err
}

// TestPreserved_ResentRouteStaysEvidence: a notification can come after the
// producer has sent its route again, and the change it tells of counts.
func TestPreserved_ResentRouteStaysEvidence(t *testing.T) {
	for name, tc := range map[string]struct {
		notice kernelNotice
		want   map[Family]bool
	}{
		"the producer's own write": {bgpNotice(false, protocolBGP), map[Family]bool{IPv4: true, IPv6: true}},
		"a deletion":               {bgpNotice(true, protocolBGP), map[Family]bool{IPv6: true}},
		"another program's route":  {told(false, destKey()), map[Family]bool{IPv6: true}},
	} {
		t.Run(name, func(t *testing.T) {
			l := inSync(t)
			l.lose()
			require.Len(t, l.register().Preserved, 2)
			_, err := l.AddRoutes(BGP, []Route{advertised(dest, "192.0.2.1")}, nil)
			require.NoError(t, err)
			l.nl.notices.send(tc.notice)
			l.processed()
			l.mu.Lock()
			defer l.mu.Unlock()
			assert.Equal(t, tc.want, l.evidence[BGP].preserved)
		})
	}
}

// bgpNoticeAt is bgpNotice for the route with the distance of an external or
// an internal peer.
func bgpNoticeAt(deleted, internal bool) kernelNotice {
	notice := bgpNotice(deleted, protocolBGP)
	notice.key.metric = BGP.distance(internal)
	return notice
}

// TestPreserved_ChangedDistanceIsNoLoss: a route sent again with another
// distance is a new kernel route, and rib deletes the old one. Only those two
// writes are the producer's own.
func TestPreserved_ChangedDistanceIsNoLoss(t *testing.T) {
	const gone, internal = true, true
	both, onlyIPv6 := map[Family]bool{IPv4: true, IPv6: true}, map[Family]bool{IPv6: true}
	own := []kernelNotice{bgpNoticeAt(!gone, internal), bgpNoticeAt(gone, !internal)}
	for name, tc := range map[string]struct {
		before, after []kernelNotice
		want          map[Family]bool
	}{
		"its own two writes":             {nil, nil, both},
		"the new route deleted":          {nil, []kernelNotice{bgpNoticeAt(gone, internal)}, onlyIPv6},
		"the old route deleted again":    {nil, []kernelNotice{bgpNoticeAt(gone, !internal)}, onlyIPv6},
		"the old route added again":      {nil, []kernelNotice{bgpNoticeAt(!gone, !internal)}, onlyIPv6},
		"the old route deleted before":   {[]kernelNotice{bgpNoticeAt(gone, !internal)}, nil, onlyIPv6},
		"another program's in its place": {nil, []kernelNotice{told(false, destKey())}, onlyIPv6},
	} {
		t.Run(name, func(t *testing.T) {
			// The test reads the notifications itself, when all are there.
			l := inSyncOn(t, &fakeNetlink{asleep: true})
			l.lose()
			require.Len(t, l.register().Preserved, 2)
			route := advertised(dest, "192.0.2.1")
			route.Internal = internal
			missing, err := l.AddRoutes(BGP, []Route{route}, nil)
			require.NoError(t, err)
			require.Empty(t, missing)
			l.nl.notices.send(slices.Concat(tc.before, own, tc.after)...)
			assert.Equal(t, tc.want, l.preservedRead())

			// The record of the two writes ends with the queue.
			if tc.want[IPv4] {
				l.nl.notices.send(own[1])
				assert.Equal(t, onlyIPv6, l.preservedRead())
			}
		})
	}

	t.Run("the old route was gone already", func(t *testing.T) {
		l := inSyncOn(t, &fakeNetlink{asleep: true})
		l.lose()
		require.Len(t, l.register().Preserved, 2)
		// Another program deletes it, and then there is nothing to delete.
		l.nl.routes = slices.DeleteFunc(l.nl.routes, func(r netlink.Route) bool { return prefixOf(&r).String() == dest })
		route := advertised(dest, "192.0.2.1")
		route.Internal = internal
		_, err := l.AddRoutes(BGP, []Route{route}, nil)
		require.NoError(t, err)
		l.nl.notices.send(bgpNoticeAt(gone, !internal), bgpNoticeAt(!gone, internal))
		assert.Equal(t, onlyIPv6, l.preservedRead())
	})
	t.Run("the new route was refused", func(t *testing.T) {
		// Another program has the place of the new one, so none is left.
		l := inSyncOn(t, &fakeNetlink{asleep: true, routes: []netlink.Route{
			inKernel(dest, "192.0.2.9", unix.RTPROT_STATIC, BGP.distance(internal)),
		}})
		l.lose()
		require.Len(t, l.register().Preserved, 2)
		route := advertised(dest, "192.0.2.1")
		route.Internal = internal
		missing, err := l.AddRoutes(BGP, []Route{route}, nil)
		require.NoError(t, err)
		require.Len(t, missing, 1)
		l.nl.notices.send(bgpNoticeAt(gone, !internal))
		assert.Equal(t, onlyIPv6, l.preservedRead())
	})
	t.Run("just before the loss", func(t *testing.T) {
		l := inSyncOn(t, &fakeNetlink{asleep: true})
		route := advertised(dest, "192.0.2.1")
		route.Internal = internal
		_, err := l.AddRoutes(BGP, []Route{route}, nil)
		require.NoError(t, err)
		l.nl.notices.send(own...)
		l.lose()
		assert.Equal(t, []Family{IPv4, IPv6}, l.register().Preserved)
	})
}

// preservedRead is preservedNow for a rib whose watcher sleeps.
func (l *preservedLife) preservedRead() map[Family]bool {
	l.t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	require.True(l.t, l.readAllLocked())
	return maps.Clone(l.evidence[BGP].preserved)
}

func TestPreserved_NoticeNamesTheLinkAndTheSource(t *testing.T) {
	link := nl.NewIfInfomsg(unix.AF_UNSPEC)
	link.Index = 3
	address := nl.NewIfAddrmsg(unix.AF_INET)
	address.Index = 3
	source := netip.MustParseAddr("203.0.113.1")
	for name, tc := range map[string]struct {
		msg  []byte
		want kernelNotice
	}{
		"link deleted": {message(unix.RTM_DELLINK, link), kernelNotice{linkLost: true, link: 3}},
		"link down":    {message(unix.RTM_NEWLINK, link), kernelNotice{linkLost: true, link: 3}},
		"address deleted": {
			message(unix.RTM_DELADDR, address, nl.NewRtAttr(unix.IFA_LOCAL, source.AsSlice())),
			kernelNotice{linkLost: true, link: 3, source: source},
		},
		// What cannot be read names no link, which stands for every one.
		"a short deletion": {message(unix.RTM_DELLINK, nl.NewRtAttr(unix.RTA_DST, nil)), kernelNotice{linkLost: true}},
		"a short address":  {message(unix.RTM_DELADDR, nl.NewRtAttr(unix.RTA_DST, nil)), kernelNotice{linkLost: true}},
	} {
		got, err := noticesOf(tc.msg)
		require.NoError(t, err, name)
		assert.Equal(t, []kernelNotice{tc.want}, got, name)
	}
}
