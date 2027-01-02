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

package bgp

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	api "github.com/osrg/gobgp/v4/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/rib"
)

var errFeedOver = errors.New("the feed is over")

// fakeOwner is a route owner a test drives. Every feed it opens is an entry
// of feeds.
type fakeOwner struct {
	mu    sync.Mutex
	calls []string
	held  map[netip.Prefix]rib.Route
	// away refuses every call.
	away  error
	feeds []chan rib.FeedEvent
}

func newFakeOwner() *fakeOwner { return &fakeOwner{held: make(map[netip.Prefix]rib.Route)} }

func (o *fakeOwner) call(name string, do func()) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.away != nil {
		return o.away
	}
	o.calls = append(o.calls, name)
	if do != nil {
		do()
	}
	return nil
}

func (o *fakeOwner) WaitSession(context.Context, uint64) (uint64, error) {
	return 1, o.call("wait", nil)
}
func (o *fakeOwner) Register(context.Context) error  { return o.call("register", nil) }
func (o *fakeOwner) EndOfSync(context.Context) error { return o.call("end", nil) }

func (o *fakeOwner) AddRoutes(_ context.Context, routes []rib.Route, _ []rib.Rule) ([]rib.RouteStatus, error) {
	return nil, o.call("add", func() {
		for _, route := range routes {
			o.held[route.Prefix] = route
		}
	})
}

func (o *fakeOwner) WithdrawRoutes(_ context.Context, keys []rib.RouteKey, _ []rib.Rule) error {
	return o.call("withdraw", func() {
		for _, key := range keys {
			delete(o.held, key.Prefix)
		}
	})
}

func (o *fakeOwner) WatchInstalled(ctx context.Context, each func(rib.FeedEvent) error) error {
	feed := make(chan rib.FeedEvent)
	if err := o.call("watch", func() { o.feeds = append(o.feeds, feed) }); err != nil {
		return err
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case event, open := <-feed:
			if !open {
				return errFeedOver
			}
			if err := each(event); err != nil {
				return err
			}
		}
	}
}

func (o *fakeOwner) setAway(err error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.away = err
}

// takeCalls returns the calls since the last one.
func (o *fakeOwner) takeCalls() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	calls := o.calls
	o.calls = nil
	return calls
}

func (o *fakeOwner) routes() map[netip.Prefix]rib.Route {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make(map[netip.Prefix]rib.Route, len(o.held))
	for prefix, route := range o.held {
		out[prefix] = route
	}
	return out
}

func (o *fakeOwner) feed(n int) chan rib.FeedEvent {
	o.mu.Lock()
	defer o.mu.Unlock()
	if n >= len(o.feeds) {
		return nil
	}
	return o.feeds[n]
}

func routeEvent(sequence uint64, prefix string, installed bool) rib.FeedEvent {
	return rib.FeedEvent{Sequence: sequence, Route: &rib.RouteStatus{
		Producer: rib.BGP, Installed: installed,
		Route: rib.Route{Table: rib.MainTable, Prefix: netip.MustParsePrefix(prefix)},
	}}
}

func removedEvent(sequence uint64, prefix string) rib.FeedEvent {
	return rib.FeedEvent{Sequence: sequence, Removed: &rib.RouteKey{Table: rib.MainTable, Prefix: netip.MustParsePrefix(prefix)}}
}

func snapshotEnd(sequence uint64) rib.FeedEvent {
	return rib.FeedEvent{Sequence: sequence, SnapshotEnd: true}
}

// gateSet returns the gate's newest set.
func gateSet(g *exportGate) []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]string, 0, len(g.installed))
	for prefix := range g.installed {
		out = append(out, prefix.String())
	}
	slices.Sort(out)
	return out
}

func testRoute(prefix, gateway string) rib.Route {
	return rib.Route{Table: rib.MainTable, Prefix: netip.MustParsePrefix(prefix),
		NextHops: []rib.NextHop{{Gateway: netip.MustParseAddr(gateway)}}}
}

// startProducer runs a producer in the test's synctest bubble.
func startProducer(t *testing.T, owner RouteOwner) *ribProducer {
	t.Helper()
	p := newRibProducer(owner, newExportGate(speakerTestLogger()), speakerTestLogger())
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		p.run(ctx)
	}()
	t.Cleanup(func() { cancel(); <-done })
	return p
}

// A message the numbers show to be missing, and a feed that ends, open the
// feed again on the same session. The set of the earlier feed holds until the
// new snapshot is whole, and a prefix that snapshot does not name leaves it.
func TestRibProducer_SequenceGapReopensTheFeed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const first, second, third = "198.18.1.0/24", "198.18.2.0/24", "198.18.3.0/24"
		owner := newFakeOwner()
		p := startProducer(t, owner)
		synctest.Wait()
		require.Equal(t, []string{"wait", "register", "end", "watch"}, owner.takeCalls())

		feed := owner.feed(0)
		feed <- routeEvent(1, first, true)
		feed <- routeEvent(2, second, false)
		synctest.Wait()
		assert.Empty(t, gateSet(p.gate), "the snapshot is not whole")
		feed <- snapshotEnd(3)
		feed <- routeEvent(4, second, true)
		synctest.Wait()
		require.Equal(t, []string{first, second}, gateSet(p.gate))

		feed <- removedEvent(6, first) // 5 is missing
		time.Sleep(routeOwnerRetry)
		synctest.Wait()
		require.Equal(t, []string{"watch"}, owner.takeCalls(), "only the feed is opened again, on the same session")
		assert.Equal(t, []string{first, second}, gateSet(p.gate), "a message after a gap changes nothing")

		feed = owner.feed(1)
		feed <- routeEvent(1, second, true)
		feed <- routeEvent(2, third, true)
		synctest.Wait()
		assert.Equal(t, []string{first, second}, gateSet(p.gate), "the earlier set holds until the snapshot is whole")
		feed <- snapshotEnd(3)
		synctest.Wait()
		assert.Equal(t, []string{second, third}, gateSet(p.gate), "the snapshot does not name the first prefix")

		close(feed)
		time.Sleep(routeOwnerRetry)
		synctest.Wait()
		assert.Equal(t, []string{"watch"}, owner.takeCalls(), "an ended feed is opened again")
		assert.Equal(t, []string{second, third}, gateSet(p.gate))
	})
}

// The producer sends every change, and after a loss of the owner it registers
// again and sends its whole set before the end of the synchronisation. What
// the gate knew stays while the owner is away.
func TestRibProducer_SendsTheWholeSetOnANewSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		owner := newFakeOwner()
		p := startProducer(t, owner)
		synctest.Wait()
		owner.takeCalls()

		first, second, third := testRoute("198.18.1.0/24", "192.0.2.1"), testRoute("198.18.2.0/24", "192.0.2.1"), testRoute("198.18.3.0/24", "192.0.2.1")
		p.learn(first)
		p.learn(second)
		synctest.Wait()
		require.Equal(t, map[netip.Prefix]rib.Route{first.Prefix: first, second.Prefix: second}, owner.routes())
		p.forget(first.Prefix)
		p.forget(netip.MustParsePrefix("203.0.113.0/24"))
		synctest.Wait()
		require.Equal(t, map[netip.Prefix]rib.Route{second.Prefix: second}, owner.routes())

		feed := owner.feed(0)
		feed <- routeEvent(1, "198.18.2.0/24", true)
		feed <- snapshotEnd(2)
		synctest.Wait()
		owner.takeCalls()
		owner.setAway(errors.New("away"))
		close(feed)
		p.learn(third)
		time.Sleep(time.Minute)
		synctest.Wait()
		assert.Equal(t, []string{"198.18.2.0/24"}, gateSet(p.gate), "what was installed stays while the owner is away")

		owner.mu.Lock()
		owner.held = make(map[netip.Prefix]rib.Route)
		owner.mu.Unlock()
		owner.setAway(nil)
		time.Sleep(routeOwnerRetryMax)
		synctest.Wait()
		assert.Equal(t, []string{"wait", "register", "add", "end", "watch"}, owner.takeCalls())
		assert.Equal(t, map[netip.Prefix]rib.Route{second.Prefix: second, third.Prefix: third}, owner.routes())
	})
}

// A learned route the owner names as not installed is sent again at the
// interval until the feed names it installed. One that is installed, or no
// longer learned, is not.
func TestRibProducer_SendsARouteThatIsNotInstalledAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const first, second, adopted = "198.18.1.0/24", "198.18.2.0/24", "198.18.3.0/24"
		owner := newFakeOwner()
		p := startProducer(t, owner)
		p.learn(testRoute(first, "192.0.2.1"))
		p.learn(testRoute(second, "192.0.2.1"))
		synctest.Wait()
		feed := owner.feed(0)
		feed <- routeEvent(1, first, false)
		feed <- routeEvent(2, second, true)
		feed <- routeEvent(3, adopted, false)
		feed <- snapshotEnd(4)
		synctest.Wait()
		owner.mu.Lock()
		clear(owner.held)
		owner.mu.Unlock()
		owner.takeCalls()

		time.Sleep(routeMissingRetry)
		synctest.Wait()
		assert.Equal(t, []string{"add"}, owner.takeCalls())
		assert.Equal(t, map[netip.Prefix]rib.Route{netip.MustParsePrefix(first): testRoute(first, "192.0.2.1")}, owner.routes())

		feed <- routeEvent(5, second, false) // the kernel lost it
		feed <- routeEvent(6, first, true)
		time.Sleep(routeMissingRetry)
		synctest.Wait()
		assert.Equal(t, []string{"add"}, owner.takeCalls())
		assert.Contains(t, owner.routes(), netip.MustParsePrefix(second))

		feed <- removedEvent(7, second)
		time.Sleep(3 * routeMissingRetry)
		synctest.Wait()
		assert.Empty(t, owner.takeCalls())
	})
}

// A planned stop takes everything that was sent back from the owner.
func TestRibProducer_PlannedStopWithdrawsTheRoutes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		owner := newFakeOwner()
		p := newRibProducer(owner, newExportGate(speakerTestLogger()), speakerTestLogger())
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { defer close(done); p.run(ctx) }()
		p.learn(testRoute("198.18.1.0/24", "192.0.2.1"))
		synctest.Wait()
		require.Len(t, owner.routes(), 1)
		cancel()
		<-done
		require.NoError(t, p.withdrawAll(t.Context()))
		assert.Empty(t, owner.routes())
	})
}

// ownedSpeaker is a speaker with a route owner on a recording server.
func ownedSpeaker(t *testing.T, owner RouteOwner, neighbors ...NeighborConfig) (*Speaker, *mockBGPServer) {
	t.Helper()
	cfg := speakerTestConfig()
	cfg.Neighbors = neighbors
	mock := newMockBGPServer()
	speaker, err := NewSpeaker(cfg, speakerTestLogger(), WithBGPServer(mock), WithRouteOwner(owner))
	require.NoError(t, err)
	return speaker, mock
}

// installedSet returns the prefixes of a peer's installed set.
func installedSet(t *testing.T, set *api.SetPoliciesRequest, peer netip.Addr, family string) []string {
	t.Helper()
	name := policyName(policyPrefixExport, peer) + installedSetSuffix + family
	for _, defined := range set.GetDefinedSets() {
		if defined.GetName() != name {
			continue
		}
		out := []string{}
		for _, prefix := range defined.GetPrefixes() {
			bits := uint32(netip.MustParsePrefix(prefix.GetIpPrefix()).Bits())
			assert.Equal(t, bits, prefix.GetMaskLengthMin(), "%s is an exact entry", prefix.GetIpPrefix())
			assert.Equal(t, bits, prefix.GetMaskLengthMax(), "%s is an exact entry", prefix.GetIpPrefix())
			out = append(out, prefix.GetIpPrefix())
		}
		return out
	}
	t.Fatalf("no set %s", name)
	return nil
}

// The changes of one second cost the peers one soft reset, outbound, and a
// change that no allowlist matches costs none.
func TestExportGate_OneResetForABatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		peer := netip.MustParseAddr("198.51.100.2")
		owner := newFakeOwner()
		speaker, mock := ownedSpeaker(t, owner, NeighborConfig{Address: peer, ASN: 65002, Policy: PeerPolicyConfig{
			ExportAllow: []PrefixMatch{{Prefix: netip.MustParsePrefix("198.18.0.0/16"), MaxLength: 24}},
		}})
		require.NoError(t, speaker.Start(t.Context()))
		defer func() { require.NoError(t, speaker.Stop(context.Background())) }()
		synctest.Wait()
		resets := func() []*api.ResetPeerRequest {
			mock.mu.Lock()
			defer mock.mu.Unlock()
			return slices.Clone(mock.resets)
		}
		sent := func() []string {
			mock.mu.Lock()
			defer mock.mu.Unlock()
			return installedSet(t, mock.policies, peer, familySuffixV4)
		}
		assert.Empty(t, sent(), "the gate stands, and is shut, as soon as the speaker has started")

		feed := owner.feed(0)
		feed <- snapshotEnd(1)
		feed <- routeEvent(2, "198.18.1.0/24", true)
		time.Sleep(exportGateWait / 2)
		feed <- routeEvent(3, "198.18.2.0/24", true)
		feed <- routeEvent(4, "198.18.3.0/24", true)
		feed <- removedEvent(5, "198.18.3.0/24")
		time.Sleep(exportGateWait/2 - time.Nanosecond)
		synctest.Wait()
		require.Empty(t, resets(), "the changes of the whole second go together")
		require.Empty(t, sent())

		time.Sleep(time.Nanosecond)
		synctest.Wait()
		require.Len(t, resets(), 1)
		reset := resets()[0]
		assert.Equal(t, "all", reset.GetAddress())
		assert.True(t, reset.GetSoft())
		assert.Equal(t, api.ResetPeerRequest_DIRECTION_OUT, reset.GetDirection())
		assert.Equal(t, []string{"198.18.1.0/24", "198.18.2.0/24"}, sent())

		time.Sleep(time.Hour)
		synctest.Wait()
		require.Len(t, resets(), 1, "nothing changed")

		feed <- routeEvent(6, "203.0.113.0/24", true)
		time.Sleep(time.Hour)
		synctest.Wait()
		require.Len(t, resets(), 1, "no peer may be sent the prefix")

		feed <- routeEvent(7, "198.18.1.0/24", false)
		time.Sleep(exportGateWait)
		synctest.Wait()
		require.Len(t, resets(), 2)
		assert.Equal(t, []string{"198.18.2.0/24"}, sent())
	})
}

// A set or a reset the server refuses is tried again until the peers have it.
func TestExportGate_RefusedResetIsTriedAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		owner := newFakeOwner()
		speaker, mock := ownedSpeaker(t, owner, NeighborConfig{
			Address: netip.MustParseAddr("198.51.100.2"), ASN: 65002, Policy: PeerPolicyConfig{ExportDefaultAccept: true},
		})
		require.NoError(t, speaker.Start(t.Context()))
		defer func() { require.NoError(t, speaker.Stop(context.Background())) }()
		synctest.Wait()
		refuse := func(err error) {
			mock.mu.Lock()
			defer mock.mu.Unlock()
			mock.resetErr = err
		}
		refuse(errors.New("refused"))
		feed := owner.feed(0)
		feed <- routeEvent(1, "198.18.1.0/24", true)
		feed <- snapshotEnd(2)
		time.Sleep(3 * exportGateWait)
		synctest.Wait()
		require.Empty(t, mock.resets)
		refuse(nil)
		time.Sleep(exportGateWait)
		synctest.Wait()
		require.Len(t, mock.resets, 1)
	})
}

// What a best path becomes in the kernel: a route of the main table, internal
// when its peer is in the speaker's own autonomous system. The speaker's own
// paths and next hops the kernel cannot use become none.
func TestSpeaker_LearnedRoute(t *testing.T) {
	const scoped = "fe80::2%eth1"
	speaker, _ := ownedSpeaker(t, newFakeOwner(),
		NeighborConfig{Address: netip.MustParseAddr("198.51.100.2"), ASN: 65002},
		NeighborConfig{Address: netip.MustParseAddr("198.51.100.3"), ASN: speakerTestConfig().ASN})
	speaker.config.Neighbors = append(speaker.config.Neighbors, NeighborConfig{Address: netip.MustParseAddr(scoped), ASN: 65002})
	for name, tc := range map[string]struct {
		prefix, hop, source string
		want                *rib.Route
	}{
		"external": {"198.18.1.7/24", "192.0.2.1", "198.51.100.2", &rib.Route{NextHops: []rib.NextHop{{Gateway: netip.MustParseAddr("192.0.2.1")}}}},
		"internal": {"198.18.1.0/24", "192.0.2.1", "198.51.100.3", &rib.Route{Internal: true, NextHops: []rib.NextHop{{Gateway: netip.MustParseAddr("192.0.2.1")}}}},
		"link-local next hop of a scoped peer": {"2001:db8:1::/48", "fe80::2", scoped,
			&rib.Route{NextHops: []rib.NextHop{{Gateway: netip.MustParseAddr("fe80::2"), Interface: "eth1"}}}},
		"link-local next hop without a link": {"2001:db8:1::/48", "fe80::2", "198.51.100.2", nil},
		"own path":                           {"198.18.1.0/24", "192.0.2.1", "", nil},
		"unknown peer":                       {"198.18.1.0/24", "192.0.2.1", "198.51.100.9", nil},
		"no next hop":                        {"198.18.1.0/24", "", "198.51.100.2", nil},
		"unspecified next hop":               {"198.18.1.0/24", "0.0.0.0", "198.51.100.2", nil},
		"next hop of the other family":       {"198.18.1.0/24", "2001:db8::1", "198.51.100.2", nil},
	} {
		t.Run(name, func(t *testing.T) {
			path := &Path{Prefix: netip.MustParsePrefix(tc.prefix)}
			path.NextHop, _ = netip.ParseAddr(tc.hop)
			path.SourceID, _ = netip.ParseAddr(tc.source)
			route, ok := speaker.learnedRoute(path)
			if tc.want == nil {
				require.False(t, ok, "%+v", route)
				return
			}
			require.True(t, ok)
			tc.want.Table, tc.want.Prefix = rib.MainTable, path.Prefix.Masked()
			assert.Equal(t, *tc.want, route)
		})
	}
}

// The whole way on real sessions: a route the import policy accepts reaches
// the owner, and the other peer gets it only once the owner names it
// installed, and only within its allowlist. A route that is no longer
// installed is withdrawn alone.
func TestExportGate_LearnedRouteIsSentOnlyWhileInstalled(t *testing.T) {
	const (
		own                     = "198.51.100.0/24"
		first, second, unlisted = "198.18.1.0/24", "198.18.2.0/24", "198.19.1.0/24"
		refused                 = "203.0.113.0/24"
	)
	ctx := context.Background()
	neighbor := func(asn uint32, address string) NeighborConfig {
		return NeighborConfig{
			Name: address, ASN: asn, Address: netip.MustParseAddr(address), PassiveMode: true,
			EnabledFamilies: []AddressFamily{AFamilyIPv4Unicast},
			Policy: PeerPolicyConfig{
				ImportAllow: []PrefixMatch{{Prefix: netip.MustParsePrefix("198.18.0.0/15"), MaxLength: 24}},
				ExportAllow: []PrefixMatch{
					{Prefix: netip.MustParsePrefix("198.18.0.0/16"), MaxLength: 24},
					{Prefix: netip.MustParsePrefix(own), MaxLength: 32},
				},
			},
		}
	}
	cfg := &BGPConfig{
		RouterID: netip.MustParseAddr("192.0.2.1"), ASN: 64512,
		ListenAddresses: []netip.Addr{loopback},
		EnabledFamilies: []AddressFamily{AFamilyIPv4Unicast},
		Neighbors:       []NeighborConfig{neighbor(65001, "127.0.0.2"), neighbor(65002, "127.0.0.3")},
	}
	owner := newFakeOwner()
	node, port := startOnFreePort(t, cfg, func() []SpeakerOption { return []SpeakerOption{WithRouteOwner(owner)} })
	for i := range cfg.Neighbors {
		require.NoError(t, node.AddPeer(ctx, &cfg.Neighbors[i]))
	}
	feeder := gatePeer(t, 65001, "127.0.0.2", "192.0.2.2", port)
	peer := gatePeer(t, 65002, "127.0.0.3", "192.0.2.3", port)
	received := func() []string {
		return ribEntries(t, peer, api.TableType_TABLE_TYPE_ADJ_IN, AFamilyIPv4Unicast)
	}
	eventually := func(why string, holds func() bool) {
		t.Helper()
		require.Eventually(t, holds, sessionWait, 20*time.Millisecond, why)
	}

	for _, prefix := range []string{refused, first, second, unlisted} {
		originate(t, feeder, prefix, "127.0.0.2")
	}
	originate(t, node, own, "127.0.0.1")
	waitForEntry(t, peer, api.TableType_TABLE_TYPE_ADJ_IN, AFamilyIPv4Unicast, own)
	eventually("the learned routes never reached the owner", func() bool { return len(owner.routes()) == 3 })
	want := testRoute(first, "127.0.0.2")
	require.Equal(t, want, owner.routes()[want.Prefix])
	require.NotContains(t, owner.routes(), netip.MustParsePrefix(refused), "the import policy refuses it")
	require.Equal(t, []string{own}, received(), "nothing is installed yet")

	eventually("the feed was never opened", func() bool { return owner.feed(0) != nil })
	feed := owner.feed(0)
	feed <- routeEvent(1, first, true)
	feed <- routeEvent(2, second, true)
	feed <- routeEvent(3, unlisted, true)
	feed <- snapshotEnd(4)
	waitForEntry(t, peer, api.TableType_TABLE_TYPE_ADJ_IN, AFamilyIPv4Unicast, first)
	waitForEntry(t, peer, api.TableType_TABLE_TYPE_ADJ_IN, AFamilyIPv4Unicast, second)
	require.Equal(t, []string{first, second, own}, received(), "%s is installed but not on the allowlist", unlisted)

	feed <- routeEvent(5, first, false)
	eventually("the lost route was never withdrawn", func() bool { return !slices.Contains(received(), first) })
	require.Equal(t, []string{second, own}, received())

	require.NoError(t, feeder.DeletePath(ctx, &Path{Family: AFamilyIPv4Unicast, Prefix: netip.MustParsePrefix(second),
		NextHop: netip.MustParseAddr("127.0.0.2"), Origin: OriginIGP}))
	eventually("the withdrawal never reached the owner", func() bool { return len(owner.routes()) == 2 })
}
