//go:build integration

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

package sdn

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/ipc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/rib"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/tunnel"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util/peercred"
)

const (
	// ribProtoTunnels is the protocol number of the tunnels producer's routes
	// and rules, which a new rib finds them by.
	ribProtoTunnels = 240
	ribWithin       = 30 * time.Second
	ribPoll         = 50 * time.Millisecond
)

// ribProcess is a rib in the host namespace behind its socket, as the rib
// process serves it. This test process is the tunnels producer there.
type ribProcess struct {
	owner  *rib.RIB
	server *ipc.Server
	served chan error
}

func startRIB(t *testing.T, ns netns.NsHandle, dir string) *ribProcess {
	t.Helper()
	return startRIBFor(t, ns, dir, "datapath", rib.Tunnels)
}

// startRIBFor starts a rib whose one producer is this test process, under the
// name the gateway gives that producer's process.
func startRIBFor(t *testing.T, ns netns.NsHandle, dir, process string, producer rib.Producer) *ribProcess {
	t.Helper()
	p := &ribProcess{served: make(chan error, 1)}
	inNS(t, ns, func() {
		owner, err := rib.New(rib.Config{
			Producers:  []rib.ProducerConfig{{Producer: producer}},
			RecordPath: filepath.Join(dir, "rib.json"),
			Logger:     slog.New(slog.NewTextHandler(os.Stderr, nil)),
		})
		require.NoError(t, err)
		require.NoError(t, owner.Start())
		p.owner = owner
	})

	fd, err := unix.PidfdOpen(os.Getpid(), 0)
	require.NoError(t, err)
	defer unix.Close(fd)
	self, err := peercred.PidfdIdentityOf(fd)
	require.NoError(t, err)
	identity, err := ipc.NewIdentity(nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = identity.Close() })
	require.NoError(t, identity.SetPeers(map[string]peercred.PidfdIdentity{process: self}))

	node, err := gateway.NewGateway(&gateway.GatewayConfig{Enabled: true, ID: "rib-netns"})
	require.NoError(t, err)
	p.server = ipc.NewServer(node, ipc.Policy{
		ControlUIDs:    []uint32{uint32(os.Getuid())},
		Identity:       identity,
		RouteProducers: map[string]rib.Producer{process: producer},
	})
	p.server.SetServices(ipc.Services{Routes: func() (ipc.RouteOwner, error) { return p.owner, nil }})
	require.NoError(t, p.server.Listen(filepath.Join(dir, "rib.sock"), 0o600, -1))
	go func() { p.served <- p.server.Serve() }()
	return p
}

// stop ends the rib process. What it installed stays in the kernel.
func (p *ribProcess) stop(t *testing.T) {
	t.Helper()
	p.server.Stop()
	require.NoError(t, <-p.served)
	p.owner.Close()
}

// ribRoutes is the tunnels producer's way to rib over the socket.
type ribRoutes struct{ *ipc.Client }

func dialRIB(t *testing.T, dir string) ribRoutes {
	t.Helper()
	client, err := ipc.Dial(filepath.Join(dir, "rib.sock"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	return ribRoutes{client}
}

func ribAway(err error) error {
	switch status.Code(err) {
	case codes.Unavailable, codes.PermissionDenied, codes.FailedPrecondition:
		return fmt.Errorf("%w: %w", tunnel.ErrRouteOwnerUnavailable, err)
	default:
		return err
	}
}

func (r ribRoutes) WaitSession(ctx context.Context, after uint64) (uint64, error) {
	return r.WaitPeerConnection(ctx, after)
}

func (r ribRoutes) Register(ctx context.Context) error { return ribAway(r.RegisterRoutes(ctx)) }

func (r ribRoutes) SyncRoutes(ctx context.Context, table int, routes []rib.Route, rules []rib.Rule) ([]rib.RouteStatus, error) {
	missing, err := r.Client.SyncRoutes(ctx, table, routes, rules)
	return missing, ribAway(err)
}

func (r ribRoutes) AddRoutes(ctx context.Context, routes []rib.Route, rules []rib.Rule) ([]rib.RouteStatus, error) {
	missing, err := r.Client.AddRoutes(ctx, routes, rules)
	return missing, ribAway(err)
}

func (r ribRoutes) WithdrawRoutes(ctx context.Context, keys []rib.RouteKey, rules []rib.Rule) error {
	return ribAway(r.Client.WithdrawRoutes(ctx, keys, rules))
}

func (r ribRoutes) EndOfSync(ctx context.Context) error { return ribAway(r.Client.EndOfSync(ctx)) }

// ensureRIBUplink programs the test's uplink and one tunnel pin through rib.
func ensureRIBUplink(t *testing.T, ns netns.NsHandle, routes tunnel.RouteOwner) *tunnel.UplinkManager {
	t.Helper()
	uplinks := tunnel.NewUplinkManagerWithRoutes(slog.New(slog.NewTextHandler(os.Stderr, nil)), routes)
	inNS(t, ns, func() {
		ctx := context.Background()
		require.NoError(t, uplinks.EnsureUplink(ctx, tunnel.UplinkConfig{
			Name: "isp-a", Interface: "tun0", Table: tunTable, GatewayV4: tunPeerOuter, Addresses: []string{tunHostOuter + "/24"},
		}))
		require.NoError(t, uplinks.BindTunnel(ctx, "isp-a", "hgre1", tunHostOuter, tunPeerOuter))
		require.NoError(t, uplinks.EndOfSync(ctx))
	})
	return uplinks
}

// requireUplinkState requires the uplink's default route, its source rule and
// the tunnel's pin in the kernel, each once and each of the tunnels producer.
func requireUplinkState(t *testing.T, hh *netlink.Handle) {
	t.Helper()
	routes, err := hh.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: tunTable}, netlink.RT_FILTER_TABLE)
	require.NoError(t, err)
	require.Len(t, routes, 1)
	assert.Equal(t, tunPeerOuter, routes[0].Gw.String())
	assert.EqualValues(t, ribProtoTunnels, routes[0].Protocol)
	sources, pins := uplinkRules(t, hh)
	assert.Equal(t, 1, sources, "source rules of the uplink")
	assert.Equal(t, 1, pins, "pin rules of the tunnel")
}

func uplinkRules(t *testing.T, hh *netlink.Handle) (sources, pins int) {
	t.Helper()
	rules, err := hh.RuleList(netlink.FAMILY_V4)
	require.NoError(t, err)
	for _, r := range rules {
		switch {
		case r.Table != tunTable:
		case r.Dst != nil && r.Dst.IP.String() == tunPeerOuter:
			pins++
		default:
			sources++
		}
	}
	return sources, pins
}

// removedRoutes reports every route of the uplink's table the kernel removes
// from now on.
func removedRoutes(t *testing.T, ns netns.NsHandle) <-chan netlink.RouteUpdate {
	t.Helper()
	updates := make(chan netlink.RouteUpdate, 64)
	removed := make(chan netlink.RouteUpdate, 64)
	done := make(chan struct{})
	require.NoError(t, netlink.RouteSubscribeAt(ns, updates, done))
	t.Cleanup(func() { close(done) })
	go func() {
		for update := range updates {
			if update.Type == unix.RTM_DELROUTE && update.Table == tunTable {
				removed <- update
			}
		}
	}()
	return removed
}

func requireNoneRemoved(t *testing.T, removed <-chan netlink.RouteUpdate) {
	t.Helper()
	select {
	case update := <-removed:
		t.Fatalf("the uplink's route left the kernel: %+v", update.Route)
	case <-time.After(500 * time.Millisecond):
	}
}

// ribStale reports whether rib holds exactly the uplink's route, and whether
// it is stale.
func ribStale(t *testing.T, owner *rib.RIB) (held, stale bool) {
	t.Helper()
	states, err := owner.ListRoutes()
	require.NoError(t, err)
	if len(states) != 1 {
		return false, false
	}
	return states[0].Installed, states[0].Stale
}

// TestRibNetns_TunnelsKilledRoutesStay ends the connection of the tunnels'
// process without a stop. Its route and rules stay in the kernel, stale in
// rib, and the next process of the tunnels takes them over in place.
func TestRibNetns_TunnelsKilledRoutesStay(t *testing.T) {
	require.Equal(t, 0, os.Geteuid(), "the rib test needs root (NET_ADMIN); run it in the devcontainer")
	hostNS, _, hh, ph := twoNamespaces(t, "ribk")
	defer hh.Close()
	defer ph.Close()
	dir := ribDir(t)
	process := startRIB(t, hostNS, dir)
	t.Cleanup(func() { process.stop(t) })

	// The manager is never closed, as in a process that was killed.
	killed := dialRIB(t, dir)
	ensureRIBUplink(t, hostNS, killed)
	requireUplinkState(t, hh)
	removed := removedRoutes(t, hostNS)

	require.NoError(t, killed.Close())
	require.Eventually(t, func() bool {
		held, stale := ribStale(t, process.owner)
		return held && stale
	}, ribWithin, ribPoll, "rib learns that the tunnels' process is gone and keeps the route")
	requireUplinkState(t, hh)

	next := ensureRIBUplink(t, hostNS, dialRIB(t, dir))
	held, stale := ribStale(t, process.owner)
	assert.True(t, held)
	assert.False(t, stale, "the next process sent the route again")
	requireUplinkState(t, hh)
	requireNoneRemoved(t, removed)

	inNS(t, hostNS, func() { require.NoError(t, next.Close(t.Context())) })
	requireUplinkGone(t, hh)
}

// TestRibNetns_RibRestartKeepsRoutes replaces rib under a running tunnels'
// process. The route and the rules never leave the kernel, the new rib finds
// them, and the producer sends its whole set to it without a call.
func TestRibNetns_RibRestartKeepsRoutes(t *testing.T) {
	require.Equal(t, 0, os.Geteuid(), "the rib test needs root (NET_ADMIN); run it in the devcontainer")
	hostNS, _, hh, ph := twoNamespaces(t, "ribr")
	defer hh.Close()
	defer ph.Close()
	dir := ribDir(t)
	first := startRIB(t, hostNS, dir)
	uplinks := ensureRIBUplink(t, hostNS, dialRIB(t, dir))
	requireUplinkState(t, hh)
	removed := removedRoutes(t, hostNS)

	first.stop(t)
	requireUplinkState(t, hh)

	second := startRIB(t, hostNS, dir)
	t.Cleanup(func() { second.stop(t) })
	require.Eventually(t, func() bool {
		held, stale := ribStale(t, second.owner)
		return held && !stale && uplinks.RoutesErr() == nil
	}, ribWithin, ribPoll, "the producer registers with the new rib and sends its set")
	requireUplinkState(t, hh)
	requireNoneRemoved(t, removed)

	inNS(t, hostNS, func() { require.NoError(t, uplinks.Close(t.Context())) })
	requireUplinkGone(t, hh)
}

// TestRibNetns_UnmarkedEntriesRetired starts the uplink over what a killed
// gateway of the version before rib left. That version named no protocol and no
// metric. Its entries go, an operator's route with a metric stays, and a second
// start changes nothing.
func TestRibNetns_UnmarkedEntriesRetired(t *testing.T) {
	require.Equal(t, 0, os.Geteuid(), "the rib test needs root (NET_ADMIN); run it in the devcontainer")
	hostNS, _, hh, ph := twoNamespaces(t, "ribu")
	defer hh.Close()
	defer ph.Close()
	link, err := hh.LinkByName("tun0")
	require.NoError(t, err)
	host := func(ip string) *net.IPNet { return &net.IPNet{IP: net.ParseIP(ip).To4(), Mask: net.CIDRMask(32, 32)} }
	route := func(metric int) *netlink.Route {
		return &netlink.Route{
			LinkIndex: link.Attrs().Index, Table: tunTable, Gw: net.ParseIP(tunPeerOuter), Priority: metric,
			Dst: &net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}, Scope: netlink.SCOPE_UNIVERSE,
		}
	}
	const operatorMetric = 50
	require.NoError(t, hh.RouteReplace(route(0)))
	require.NoError(t, hh.RouteAdd(route(operatorMetric)))
	source := netlink.NewRule()
	source.Priority, source.Table, source.Src, source.Family = 1000, tunTable, host(tunHostOuter), netlink.FAMILY_V4
	require.NoError(t, hh.RuleAdd(source))
	pin := netlink.NewRule()
	pin.Priority, pin.Table, pin.Src, pin.Dst, pin.Family = 900, tunTable, host(tunHostOuter), host(tunPeerOuter), netlink.FAMILY_V4
	require.NoError(t, hh.RuleAdd(pin))

	dir := ribDir(t)
	process := startRIB(t, hostNS, dir)
	t.Cleanup(func() { process.stop(t) })
	for range 2 {
		routes := dialRIB(t, dir)
		ensureRIBUplink(t, hostNS, routes)
		held, err := hh.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: tunTable}, netlink.RT_FILTER_TABLE)
		require.NoError(t, err)
		metrics := map[int]int{}
		for _, r := range held {
			metrics[r.Priority] = int(r.Protocol)
		}
		assert.Equal(t, map[int]int{1: ribProtoTunnels, operatorMetric: unix.RTPROT_BOOT}, metrics)
		sources, pins := uplinkRules(t, hh)
		assert.Equal(t, 1, sources, "source rules of the uplink")
		assert.Equal(t, 1, pins, "pin rules of the tunnel")
		// The process is killed: its connection ends without a stop.
		require.NoError(t, routes.Close())
	}
}

// TestRibNetns_LeftEntriesExpireWithoutAProducer starts a gateway that has no
// route producer over the routes and rules a killed rib left. The route of BGP,
// whose deadline has passed, goes at the start; those of the tunnels go at their
// deadline while the gateway runs. An operator's entries stay.
func TestRibNetns_LeftEntriesExpireWithoutAProducer(t *testing.T) {
	require.Equal(t, 0, os.Geteuid(), "the rib test needs root (NET_ADMIN); run it in the devcontainer")
	hostNS, _, hh, ph := twoNamespaces(t, "ribl")
	defer hh.Close()
	defer ph.Close()
	link, err := hh.LinkByName("tun0")
	require.NoError(t, err)
	const protoBGP = 241
	// rib writes the routes of each producer with the producer's own metric and
	// writes rules for the tunnels only. At its start it deletes any other entry
	// with a producer's protocol number at once, whatever the deadline.
	for i, entry := range []struct {
		protocol, metric int
		rule             bool
	}{
		{ribProtoTunnels, 1, true},
		{protoBGP, 20, false},
		{unix.RTPROT_STATIC, 50, true}, // the operator's choice
	} {
		require.NoError(t, hh.RouteAdd(&netlink.Route{
			LinkIndex: link.Attrs().Index, Table: tunTable, Gw: net.ParseIP(tunPeerOuter),
			Protocol: netlink.RouteProtocol(entry.protocol), Priority: entry.metric,
			Dst: &net.IPNet{IP: net.IPv4(192, 0, 2, byte(i)).To4(), Mask: net.CIDRMask(32, 32)}, Scope: netlink.SCOPE_UNIVERSE,
		}))
		if !entry.rule {
			continue
		}
		rule := netlink.NewRule()
		rule.Priority, rule.Table, rule.Family, rule.Protocol = 800+i, tunTable, netlink.FAMILY_V4, uint8(entry.protocol)
		rule.Src = &net.IPNet{IP: net.IPv4(192, 0, 2, byte(i)).To4(), Mask: net.CIDRMask(32, 32)}
		require.NoError(t, hh.RuleAdd(rule))
	}
	// left is the number of routes and rules of each protocol.
	left := func() map[int]int {
		held, err := hh.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: tunTable}, netlink.RT_FILTER_TABLE)
		require.NoError(t, err)
		rules, err := hh.RuleList(netlink.FAMILY_V4)
		require.NoError(t, err)
		count := map[int]int{}
		for _, r := range held {
			count[int(r.Protocol)]++
		}
		for _, r := range rules {
			if r.Table == tunTable {
				count[int(r.Protocol)]++
			}
		}
		return count
	}

	var ts unix.Timespec
	require.NoError(t, unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts))
	now := time.Duration(ts.Nano())
	const ahead = 5 * time.Second
	record := filepath.Join(ribDir(t), "rib.json")
	require.NoError(t, os.WriteFile(record, fmt.Appendf(nil,
		`{"entries":{"bgp":{"phase":"lost","anchor_usec":1,"deadline_usec":2},"tunnels":{"phase":"lost","anchor_usec":%d,"deadline_usec":%d}}}`,
		now.Microseconds(), (now+ahead).Microseconds()), 0o600))

	node, err := gateway.NewGateway(&gateway.GatewayConfig{Enabled: true, ID: "rib-left", Host: &gateway.HostRuntime{RIBRecord: record}})
	require.NoError(t, err)
	inNS(t, hostNS, func() { require.NoError(t, node.Start(t.Context())) })
	t.Cleanup(func() { require.NoError(t, node.Stop(context.Background())) })
	atStart := left()
	assert.Zero(t, atStart[protoBGP], "the deadline of bgp has passed")
	require.NoError(t, unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts))
	if time.Duration(ts.Nano()) < now+ahead { // else a slow machine passed the deadline
		assert.Equal(t, 2, atStart[ribProtoTunnels], "the deadline of tunnels is still to come")
	}
	require.Eventually(t, func() bool { return left()[ribProtoTunnels] == 0 }, ribWithin, ribPoll)
	assert.Equal(t, 2, left()[unix.RTPROT_STATIC], "the operator's route and rule")
}

// ribFeed is the producer's stream of installed routes, open until the test ends.
func ribFeed(t *testing.T, routes ribRoutes) <-chan rib.FeedEvent {
	t.Helper()
	events := make(chan rib.FeedEvent, 64)
	ended := make(chan error, 1)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		ended <- routes.WatchInstalled(ctx, func(event rib.FeedEvent) error {
			events <- event
			return nil
		})
	}()
	t.Cleanup(func() {
		cancel()
		assert.Equal(t, codes.Canceled, status.Code(<-ended), "the feed ended before the test did")
	})
	return events
}

func nextRIBEvent(t *testing.T, events <-chan rib.FeedEvent) rib.FeedEvent {
	t.Helper()
	select {
	case event := <-events:
		return event
	case <-time.After(ribWithin):
		require.FailNow(t, "the feed is silent")
		return rib.FeedEvent{}
	}
}

// requireRIBSnapshot reads the snapshot, every route of which is installed.
func requireRIBSnapshot(t *testing.T, events <-chan rib.FeedEvent) map[netip.Prefix]rib.Route {
	t.Helper()
	snapshot := map[netip.Prefix]rib.Route{}
	for {
		event := nextRIBEvent(t, events)
		if event.SnapshotEnd {
			return snapshot
		}
		require.NotNil(t, event.Route)
		require.True(t, event.Route.Installed, event.Route.Reason)
		snapshot[event.Route.Route.Prefix] = event.Route.Route
	}
}

// TestRibNetns_FeedNamesARouteRemovedByHand deletes the uplink's route behind
// rib's back. The feed names it as not installed, and as installed again once
// the producer has sent it again.
func TestRibNetns_FeedNamesARouteRemovedByHand(t *testing.T) {
	require.Equal(t, 0, os.Geteuid(), "the rib test needs root (NET_ADMIN); run it in the devcontainer")
	hostNS, _, hh, ph := twoNamespaces(t, "ribf")
	defer hh.Close()
	defer ph.Close()
	dir := ribDir(t)
	process := startRIB(t, hostNS, dir)
	t.Cleanup(func() { process.stop(t) })
	routes := dialRIB(t, dir)
	uplinks := ensureRIBUplink(t, hostNS, routes)
	events := ribFeed(t, routes)
	require.Len(t, requireRIBSnapshot(t, events), 1)

	held, err := hh.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: tunTable}, netlink.RT_FILTER_TABLE)
	require.NoError(t, err)
	require.Len(t, held, 1)
	require.NoError(t, hh.RouteDel(&held[0]))
	lost := nextRIBEvent(t, events)
	require.NotNil(t, lost.Route)
	assert.False(t, lost.Route.Installed)
	assert.NotEmpty(t, lost.Route.Reason)

	missing, err := routes.AddRoutes(t.Context(), []rib.Route{lost.Route.Route}, nil)
	require.NoError(t, err)
	require.Empty(t, missing)
	back := nextRIBEvent(t, events)
	require.NotNil(t, back.Route)
	assert.True(t, back.Route.Installed, back.Route.Reason)
	assert.Equal(t, lost.Route.Route.Prefix, back.Route.Route.Prefix)
	requireUplinkState(t, hh)

	inNS(t, hostNS, func() { require.NoError(t, uplinks.Close(t.Context())) })
	requireUplinkGone(t, hh)
}

// TestRibNetns_FeedNamesTheRoutesOfADeletedLink deletes the link under two
// routes. The kernel takes them without a message for either, and the feed
// names both.
func TestRibNetns_FeedNamesTheRoutesOfADeletedLink(t *testing.T) {
	require.Equal(t, 0, os.Geteuid(), "the rib test needs root (NET_ADMIN); run it in the devcontainer")
	hostNS, _, hh, ph := twoNamespaces(t, "ribd")
	defer hh.Close()
	defer ph.Close()
	dir := ribDir(t)
	process := startRIB(t, hostNS, dir)
	t.Cleanup(func() { process.stop(t) })
	routes := dialRIB(t, dir)
	ensureRIBUplink(t, hostNS, routes)
	missing, err := routes.AddRoutes(t.Context(), []rib.Route{{
		Table: tunTable, Prefix: netip.MustParsePrefix("192.0.2.0/24"),
		NextHops: []rib.NextHop{{Gateway: netip.MustParseAddr(tunPeerOuter), Interface: "tun0"}},
	}}, nil)
	require.NoError(t, err)
	require.Empty(t, missing)
	events := ribFeed(t, routes)
	snapshot := requireRIBSnapshot(t, events)
	require.Len(t, snapshot, 2)
	removed := removedRoutes(t, hostNS)

	link, err := hh.LinkByName("tun0")
	require.NoError(t, err)
	require.NoError(t, hh.LinkDel(link))
	// The uplink's follower may try its route again, which names it again.
	for len(snapshot) > 0 {
		lost := nextRIBEvent(t, events)
		require.NotNil(t, lost.Route)
		assert.False(t, lost.Route.Installed)
		delete(snapshot, lost.Route.Route.Prefix)
	}
	select {
	case update := <-removed:
		assert.Fail(t, "the kernel now sends a message for a route it takes with its link", "%+v", update.Route)
	case <-time.After(500 * time.Millisecond):
	}
}

func requireUplinkGone(t *testing.T, hh *netlink.Handle) {
	t.Helper()
	routes, err := hh.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: tunTable}, netlink.RT_FILTER_TABLE)
	require.NoError(t, err)
	assert.Empty(t, routes)
	sources, pins := uplinkRules(t, hh)
	assert.Zero(t, sources+pins, "rules of the uplink")
}

// ribDir is a directory with a path short enough for a Unix socket.
func ribDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "rib")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}
