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
	"maps"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	api "github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/bgp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/rib"
)

// The node's rib writes into a namespace of its own. Its speaker and the
// routers around it meet on loopback, each at its own address, so the next
// hops of the routes are addresses of the namespace and not of the sessions.
const (
	bgpNodeAddress   = "127.0.0.1"
	bgpFeederAddress = "127.0.0.2"
	bgpPeerAddress   = "127.0.0.3"
	bgpOtherAddress  = "127.0.0.4"
	bgpLateAddress   = "127.0.0.5"
	bgpNodeASN       = 64512

	// bgpProtocol and bgpExternalMetric are how the kernel shows a route
	// learned from another autonomous system.
	bgpProtocol       = 241
	bgpExternalMetric = 20

	// bgpSecondNet is a network the node has only while secondNetwork says so.
	bgpSecondNode   = "203.0.113.1"
	bgpSecondRouter = "203.0.113.2"

	bgpOwnPrefix      = "198.51.100.0/25"
	bgpOtherOwnPrefix = "198.51.100.128/25"
)

// bgpASN gives every router around the node an autonomous system of its own.
func bgpASN(address string) uint32 { return 64600 + uint32(net.ParseIP(address).To4()[3]) }

// gateServer is the node's GoBGP. It records the order in which the speaker
// sets policies and asks for resets, and holds a reset back while hold is set.
type gateServer struct {
	bgp.BGPServerInterface

	mu     sync.Mutex
	order  []string
	resets []*api.ResetPeerRequest
	hold   *heldReset
}

type heldReset struct {
	asked   chan struct{}
	release chan struct{}
	once    sync.Once
}

func (g *gateServer) SetPolicies(ctx context.Context, req *api.SetPoliciesRequest) error {
	g.mu.Lock()
	g.order = append(g.order, "set")
	g.mu.Unlock()
	return g.BGPServerInterface.SetPolicies(ctx, req)
}

func (g *gateServer) ResetPeer(ctx context.Context, req *api.ResetPeerRequest) error {
	g.mu.Lock()
	g.order, g.resets = append(g.order, "reset"), append(g.resets, req)
	hold := g.hold
	g.mu.Unlock()
	if hold != nil {
		hold.once.Do(func() { close(hold.asked) })
		select {
		case <-hold.release:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return g.BGPServerInterface.ResetPeer(ctx, req)
}

// holdResets holds every reset back until the channel release is closed.
func (g *gateServer) holdResets() *heldReset {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.hold = &heldReset{asked: make(chan struct{}), release: make(chan struct{})}
	return g.hold
}

func (g *gateServer) recorded() (order []string, resets []*api.ResetPeerRequest) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.order), slices.Clone(g.resets)
}

// bgpNode is the speaker under test.
type bgpNode struct {
	speaker *bgp.Speaker
	server  *gateServer
	port    uint16
}

// startBGPNode starts the speaker as a producer of routes. It has no
// neighbor yet.
func startBGPNode(t *testing.T, routes bgp.RouteOwner) *bgpNode {
	t.Helper()
	node := &bgpNode{
		server: &gateServer{BGPServerInterface: bgp.NewGoBGPServerAdapter(server.NewBgpServer())},
		port:   grFreePort(t),
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	speaker, err := bgp.NewSpeaker(&bgp.BGPConfig{
		RouterID:        netip.MustParseAddr("192.0.2.1"),
		ASN:             bgpNodeASN,
		ListenPort:      node.port,
		ListenAddresses: []netip.Addr{netip.MustParseAddr(bgpNodeAddress)},
		EnabledFamilies: []bgp.AddressFamily{bgp.AFamilyIPv4Unicast},
	}, logger, bgp.WithBGPServer(node.server), bgp.WithRouteOwner(routes))
	require.NoError(t, err)
	require.NoError(t, speaker.Start(context.Background()))
	t.Cleanup(func() { assert.NoError(t, speaker.Stop(context.Background())) })
	node.speaker = speaker
	return node
}

// bgpPeer is a plain GoBGP router beside the node. It keeps what the node's
// updates say, and every prefix the node ever withdrew.
type bgpPeer struct {
	server bgp.BGPServerInterface

	mu        sync.Mutex
	held      map[string]bool
	withdrawn map[string]bool
}

// connect makes address a neighbor of the node, with the prefixes the node
// may send it, and starts the router there.
func (n *bgpNode) connect(t *testing.T, address string, exportAllow ...string) *bgpPeer {
	t.Helper()
	policy := bgp.PeerPolicyConfig{}
	if address == bgpFeederAddress {
		policy.ImportAllow = []bgp.PrefixMatch{{Prefix: netip.MustParsePrefix("198.18.0.0/15"), MaxLength: 32}}
	}
	for _, prefix := range exportAllow {
		policy.ExportAllow = append(policy.ExportAllow, bgp.PrefixMatch{Prefix: netip.MustParsePrefix(prefix), MaxLength: 25})
	}
	require.NoError(t, n.speaker.AddPeer(context.Background(), &bgp.NeighborConfig{
		Address:         netip.MustParseAddr(address),
		ASN:             bgpASN(address),
		PassiveMode:     true,
		EnabledFamilies: []bgp.AddressFamily{bgp.AFamilyIPv4Unicast},
		Policy:          policy,
	}))

	p := &bgpPeer{
		server: bgp.NewGoBGPServerAdapter(server.NewBgpServer()),
		held:   map[string]bool{}, withdrawn: map[string]bool{},
	}
	require.NoError(t, p.server.Start())
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); p.server.Stop() })
	require.NoError(t, p.server.StartBgp(ctx, &api.StartBgpRequest{Global: &api.Global{
		Asn: bgpASN(address), RouterId: fmt.Sprintf("192.0.2.%d", bgpASN(address)-64600), ListenPort: -1,
	}}))
	watching := make(chan error, 1)
	go func() {
		watching <- p.server.WatchEvent(ctx, &api.WatchEventRequest{Table: &api.WatchEventRequest_Table{
			Filters: []*api.WatchEventRequest_Table_Filter{{Type: api.WatchEventRequest_Table_Filter_TYPE_ADJIN, Init: true}},
		}}, p.read)
	}()
	t.Cleanup(func() { cancel(); assert.NoError(t, <-watching) })
	require.NoError(t, p.server.AddPeer(ctx, &api.AddPeerRequest{Peer: &api.Peer{
		Conf:      &api.PeerConf{NeighborAddress: bgpNodeAddress, PeerAsn: bgpNodeASN},
		Transport: &api.Transport{LocalAddress: address, RemotePort: uint32(n.port)},
		Timers:    &api.Timers{Config: &api.TimersConfig{ConnectRetry: 1}},
		AfiSafis:  []*api.AfiSafi{{Config: &api.AfiSafiConfig{Family: ipv4Unicast(), Enabled: true}}},
	}}))
	return p
}

func ipv4Unicast() *api.Family {
	return &api.Family{Afi: api.Family_AFI_IP, Safi: api.Family_SAFI_UNICAST}
}

// read takes one update of the node.
func (p *bgpPeer) read(event *api.WatchEventResponse) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, path := range event.GetTable().GetPaths() {
		nlri := path.GetNlri().GetPrefix()
		if nlri == nil {
			continue
		}
		prefix := fmt.Sprintf("%s/%d", nlri.GetPrefix(), nlri.GetPrefixLen())
		if path.GetIsWithdraw() {
			delete(p.held, prefix)
			p.withdrawn[prefix] = true
			continue
		}
		p.held[prefix] = true
	}
}

func (p *bgpPeer) routes() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Sorted(maps.Keys(p.held))
}

func (p *bgpPeer) lost() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Sorted(maps.Keys(p.withdrawn))
}

// awaitRoutes waits until the peer holds exactly want.
func (p *bgpPeer) awaitRoutes(t *testing.T, want ...string) {
	t.Helper()
	want = slices.Sorted(slices.Values(want))
	if !assert.Eventually(t, func() bool { return slices.Equal(want, p.routes()) }, ribWithin, ribPoll) {
		require.Equal(t, want, p.routes())
	}
}

// announce originates prefix at a GoBGP. A second announcement with another
// med replaces the first.
func announce(t *testing.T, at bgp.BGPServerInterface, prefix, nextHop string, med uint32) {
	t.Helper()
	p := netip.MustParsePrefix(prefix)
	_, err := at.AddPath(context.Background(), &api.AddPathRequest{
		TableType: api.TableType_TABLE_TYPE_GLOBAL,
		Path: &api.Path{
			Family: ipv4Unicast(),
			Nlri: &api.NLRI{Nlri: &api.NLRI_Prefix{Prefix: &api.IPAddressPrefix{
				Prefix: p.Addr().String(), PrefixLen: uint32(p.Bits()),
			}}},
			Pattrs: []*api.Attribute{
				{Attr: &api.Attribute_Origin{Origin: &api.OriginAttribute{}}},
				{Attr: &api.Attribute_NextHop{NextHop: &api.NextHopAttribute{NextHop: nextHop}}},
				{Attr: &api.Attribute_MultiExitDisc{MultiExitDisc: &api.MultiExitDiscAttribute{Med: med}}},
			},
		},
	})
	require.NoError(t, err)
}

// awaitLearned waits until the node holds a path for prefix.
func (n *bgpNode) awaitLearned(t *testing.T, prefix string) {
	t.Helper()
	require.Eventually(t, func() bool {
		learned := false
		err := n.server.ListPath(context.Background(), &api.ListPathRequest{
			TableType: api.TableType_TABLE_TYPE_GLOBAL, Family: ipv4Unicast(),
		}, func(dest *api.Destination) { learned = learned || dest.GetPrefix() == prefix })
		require.NoError(t, err)
		return learned
	}, ribWithin, ribPoll, "the node never learned %s", prefix)
}

// TestBGPNetns_AdvertisedOnlyWhenInstalled has the node learn routes the
// kernel takes and one it cannot take. Every peer is sent the first only, and
// a path of the node's own, which rib never hears of. It also shows on the
// wire what the gate rests on: the export policy holds for every peer the
// speaker adds, whenever it adds it; a path the node originates matches the
// route type of the allowlist's statement; and a changed prefix set reaches no
// peer before the outbound soft reset, which comes once for each change.
func TestBGPNetns_AdvertisedOnlyWhenInstalled(t *testing.T) {
	host := newBGPHost(t)
	process := host.startRIB(t)
	t.Cleanup(func() { process.stop(t) })
	node := startBGPNode(t, host.routeOwner(t))
	feeder := node.connect(t, bgpFeederAddress)
	allowed := []string{"198.18.0.0/16", bgpOwnPrefix}
	peers := []*bgpPeer{node.connect(t, bgpPeerAddress, allowed...), node.connect(t, bgpOtherAddress, allowed...)}
	before, _ := node.server.recorded()
	held := node.server.holdResets()

	const unreachable = "198.18.200.0/24"
	var batch []string
	announce(t, feeder.server, unreachable, bgpSecondRouter, 0)
	for i := 1; i <= 20; i++ {
		batch = append(batch, fmt.Sprintf("198.18.%d.0/24", i))
		announce(t, feeder.server, batch[i-1], tunPeerOuter, 0)
	}
	select {
	case <-held.asked:
	case <-time.After(ribWithin):
		close(held.release)
		require.FailNow(t, "the gate never asked for a reset")
	}
	// The sets are changed by now. What the peers are sent next is the
	// node's own path and nothing else.
	announce(t, node.server, bgpOwnPrefix, bgpNodeAddress, 0)
	for _, peer := range peers {
		peer.awaitRoutes(t, bgpOwnPrefix)
	}
	close(held.release)

	want := append([]string{bgpOwnPrefix}, batch...)
	for _, peer := range peers {
		peer.awaitRoutes(t, want...)
	}
	host.awaitKernel(t, batch...)
	node.awaitLearned(t, unreachable)

	order, resets := node.server.recorded()
	order = order[len(before):]
	assert.Less(t, len(resets), len(batch), "one reset for each route")
	assert.Len(t, order, 2*len(resets))
	for i, call := range order {
		assert.Equal(t, []string{"set", "reset"}[i%2], call, "call %d of %v", i, order)
	}
	for _, reset := range resets {
		assert.Equal(t, "all", reset.GetAddress())
		assert.True(t, reset.GetSoft())
		assert.Equal(t, api.ResetPeerRequest_DIRECTION_OUT, reset.GetDirection())
	}

	peers = append(peers, node.connect(t, bgpLateAddress, allowed...))
	peers[2].awaitRoutes(t, want...)

	// The next hop comes within reach, and the feeder says its route again.
	host.secondNetwork(t, true)
	announce(t, feeder.server, unreachable, bgpSecondRouter, 1)
	for _, peer := range peers {
		peer.awaitRoutes(t, append([]string{unreachable}, want...)...)
		assert.Empty(t, peer.lost())
	}
	host.awaitKernel(t, append([]string{unreachable}, batch...)...)
}

// TestBGPNetns_AllowlistHoldsForInstalledRoutes gives two peers different
// allowlists. An installed route goes to the peer whose list has it, and one
// that no list has goes to none.
func TestBGPNetns_AllowlistHoldsForInstalledRoutes(t *testing.T) {
	host := newBGPHost(t)
	process := host.startRIB(t)
	t.Cleanup(func() { process.stop(t) })
	node := startBGPNode(t, host.routeOwner(t))
	feeder := node.connect(t, bgpFeederAddress)
	peer := node.connect(t, bgpPeerAddress, "198.18.0.0/16")
	other := node.connect(t, bgpOtherAddress, "198.19.0.0/17")

	installed := []string{
		"198.18.1.0/24",
		"198.18.2.128/26", // longer than the lists allow
		"198.19.1.0/24",
		"198.19.200.0/24", // on no list
	}
	for _, prefix := range installed {
		announce(t, feeder.server, prefix, tunPeerOuter, 0)
	}
	host.awaitKernel(t, installed...)
	// rib names these two after the others, so a peer that holds its own of
	// them has been sent whatever it is sent of the others.
	announce(t, feeder.server, "198.18.9.0/24", tunPeerOuter, 0)
	announce(t, feeder.server, "198.19.9.0/24", tunPeerOuter, 0)
	peer.awaitRoutes(t, "198.18.1.0/24", "198.18.9.0/24")
	other.awaitRoutes(t, "198.19.1.0/24", "198.19.9.0/24")
	assert.Empty(t, peer.lost())
	assert.Empty(t, other.lost())
}

// TestBGPNetns_LostRouteIsWithdrawnAlone deletes one of the routes behind
// rib's back. The peer is sent its withdrawal and no other.
func TestBGPNetns_LostRouteIsWithdrawnAlone(t *testing.T) {
	host := newBGPHost(t)
	process := host.startRIB(t)
	t.Cleanup(func() { process.stop(t) })
	node := startBGPNode(t, host.routeOwner(t))
	feeder := node.connect(t, bgpFeederAddress)
	peer := node.connect(t, bgpPeerAddress, "198.18.0.0/16", bgpOwnPrefix)

	const lost = "198.18.2.0/24"
	routes := []string{"198.18.1.0/24", lost, "198.18.3.0/24"}
	for _, prefix := range routes {
		announce(t, feeder.server, prefix, tunPeerOuter, 0)
	}
	announce(t, node.server, bgpOwnPrefix, bgpNodeAddress, 0)
	peer.awaitRoutes(t, append([]string{bgpOwnPrefix}, routes...)...)
	require.Empty(t, peer.lost())

	host.removeRoute(t, lost)
	require.Eventually(t, func() bool { return slices.Equal([]string{lost}, peer.lost()) }, ribWithin, ribPoll,
		"the withdrawal never came")
	// A later route ends the pass that withdrew the lost one. The producer
	// sends that one again by and by, so the peer may hold it again.
	const later = "198.18.4.0/24"
	announce(t, feeder.server, later, tunPeerOuter, 0)
	require.Eventually(t, func() bool { return slices.Contains(peer.routes(), later) }, ribWithin, ribPoll)
	assert.Equal(t, []string{lost}, peer.lost())
	assert.Subset(t, peer.routes(), []string{bgpOwnPrefix, "198.18.1.0/24", "198.18.3.0/24", later})
}

// TestBGPNetns_RibKilledKeepsWhatWasAdvertised ends rib under a running
// speaker. What was advertised stays, and a route learned meanwhile waits for
// the next rib. That one withdraws the route the kernel does not take back.
func TestBGPNetns_RibKilledKeepsWhatWasAdvertised(t *testing.T) {
	host := newBGPHost(t)
	process := host.startRIB(t)
	running := true
	t.Cleanup(func() {
		if running {
			process.stop(t)
		}
	})
	node := startBGPNode(t, host.routeOwner(t))
	feeder := node.connect(t, bgpFeederAddress)
	peer := node.connect(t, bgpPeerAddress, "198.18.0.0/16", "198.51.100.0/24")

	const kept, doomed, late = "198.18.1.0/24", "198.18.2.0/24", "198.18.3.0/24"
	host.secondNetwork(t, true)
	announce(t, feeder.server, kept, tunPeerOuter, 0)
	announce(t, feeder.server, doomed, bgpSecondRouter, 0)
	announce(t, node.server, bgpOwnPrefix, bgpNodeAddress, 0)
	peer.awaitRoutes(t, bgpOwnPrefix, kept, doomed)

	process.stop(t)
	running = false
	_, before := node.server.recorded()
	host.awaitKernel(t, kept, doomed)
	host.removeRoute(t, doomed)
	host.secondNetwork(t, false)
	announce(t, feeder.server, late, tunPeerOuter, 0)
	node.awaitLearned(t, late)
	// A path of the node's own still goes out, and alone.
	announce(t, node.server, bgpOtherOwnPrefix, bgpNodeAddress, 0)
	peer.awaitRoutes(t, bgpOwnPrefix, bgpOtherOwnPrefix, kept, doomed)
	assert.Empty(t, peer.lost(), "nothing is withdrawn while rib is away")
	_, resets := node.server.recorded()
	assert.Len(t, resets, len(before), "the gate does not move while rib is away")

	process = host.startRIB(t)
	running = true
	peer.awaitRoutes(t, bgpOwnPrefix, bgpOtherOwnPrefix, kept, late)
	assert.Equal(t, []string{doomed}, peer.lost())
	host.awaitKernel(t, kept, late)
}

// bgpHost is the namespace the node's routes go to.
type bgpHost struct {
	ns     netns.NsHandle
	handle *netlink.Handle
	dir    string
}

func newBGPHost(t *testing.T) *bgpHost {
	t.Helper()
	require.Equal(t, 0, os.Geteuid(), "the BGP test needs root (NET_ADMIN); run it in the devcontainer")
	ns, _, hh, ph := twoNamespaces(t, "bgpr")
	t.Cleanup(func() { hh.Close(); ph.Close() })
	return &bgpHost{ns: ns, handle: hh, dir: ribDir(t)}
}

// startRIB starts a rib with the speaker as its producer.
func (h *bgpHost) startRIB(t *testing.T) *ribProcess {
	t.Helper()
	return startRIBFor(t, h.ns, h.dir, "bgp", rib.BGP)
}

func (h *bgpHost) routeOwner(t *testing.T) bgp.RouteOwner {
	t.Helper()
	return dialRIB(t, h.dir)
}

// secondNetwork gives the node an address in the second network, or takes it.
func (h *bgpHost) secondNetwork(t *testing.T, up bool) {
	t.Helper()
	if up {
		addrUp(t, h.handle, "tun0", bgpSecondNode+"/24")
		return
	}
	link, err := h.handle.LinkByName("tun0")
	require.NoError(t, err)
	addr, err := netlink.ParseAddr(bgpSecondNode + "/24")
	require.NoError(t, err)
	require.NoError(t, h.handle.AddrDel(link, addr))
}

// learned returns the speaker's routes in the kernel's main table.
func (h *bgpHost) learned(t *testing.T) map[string]netlink.Route {
	t.Helper()
	routes, err := h.handle.RouteListFiltered(netlink.FAMILY_V4,
		&netlink.Route{Table: unix.RT_TABLE_MAIN, Protocol: bgpProtocol}, netlink.RT_FILTER_TABLE|netlink.RT_FILTER_PROTOCOL)
	require.NoError(t, err)
	out := make(map[string]netlink.Route, len(routes))
	for _, route := range routes {
		assert.Equal(t, bgpExternalMetric, route.Priority, "metric of %s", route.Dst)
		out[route.Dst.String()] = route
	}
	return out
}

// awaitKernel waits until the kernel holds exactly the speaker's routes want.
func (h *bgpHost) awaitKernel(t *testing.T, want ...string) {
	t.Helper()
	want = slices.Sorted(slices.Values(want))
	require.Eventually(t, func() bool {
		return slices.Equal(want, slices.Sorted(maps.Keys(h.learned(t))))
	}, ribWithin, ribPoll, "the kernel never held exactly %v", want)
}

// removeRoute deletes a route of the speaker behind rib's back.
func (h *bgpHost) removeRoute(t *testing.T, prefix string) {
	t.Helper()
	route, held := h.learned(t)[prefix]
	require.True(t, held, "the kernel does not hold %s", prefix)
	require.NoError(t, h.handle.RouteDel(&route))
}
