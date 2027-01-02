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

package gateway

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/bgp"
)

var (
	bgpTestPrefix4 = netip.MustParsePrefix("198.51.100.0/24")
	bgpTestPrefix6 = netip.MustParsePrefix("2001:db8:1::/48")
)

// bgpVerbErrors runs every BGP verb of gw and returns their errors.
func bgpVerbErrors(gw *Gateway) map[string]error {
	ctx := context.Background()
	out := map[string]error{}
	_, out["status"] = gw.BGPStatus(ctx)
	_, out["peers"] = gw.BGPPeers(ctx)
	_, out["prefixes"] = gw.BGPPrefixes(ctx)
	out["announce"] = gw.BGPAnnounce(ctx, bgpTestPrefix4, netip.Addr{})
	out["withdraw"] = gw.BGPWithdraw(ctx, bgpTestPrefix4)
	return out
}

// portlessServer is a GoBGP server that opens no listening port.
type portlessServer struct {
	bgp.BGPServerInterface
}

func (p portlessServer) StartBgp(ctx context.Context, req *api.StartBgpRequest) error {
	req.Global.ListenPort = -1
	return p.BGPServerInterface.StartBgp(ctx, req)
}

// speakerGateway runs the transit service on a real GoBGP server.
func speakerGateway(t *testing.T) *Gateway {
	t.Helper()
	gw := startGateway(t, transitGatewayConfig(portlessServer{bgp.NewGoBGPServerAdapter(server.NewBgpServer())}))
	t.Cleanup(func() { _ = gw.Stop(context.Background()) })
	return gw
}

func TestBGPVerbs_AnnounceListAndWithdrawOnTheSpeaker(t *testing.T) {
	gw := speakerGateway(t)
	ctx := context.Background()

	peers, err := gw.BGPPeers(ctx)
	require.NoError(t, err)
	require.Len(t, peers, 1)
	assert.Equal(t, netip.MustParseAddr("203.0.113.2"), peers[0].Address)

	nextHop := netip.MustParseAddr("203.0.113.4")
	require.NoError(t, gw.BGPAnnounce(ctx, bgpTestPrefix4, nextHop))
	require.NoError(t, gw.BGPAnnounce(ctx, bgpTestPrefix6, netip.Addr{}))

	paths, err := gw.BGPPrefixes(ctx)
	require.NoError(t, err)
	require.Len(t, paths, 2, "both families are listed before any peer is up")
	assert.Equal(t, bgpTestPrefix4, paths[0].Prefix)
	assert.Equal(t, nextHop, paths[0].NextHop)
	assert.Equal(t, bgpTestPrefix6, paths[1].Prefix)

	status, err := gw.BGPStatus(ctx)
	require.NoError(t, err)
	assert.True(t, status.Running)
	assert.Equal(t, uint32(64512), status.ASN)
	assert.Equal(t, netip.MustParseAddr("203.0.113.4"), status.RouterID)
	assert.Equal(t, 1, status.PeerCount)
	assert.Equal(t, uint32(2), status.TotalPrefixes)
	assert.Equal(t, uint32(1), status.IPv4Prefixes)
	assert.Equal(t, uint32(1), status.IPv6Prefixes)

	require.NoError(t, gw.BGPWithdraw(ctx, bgpTestPrefix4))
	require.NoError(t, gw.BGPWithdraw(ctx, bgpTestPrefix6))
	paths, err = gw.BGPPrefixes(ctx)
	require.NoError(t, err)
	assert.Empty(t, paths)
}

func TestBGPVerbs_NoSectionIsNotConfigured(t *testing.T) {
	gw, err := NewGateway(baseGatewayConfig("no-bgp"))
	require.NoError(t, err)
	for verb, err := range bgpVerbErrors(gw) {
		var notConfigured *ErrBGPNotConfigured
		assert.ErrorAs(t, err, &notConfigured, verb)
	}
}

func TestBGPVerbs_AStoppedSpeakerIsNotUnconfigured(t *testing.T) {
	gw, err := NewGateway(transitGatewayConfig(&fakeBGPServer{}))
	require.NoError(t, err)
	for verb, err := range bgpVerbErrors(gw) {
		var stopped *ErrBGPSpeakerStopped
		assert.ErrorAs(t, err, &stopped, verb)
	}
}

func TestBackedServiceHandler_HealthKeepsTheStartFailureUntilTheNextStart(t *testing.T) {
	server := &fakeBGPServer{startErr: errors.New("port 179 busy")}
	gw, err := NewGateway(transitGatewayConfig(server))
	require.NoError(t, err)
	handler := newBackedServiceHandler(gw, ServiceTransit, buildTransit)

	require.Error(t, handler.Start(context.Background()))
	assert.ErrorContains(t, handler.Health(), "port 179 busy")

	server.mu.Lock()
	server.startErr = nil
	server.mu.Unlock()
	require.NoError(t, handler.Start(context.Background()))
	assert.NoError(t, handler.Health(), "a started service drops the earlier failure")
	require.NoError(t, handler.Stop(context.Background()))
	var inactive *ErrServiceNotActive
	assert.ErrorAs(t, handler.Health(), &inactive)
}

// peerTableServer is a real GoBGP server whose peer table the test sets.
type peerTableServer struct {
	portlessServer
	peers []*api.Peer
	err   error
}

func (s *peerTableServer) ListPeer(_ context.Context, _ *api.ListPeerRequest, fn func(*api.Peer)) error {
	for _, peer := range s.peers {
		fn(peer)
	}
	return s.err
}

func peerTableGateway(t *testing.T) (*Gateway, *peerTableServer) {
	t.Helper()
	server := &peerTableServer{portlessServer: portlessServer{bgp.NewGoBGPServerAdapter(server.NewBgpServer())}}
	gw := startGateway(t, transitGatewayConfig(server))
	t.Cleanup(func() { _ = gw.Stop(context.Background()) })
	return gw, server
}

func TestBGPStatus_AFailedPeerReadIsNotAStatus(t *testing.T) {
	gw, server := peerTableGateway(t)
	server.peers = []*api.Peer{{Conf: &api.PeerConf{NeighborAddress: "203.0.113.2"}}}
	server.err = errors.New("gobgp: peer table unavailable")

	prefixes, err := gw.BGPPrefixes(context.Background())
	require.NoError(t, err, "the RIB still answers")
	assert.Empty(t, prefixes)
	status, err := gw.BGPStatus(context.Background())
	assert.ErrorContains(t, err, "gobgp: peer table unavailable")
	assert.Zero(t, status, "the peers read before the failure are not a count")
}

func TestBGPLists_HaveAStableOrder(t *testing.T) {
	gw, server := peerTableGateway(t)
	ctx := context.Background()
	for _, address := range []string{"203.0.113.10", "2001:db8::2", "203.0.113.9"} {
		server.peers = append(server.peers, &api.Peer{Conf: &api.PeerConf{NeighborAddress: address}})
	}
	peers, err := gw.BGPPeers(ctx)
	require.NoError(t, err)
	addresses := make([]string, 0, len(peers))
	for i := range peers {
		addresses = append(addresses, peers[i].Address.String())
	}
	assert.Equal(t, []string{"203.0.113.9", "203.0.113.10", "2001:db8::2"}, addresses)

	want := []string{"198.18.9.0/24", "198.18.10.0/24", "198.18.10.0/25", "198.51.100.0/24", "2001:db8:1::/48", "2001:db8:a::/48"}
	for _, i := range []int{5, 2, 0, 4, 3, 1} {
		require.NoError(t, gw.BGPAnnounce(ctx, netip.MustParsePrefix(want[i]), netip.Addr{}))
	}
	paths, err := gw.BGPPrefixes(ctx)
	require.NoError(t, err)
	got := make([]string, 0, len(paths))
	for i := range paths {
		got = append(got, paths[i].Prefix.String())
	}
	assert.Equal(t, want, got)
}

// TestBGPVerbs_TheAnycastPrefixBelongsToItsOwner: no manual verb keeps the
// anycast prefix in BGP or takes it out, whatever its owner's gates say.
func TestBGPVerbs_TheAnycastPrefixBelongsToItsOwner(t *testing.T) {
	gw := speakerGateway(t)
	ctx := context.Background()
	owned := netip.MustParsePrefix("192.0.2.0/24")
	gw.config.Anycast = &AnycastConfig{Prefix: owned.String()}
	speaker, running := gw.BGPSpeaker()
	require.True(t, running)
	require.NoError(t, speaker.AddPath(ctx, unicastPath(owned, netip.Addr{})), "the owner announces on the speaker")

	var reserved *ErrBGPPrefixReserved
	for _, prefix := range []string{"192.0.2.0/24", "192.0.0.0/16", "192.0.2.128/25", "192.0.2.7/24"} {
		assert.ErrorAs(t, gw.BGPAnnounce(ctx, netip.MustParsePrefix(prefix), netip.Addr{}), &reserved, prefix)
	}
	assert.ErrorAs(t, gw.BGPWithdraw(ctx, owned), &reserved)
	assert.ErrorAs(t, gw.BGPWithdraw(ctx, netip.MustParsePrefix("192.0.2.7/24")), &reserved, "host bits name the same route")

	paths, err := gw.BGPPrefixes(ctx)
	require.NoError(t, err)
	require.Len(t, paths, 1, "no refused verb changed the RIB")
	assert.Equal(t, owned, paths[0].Prefix)

	require.NoError(t, gw.BGPAnnounce(ctx, bgpTestPrefix4, netip.Addr{}), "other prefixes stay manual")
	require.NoError(t, gw.BGPWithdraw(ctx, bgpTestPrefix4))

	gw.config.Anycast.Prefix = "not-a-prefix"
	var invalid *ErrAnycastConfigInvalid
	assert.ErrorAs(t, gw.BGPAnnounce(ctx, bgpTestPrefix4, netip.Addr{}), &invalid, "an unreadable section refuses")
}

func TestBGPVerbs_AProcessThatDoesNotHostTheSpeakerSaysSo(t *testing.T) {
	cfg := transitGatewayConfig(&fakeBGPServer{})
	cfg.HostedServices = []string{ServiceNAT}
	gw, err := NewGateway(cfg)
	require.NoError(t, err)
	for verb, err := range bgpVerbErrors(gw) {
		var notActive *ErrServiceNotActive
		if assert.ErrorAs(t, err, &notActive, verb) {
			assert.Equal(t, ServiceTransit, notActive.Service, verb)
		}
	}
}

func TestBGPVerbs_AnInvalidPrefixIsRefused(t *testing.T) {
	gw := speakerGateway(t)
	assert.ErrorIs(t, gw.BGPAnnounce(context.Background(), netip.Prefix{}, netip.Addr{}), bgp.ErrInvalidPrefix)
	assert.ErrorIs(t, gw.BGPWithdraw(context.Background(), netip.Prefix{}), bgp.ErrInvalidPrefix)
}

func TestSpeakerError_ASpeakerThatStopsUnderACallIsStopped(t *testing.T) {
	var stopped *ErrBGPSpeakerStopped
	assert.ErrorAs(t, speakerError(bgp.ErrSpeakerNotStarted), &stopped)
	assert.ErrorIs(t, speakerError(context.Canceled), context.Canceled)
	assert.NoError(t, speakerError(nil))
}
