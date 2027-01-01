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
	"net/netip"
	"strings"
	"testing"
	"time"

	api "github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/server"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

// What GoBGP does with an export policy that admits a learned path only from a
// second prefix set, seen from the peers of a running session (#2610).

// gatedServer is the real GoBGP adapter with one change: an export prefix
// statement of the speaker accepts only paths the speaker originates, and a
// second statement beside it accepts the prefixes of learned.
type gatedServer struct {
	BGPServerInterface
	learned []PrefixMatch
	last    *api.SetPoliciesRequest
}

// SetPolicies installs the speaker's policy set with the second statements.
func (g *gatedServer) SetPolicies(ctx context.Context, req *api.SetPoliciesRequest) error {
	g.last = proto.Clone(req).(*api.SetPoliciesRequest)
	req = proto.Clone(req).(*api.SetPoliciesRequest)
	for _, policy := range req.Policies {
		if policy.Name != policyPrefixExport {
			continue
		}
		var gated []*api.Statement
		for _, statement := range policy.Statements {
			gated = append(gated, statement)
			set := statement.GetConditions().GetPrefixSet()
			if set == nil || !strings.HasSuffix(set.Name, familySuffixV4) {
				continue
			}
			second := proto.Clone(statement).(*api.Statement)
			second.Name += "-learned"
			second.Conditions.PrefixSet.Name += "-learned"
			statement.Conditions.RouteType = api.Conditions_ROUTE_TYPE_LOCAL
			req.DefinedSets = append(req.DefinedSets, prefixDefinedSet(second.Conditions.PrefixSet.Name, g.learned))
			gated = append(gated, second)
		}
		policy.Statements = gated
	}
	return g.BGPServerInterface.SetPolicies(ctx, req)
}

// admit replaces the prefixes of the second set.
func (g *gatedServer) admit(t *testing.T, prefixes ...string) {
	t.Helper()
	g.learned = nil
	for _, prefix := range prefixes {
		g.learned = append(g.learned, PrefixMatch{Prefix: netip.MustParsePrefix(prefix)})
	}
	require.NoError(t, g.SetPolicies(context.Background(), g.last))
}

// gatePeer is one far side of the node under test: it has its own loopback
// address, dials the node on port, and offers and takes everything.
func gatePeer(t *testing.T, asn uint32, address, routerID string, port uint16) *Speaker {
	t.Helper()
	cfg := transitConfig(asn, 64512, routerID, acceptEverything)
	cfg.ListenAddresses = []netip.Addr{netip.MustParseAddr(address)}
	cfg.SessionSource = netip.MustParseAddr(address)
	cfg.Neighbors[0].Address = loopback
	peer, _ := startOnFreePort(t, cfg, dialPort(port))
	require.NoError(t, peer.AddPeer(context.Background(), &cfg.Neighbors[0]))
	return peer
}

// TestExportGate_GoBGPAppliesAChangedPrefixSetToTheNextUpdateOnly pins three
// properties of GoBGP that an export gate rests on. The export policy holds
// for a configured peer and for one added at runtime, and a route-type
// condition tells the speaker's own paths from learned ones. A changed prefix
// set, however, sends and withdraws nothing by itself: GoBGP evaluates it for
// the next update of a path, or for the whole table on a soft reset.
func TestExportGate_GoBGPAppliesAChangedPrefixSetToTheNextUpdateOnly(t *testing.T) {
	const (
		own, ownOutside = "198.51.100.0/24", "203.0.113.0/24"
		first, second   = "198.18.1.0/24", "198.18.2.0/24"
	)
	ctx := context.Background()
	neighbor := func(asn uint32, address string) NeighborConfig {
		return NeighborConfig{
			Name: address, ASN: asn, Address: netip.MustParseAddr(address), PassiveMode: true,
			EnabledFamilies: []AddressFamily{AFamilyIPv4Unicast},
			Policy: PeerPolicyConfig{
				ImportAllow: []PrefixMatch{{Prefix: netip.MustParsePrefix("198.18.0.0/15"), MaxLength: 24}},
				ExportAllow: []PrefixMatch{
					{Prefix: netip.MustParsePrefix("198.18.0.0/15"), MaxLength: 24},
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
	var gate *gatedServer
	node, port := startOnFreePort(t, cfg, func() []SpeakerOption {
		gate = &gatedServer{BGPServerInterface: NewGoBGPServerAdapter(server.NewBgpServer())}
		return []SpeakerOption{WithBGPServer(gate)}
	})
	runtime := neighbor(65003, "127.0.0.4")
	for _, n := range []NeighborConfig{cfg.Neighbors[0], cfg.Neighbors[1], runtime} {
		require.NoError(t, node.AddPeer(ctx, &n))
	}
	feeder := gatePeer(t, 65001, "127.0.0.2", "192.0.2.2", port)
	peers := map[string]*Speaker{
		"configured peer":       gatePeer(t, 65002, "127.0.0.3", "192.0.2.3", port),
		"peer added at runtime": gatePeer(t, 65003, "127.0.0.4", "192.0.2.4", port),
	}
	for _, s := range []*Speaker{feeder, peers["configured peer"], peers["peer added at runtime"]} {
		require.Eventually(t, func() bool {
			state, err := s.GetPeerState(ctx, loopback)
			return err == nil && state == PeerStateEstablished
		}, sessionWait, 50*time.Millisecond, "the loopback session never established")
	}

	received := func(s *Speaker) []string {
		return ribEntries(t, s, api.TableType_TABLE_TYPE_ADJ_IN, AFamilyIPv4Unicast)
	}
	// fence originates one more route of the node and waits until every peer
	// has it. An update GoBGP had sent before then has arrived as well.
	fence := func(prefix string) {
		originate(t, node, prefix, "127.0.0.1")
		for _, s := range peers {
			waitForEntry(t, s, api.TableType_TABLE_TYPE_ADJ_IN, AFamilyIPv4Unicast, prefix)
		}
	}

	originate(t, feeder, first, "127.0.0.2")
	originate(t, feeder, second, "127.0.0.2")
	waitForEntry(t, node, api.TableType_TABLE_TYPE_GLOBAL, AFamilyIPv4Unicast, first)
	waitForEntry(t, node, api.TableType_TABLE_TYPE_GLOBAL, AFamilyIPv4Unicast, second)
	originate(t, node, ownOutside, "127.0.0.1")
	fence(own)
	for name, s := range peers {
		require.Equal(t, []string{own}, received(s),
			"%s: only the node's own route on the allowlist is sent while the second set is empty", name)
	}

	gate.admit(t, first, second)
	fence("198.51.100.1/32")
	for name, s := range peers {
		require.Equal(t, []string{own, "198.51.100.1/32"}, received(s),
			"%s: a prefix that enters the set is not sent by the change itself", name)
	}

	require.NoError(t, feeder.AddPath(ctx, &Path{
		Family: AFamilyIPv4Unicast, Prefix: netip.MustParsePrefix(first),
		NextHop: netip.MustParseAddr("127.0.0.2"), Origin: OriginEGP,
	}))
	for name, s := range peers {
		waitForEntry(t, s, api.TableType_TABLE_TYPE_ADJ_IN, AFamilyIPv4Unicast, first)
		require.NotContains(t, received(s), second, "%s: %s had no update since the set changed", name, second)
	}

	softResetOut := func() {
		require.NoError(t, node.server.ResetPeer(ctx, &api.ResetPeerRequest{
			Address: "all", Soft: true, Direction: api.ResetPeerRequest_DIRECTION_OUT,
		}))
	}
	softResetOut()
	for _, s := range peers {
		waitForEntry(t, s, api.TableType_TABLE_TYPE_ADJ_IN, AFamilyIPv4Unicast, second)
	}

	gate.admit(t, second)
	fence("198.51.100.2/32")
	for name, s := range peers {
		require.Contains(t, received(s), first, "%s: a prefix that leaves the set is not withdrawn by the change itself", name)
	}
	softResetOut()
	for name, s := range peers {
		require.Eventually(t, func() bool {
			return len(received(s)) == 4
		}, sessionWait, 50*time.Millisecond, "%s: a soft reset withdraws the prefix that left the set", name)
		require.Equal(t, []string{second, own, "198.51.100.1/32", "198.51.100.2/32"}, received(s), name)
	}
}
