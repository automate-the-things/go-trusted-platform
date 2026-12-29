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

package topology

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	addrOne   = netip.MustParseAddr("192.0.2.1")
	addrTwo   = netip.MustParseAddr("192.0.2.2")
	addrThree = netip.MustParseAddr("192.0.2.3")
)

func patchedHost(peerOfFabric string) Host {
	return Host{ID: "1", Bridges: []Bridge{
		{Name: "br-fabric", Ports: []Port{{Name: "patch-int", Type: "patch", State: StateUp, Peer: peerOfFabric}}},
		{Name: "br-int", Ports: []Port{{Name: "patch-fabric", Type: "patch", State: StateUp, Peer: "patch-int"}}},
	}}
}

func tunnelHost(id string, local, remote netip.Addr, segment uint32, state State) Host {
	return Host{ID: id, Tunnels: []Tunnel{{
		Kind: LinkTunnel, Protocol: "vxlan", Bridge: "br-int", Port: "vx-" + id,
		Local: local, Remote: remote, Segment: segment, State: state,
	}}}
}

func TestBuild_JoinsPatchPorts(t *testing.T) {
	topo := Build([]Host{patchedHost("patch-fabric")})

	assert.Equal(t, []Link{{
		Kind: LinkPatch, State: StateUp,
		Ends: [2]End{
			{HostID: "1", Bridge: "br-fabric", Port: "patch-int"},
			{HostID: "1", Bridge: "br-int", Port: "patch-fabric"},
		},
	}}, topo.Links)
}

func TestBuild_JoinsTunnelEnds(t *testing.T) {
	topo := Build([]Host{
		tunnelHost("1", addrOne, addrTwo, 42, StateUp),
		tunnelHost("2", addrTwo, addrOne, 42, StateDown),
	})

	// One link, and it is down because one of its ends is.
	assert.Equal(t, []Link{{
		Kind: LinkTunnel, Segment: 42, State: StateDown,
		Ends: [2]End{
			{HostID: "1", Bridge: "br-int", Port: "vx-1", Address: addrOne},
			{HostID: "2", Bridge: "br-int", Port: "vx-2", Address: addrTwo},
		},
	}}, topo.Links)
}

// The overlay's tunnel of two hosts is one link with both ends, whichever
// host is asked.
func TestBuild_TwoHostsOneOverlayLink(t *testing.T) {
	overlayHost := func(id string, local, remote netip.Addr) Host {
		host := tunnelHost(id, local, remote, 100012, StateUp)
		host.Tunnels[0].Kind = LinkOverlay
		return host
	}
	one, two := overlayHost("1", addrOne, addrTwo), overlayHost("2", addrTwo, addrOne)
	ends := [2]End{
		{HostID: "1", Bridge: "br-int", Port: "vx-1", Address: addrOne},
		{HostID: "2", Bridge: "br-int", Port: "vx-2", Address: addrTwo},
	}
	want := []Link{{Kind: LinkOverlay, Segment: 100012, State: StateUp, Ends: ends}}
	assert.Equal(t, want, Build([]Host{one, two}).Links)

	want[0].Ends = [2]End{ends[1], ends[0]}
	assert.Equal(t, want, Build([]Host{two, one}).Links)
}

// The pair of addresses alone does not make a link: the segment does too.
func TestBuild_TunnelsOfTwoSegmentsAreNotJoined(t *testing.T) {
	topo := Build([]Host{
		tunnelHost("1", addrOne, addrTwo, 42, StateUp),
		tunnelHost("2", addrTwo, addrOne, 43, StateUp),
	})
	require.Len(t, topo.Links, 2)
	assert.Equal(t, StateOpen, topo.Links[0].State)
	assert.Equal(t, StateOpen, topo.Links[1].State)
}

func TestBuild_OpenLink(t *testing.T) {
	t.Run("tunnel", func(t *testing.T) {
		topo := Build([]Host{tunnelHost("1", addrOne, addrThree, 42, StateUp)})
		assert.Equal(t, []Link{{
			Kind: LinkTunnel, Segment: 42, State: StateOpen,
			Ends: [2]End{
				{HostID: "1", Bridge: "br-int", Port: "vx-1", Address: addrOne},
				{Address: addrThree},
			},
		}}, topo.Links)
	})
	t.Run("patch port without its peer", func(t *testing.T) {
		host := patchedHost("")
		host.Bridges = host.Bridges[1:]
		assert.Equal(t, []Link{{
			Kind: LinkPatch, State: StateOpen,
			Ends: [2]End{
				{HostID: "1", Bridge: "br-int", Port: "patch-fabric"},
				{HostID: "1", Port: "patch-int"},
			},
		}}, Build([]Host{host}).Links)
	})
	t.Run("peer names another port", func(t *testing.T) {
		links := Build([]Host{patchedHost("elsewhere")}).Links
		require.Len(t, links, 2)
		assert.Equal(t, StateOpen, links[0].State)
		assert.Equal(t, StateOpen, links[1].State)
	})
}

// Port names are unique on one host only.
func TestBuild_PatchPortsOfTwoHostsAreNotJoined(t *testing.T) {
	one, two := patchedHost(""), patchedHost("patch-fabric")
	one.Bridges = one.Bridges[1:]
	two.ID, two.Bridges = "2", two.Bridges[:1]
	links := Build([]Host{one, two}).Links
	require.Len(t, links, 2)
	assert.Equal(t, StateOpen, links[0].State)
	assert.Equal(t, StateOpen, links[1].State)
}

func TestLinksOf_KeepsTheLinksOfAPagesHosts(t *testing.T) {
	topo := Build([]Host{
		tunnelHost("1", addrOne, addrTwo, 42, StateUp),
		tunnelHost("2", addrTwo, addrOne, 42, StateUp),
		tunnelHost("3", addrThree, addrOne, 42, StateUp),
	})
	require.Len(t, topo.Links, 2)
	links := LinksOf(topo.Links, topo.Hosts[1:2])
	require.Len(t, links, 1)
	assert.Equal(t, "2", links[0].Ends[1].HostID)
	assert.Empty(t, LinksOf(topo.Links, nil))
}
