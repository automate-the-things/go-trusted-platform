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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const systemTenant = "system"

// sharedNetwork is one host with ports of two tenants and of none, a patch
// between two ports of tenant-a, one from tenant-a to tenant-b, one between
// ports of no tenant, and an open tunnel on a port of tenant-a.
func sharedNetwork() Topology {
	patch := func(name, peer, tenantID string) Port {
		return Port{ID: "id-" + name, Name: name, Type: "patch", State: StateUp, Peer: peer, TenantID: tenantID}
	}
	return Build([]Host{{
		ID: "1", Name: "host-1", State: HostAnswering,
		Bridges: []Bridge{
			{ID: "b1", Name: "br-a", Counts: &Counts{Ports: 4, Flows: 9}, Ports: []Port{
				patch("a1", "a2", "tenant-a"),
				patch("a3", "b1", "tenant-a"),
				patch("n1", "n2", ""),
				{ID: "id-vx", Name: "vx", Type: "vxlan", State: StateUp, TenantID: "tenant-a"},
			}},
			{ID: "b2", Name: "br-b", Counts: &Counts{Ports: 2, Flows: 9}, Ports: []Port{
				patch("a2", "a1", "tenant-a"),
				patch("b1", "a3", "tenant-b"),
			}},
			{ID: "b3", Name: "br-c", Counts: &Counts{Ports: 1, Flows: 9}, Ports: []Port{patch("n2", "n1", "")}},
		},
		Tunnels: []Tunnel{{Kind: LinkTunnel, Protocol: "vxlan", Bridge: "br-a", Port: "vx",
			Local: addrOne, Remote: addrTwo, Segment: 42, State: StateUp}},
	}})
}

func portNames(topo Topology) []string {
	names := []string{}
	for _, h := range topo.Hosts {
		for _, b := range h.Bridges {
			for _, p := range b.Ports {
				names = append(names, p.Name)
			}
		}
	}
	return names
}

func TestFilter_TenantSeesItsOwnPorts(t *testing.T) {
	whole := sharedNetwork()
	view := Filter(whole, systemTenant, "tenant-a")

	assert.Equal(t, []string{"a1", "a3", "vx", "a2"}, portNames(view))
	require.Len(t, view.Hosts, 1)
	assert.Equal(t, "1", view.Hosts[0].ID)
	assert.Empty(t, view.Hosts[0].Name, "a tenant is given the host by its id")
	assert.Empty(t, view.Hosts[0].Tunnels)
	require.Len(t, view.Hosts[0].Bridges, 2)
	for _, b := range view.Hosts[0].Bridges {
		assert.Nil(t, b.Counts, "the counts tell of other tenants' ports")
	}

	// The link to tenant-b's port and the one between ports of no tenant
	// are not its own; no link carries an address.
	assert.Equal(t, []Link{
		{Kind: LinkPatch, State: StateUp, Ends: [2]End{
			{HostID: "1", Bridge: "br-a", Port: "a1"}, {HostID: "1", Bridge: "br-b", Port: "a2"}}},
		{Kind: LinkTunnel, Segment: 42, State: StateOpen, Ends: [2]End{
			{HostID: "1", Bridge: "br-a", Port: "vx"}, {}}},
	}, view.Links)

	// The whole network is not changed by a tenant's view of it.
	assert.Equal(t, sharedNetwork(), whole)

	// A tenant with nothing on the network sees no host.
	assert.Empty(t, Filter(whole, systemTenant, "tenant-c").Hosts)
}

func TestFilter_PortWithoutATenantIsTheSystemTenants(t *testing.T) {
	whole := sharedNetwork()

	assert.Equal(t, whole, Filter(whole, systemTenant, systemTenant))
	assert.Contains(t, portNames(Filter(whole, systemTenant, systemTenant)), "n1")

	for _, caller := range []string{"tenant-a", "tenant-b", ""} {
		view := Filter(whole, systemTenant, caller)
		assert.NotContains(t, portNames(view), "n1", "caller %q", caller)
		assert.NotContains(t, portNames(view), "n2", "caller %q", caller)
	}

	// With no system tenant configured nobody is it, a caller that names no
	// tenant least of all.
	unset := Filter(whole, "", "")
	assert.Empty(t, unset.Hosts)
	assert.Empty(t, unset.Links)
}
