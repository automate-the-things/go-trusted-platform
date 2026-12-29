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
	"cmp"
	"net/netip"
	"slices"
)

// Build joins the links of hosts from both of their ends: a patch port by its
// peer's name, a tunnel by the pair of its end addresses and its segment. A
// link of which one end is known is open.
func Build(hosts []Host) Topology {
	links := []Link{}
	for i := range hosts {
		links = append(links, patchLinks(&hosts[i])...)
	}
	links = append(links, tunnelLinks(hosts)...)
	slices.SortFunc(links, compareLinks)
	return Topology{Hosts: hosts, Links: links}
}

// LinksOf returns the links with an end on one of hosts.
func LinksOf(links []Link, hosts []Host) []Link {
	on := make(map[string]bool, len(hosts))
	for i := range hosts {
		on[hosts[i].ID] = true
	}
	return slices.DeleteFunc(slices.Clone(links), func(l Link) bool {
		return !on[l.Ends[0].HostID] && !on[l.Ends[1].HostID]
	})
}

// patchLinks joins the patch ports of one host. Two patch ports are a link
// only when each names the other, as the switch itself has it.
func patchLinks(host *Host) []Link {
	type patchEnd struct {
		end   End
		peer  string
		state State
	}
	var ends []patchEnd
	byName := map[string]patchEnd{}
	for _, b := range host.Bridges {
		for _, p := range b.Ports {
			if p.Type != typePatch {
				continue
			}
			e := patchEnd{end: End{HostID: host.ID, Bridge: b.Name, Port: p.Name}, peer: p.Peer, state: p.State}
			ends = append(ends, e)
			byName[p.Name] = e
		}
	}

	var links []Link
	joined := map[string]bool{}
	for _, e := range ends {
		if joined[e.end.Port] {
			continue
		}
		peer, found := byName[e.peer]
		if !found || peer.peer != e.end.Port || e.peer == e.end.Port {
			links = append(links, Link{Kind: LinkPatch, State: StateOpen,
				Ends: [2]End{e.end, {HostID: host.ID, Port: e.peer}}})
			continue
		}
		joined[e.peer] = true
		links = append(links, Link{Kind: LinkPatch, State: joinedState(e.state, peer.state),
			Ends: [2]End{e.end, peer.end}})
	}
	return links
}

// tunnelKey names one end of a tunnel; the other end's key has the two
// addresses the other way round.
type tunnelKey struct {
	protocol      string
	local, remote netip.Addr
	segment       uint32
}

// tunnelLinks joins the tunnels of all hosts.
func tunnelLinks(hosts []Host) []Link {
	type tunnelEnd struct {
		hostID string
		Tunnel
	}
	var ends []tunnelEnd
	waiting := map[tunnelKey][]int{}
	partner := map[int]int{}
	for i := range hosts {
		for _, t := range hosts[i].Tunnels {
			n := len(ends)
			ends = append(ends, tunnelEnd{hostID: hosts[i].ID, Tunnel: t})
			// An end with an unknown address matches nothing.
			if !t.Local.IsValid() || !t.Remote.IsValid() {
				continue
			}
			far := tunnelKey{t.Protocol, t.Remote, t.Local, t.Segment}
			if w := waiting[far]; len(w) > 0 {
				partner[w[0]] = n
				waiting[far] = w[1:]
				continue
			}
			near := tunnelKey{t.Protocol, t.Local, t.Remote, t.Segment}
			waiting[near] = append(waiting[near], n)
		}
	}

	second := make(map[int]bool, len(partner))
	for _, n := range partner {
		second[n] = true
	}
	var links []Link
	for n, e := range ends {
		if second[n] {
			continue
		}
		link := Link{Kind: e.Kind, Segment: e.Segment, State: StateOpen, Ends: [2]End{
			{HostID: e.hostID, Bridge: e.Bridge, Port: e.Port, Address: e.Local},
			{Address: e.Remote},
		}}
		if p, ok := partner[n]; ok {
			o := ends[p]
			link.State = joinedState(e.State, o.State)
			link.Ends[1] = End{HostID: o.hostID, Bridge: o.Bridge, Port: o.Port, Address: o.Local}
			if o.Kind == LinkOverlay {
				link.Kind = LinkOverlay
			}
		}
		links = append(links, link)
	}
	return links
}

// joinedState is the state of a link with two known ends.
func joinedState(a, b State) State {
	switch {
	case a == StateDown || b == StateDown:
		return StateDown
	case a == StateUp && b == StateUp:
		return StateUp
	default:
		return StateUnknown
	}
}

func compareLinks(a, b Link) int {
	return cmp.Or(
		cmp.Compare(a.Kind, b.Kind),
		compareEnds(a.Ends[0], b.Ends[0]),
		cmp.Compare(a.Segment, b.Segment),
		compareEnds(a.Ends[1], b.Ends[1]),
	)
}

func compareEnds(a, b End) int {
	return cmp.Or(
		cmp.Compare(a.HostID, b.HostID), cmp.Compare(a.Bridge, b.Bridge),
		cmp.Compare(a.Port, b.Port), a.Address.Compare(b.Address),
	)
}
