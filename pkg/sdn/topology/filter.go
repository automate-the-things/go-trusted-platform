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

	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant"
)

// Filter returns what the caller's tenant may see of t. The system tenant
// sees all of it. Any other tenant sees the ports that carry its id, their
// bridges without the counts, their hosts by id alone, and the links whose
// known ends are all its own ports, without an address. A port that names no
// tenant is the system tenant's, so a caller with no tenant sees nothing.
// t is not changed.
func Filter(t Topology, systemTenantID, callerTenantID string) Topology {
	if tenant.IsSystemTenant(systemTenantID, callerTenantID) {
		return t
	}
	view := Topology{Hosts: []Host{}, Links: []Link{}}
	if callerTenantID == "" {
		return view
	}

	own := map[End]bool{}
	for _, h := range t.Hosts {
		host := Host{ID: h.ID, State: h.State, ReadAt: h.ReadAt}
		for _, b := range h.Bridges {
			bridge := Bridge{ID: b.ID, Name: b.Name}
			for _, p := range b.Ports {
				if p.TenantID != callerTenantID {
					continue
				}
				bridge.Ports = append(bridge.Ports, p)
				own[End{HostID: h.ID, Bridge: b.Name, Port: p.Name}] = true
			}
			if len(bridge.Ports) > 0 {
				host.Bridges = append(host.Bridges, bridge)
			}
		}
		if len(host.Bridges) > 0 {
			view.Hosts = append(view.Hosts, host)
		}
	}

	for _, l := range t.Links {
		l.Ends[0].Address, l.Ends[1].Address = netip.Addr{}, netip.Addr{}
		if !own[l.Ends[0]] || (l.State != StateOpen && !own[l.Ends[1]]) {
			continue
		}
		view.Links = append(view.Links, l)
	}
	return view
}
