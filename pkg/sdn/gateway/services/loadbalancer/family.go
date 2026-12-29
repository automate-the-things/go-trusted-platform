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

package loadbalancer

import "net/netip"

// flowFamily holds the names the flows of one address family match on.
type flowFamily struct {
	// ethType is the Ethernet type match.
	ethType string

	// source and destination are the names of the address matches.
	source      string
	destination string
}

// The match names of each family.
var (
	flowFamilyIPv4 = flowFamily{ethType: "dl_type=0x0800", source: "nw_src", destination: "nw_dst"}
	flowFamilyIPv6 = flowFamily{ethType: "dl_type=0x86dd", source: "ipv6_src", destination: "ipv6_dst"}
)

// flowFamilyOf returns the match names for the family of addr.
func flowFamilyOf(addr netip.Addr) flowFamily {
	if addr.Is4() {
		return flowFamilyIPv4
	}
	return flowFamilyIPv6
}

// natAddress renders addr as the nat() action takes it: an IPv6 address is
// in brackets.
func natAddress(addr netip.Addr) string {
	if addr.Is4() {
		return addr.String()
	}
	return "[" + addr.String() + "]"
}

// sameFamily reports whether a and b are addresses of one family.
func sameFamily(a, b netip.Addr) bool {
	return a.Is4() == b.Is4()
}

// usableAddress reports whether addr can be a VIP or a backend: an IPv4
// address, or an IPv6 unicast address that can be routed. A link-local
// address or one with a zone means nothing without its interface, which a
// VIP does not have, and an IPv4-mapped address is not sent in a packet.
func usableAddress(addr netip.Addr) bool {
	if addr.Is4() {
		return true
	}
	return addr.Is6() && !addr.Is4In6() && addr.Zone() == "" && addr.IsGlobalUnicast()
}
