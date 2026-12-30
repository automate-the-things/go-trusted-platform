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

// addressFamily holds the match names of one IP version.
type addressFamily struct {
	// ethType is the dl_type of the family's packets.
	ethType string

	// source and destination name the address fields.
	source, destination string
}

var (
	familyIPv4 = addressFamily{ethType: "0x0800", source: "nw_src", destination: "nw_dst"}
	familyIPv6 = addressFamily{ethType: "0x86dd", source: "ipv6_src", destination: "ipv6_dst"}
)

// familyOf returns the family of a validated address.
func familyOf(addr netip.Addr) addressFamily {
	if addr.Is4() {
		return familyIPv4
	}
	return familyIPv6
}

// natAddress renders an address for the nat() argument of a ct action, where
// an IPv6 address stands in brackets.
func natAddress(addr netip.Addr) string {
	if addr.Is4() {
		return addr.String()
	}
	return "[" + addr.String() + "]"
}

// servable reports whether a VIP or a backend can have the address: any IPv4
// address, or an IPv6 unicast address that can be routed. A link-local
// address means nothing without its interface (RFC 4007), and an
// IPv4-mapped address is not sent in a packet.
func servable(addr netip.Addr) bool {
	if addr.Is4() {
		return true
	}
	return addr.Is6() && !addr.Is4In6() && addr.Zone() == "" &&
		!addr.IsUnspecified() && !addr.IsLoopback() &&
		!addr.IsMulticast() && !addr.IsLinkLocalUnicast()
}

// validHairpinPrefix reports whether a hairpin prefix can match the source
// address of a packet: any IPv4 or IPv6 prefix but an IPv4-mapped one.
func validHairpinPrefix(prefix netip.Prefix) bool {
	return prefix.IsValid() && !prefix.Addr().Is4In6()
}
