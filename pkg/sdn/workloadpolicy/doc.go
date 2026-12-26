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

// Package workloadpolicy enforces the workload network policy at the port of
// each instance, deny by default in both directions.
//
// Compile turns the resolved policy of one port, a PortPolicy, into OpenFlow
// rules. It knows no selector: its peers are already addresses. A packet
// takes this path:
//
//	table 0:       from the port      -> TableEgress
//	               to the port's MAC  -> TableIngress
//	TableEgress:   own MAC and address as source -> conntrack -> TableVerdict
//	               anything else from the port   -> drop
//	TableVerdict:  a packet an allow rule matches, or a reply to one: egress
//	               goes on to TableIngress, ingress back to table 0, marked
//	TableIngress:  to the port's MAC and address -> conntrack -> TableVerdict
//	               anything else to the port     -> drop
//	               admitted from the port, to no instance port -> Terminal
//	table 0:       marked: the flows of the bridge's other owners, then Terminal
//
// Admitted egress traffic passes TableIngress so that a packet between two
// instances of one bridge meets the policy of both ports. The tables are
// below 10 because the gateway pipeline's Terminal is goto_table:10 and
// OpenFlow only goes to a later table.
//
// The steers of table 0 outrank the flows of the bridge's other owners, so a
// packet that the port's ingress policy admits is looked up there again with
// a mark in register 15 that the steers do not match. A drop of its sender, a
// quarantined port for example, or a deny between zones still holds.
//
// A reply passes only while a rule allows its connection: a rule that is
// removed ends the connections it allowed, in both directions. An ICMP error
// to the port comes from any router, so while the port has an egress rule it
// gets the errors of every connection it opened, a removed rule's included.
//
// A port with no allow rule has the two steering flows of table 0 and the
// two drops, and nothing else. A port with a rule also sends and gets ARP and
// IPv6 neighbour discovery, in which it speaks for its own addresses only.
//
// The ingress policy applies to a frame that has the port's MAC as
// destination when it enters the bridge. It does not see a frame that reaches
// the port another way: a broadcast, multicast or flooded frame, and a packet
// that the gateway pipeline routes, whose destination MAC is rewritten after
// table 0. An admitted packet that the port sends in a group-addressed frame
// meets no other port's ingress policy.
package workloadpolicy
