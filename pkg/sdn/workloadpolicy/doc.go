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
//	TableVerdict:  a reply, or a packet an allow rule matches: egress goes on
//	               to TableIngress, ingress ends in the bridge's Terminal
//	TableIngress:  to the port's MAC and address -> conntrack -> TableVerdict
//	               anything else to the port     -> drop
//	               admitted from the port, to no instance port -> Terminal
//
// Admitted egress traffic passes TableIngress so that a packet between two
// instances of one bridge meets the policy of both ports. The tables are
// below 10 because the gateway pipeline's Terminal is goto_table:10 and
// OpenFlow only goes to a later table.
//
// A port with no allow rule has the two steering flows of table 0 and the
// two drops, and nothing else.
//
// Three kinds of traffic are outside what the compiled flows decide. ARP and
// IPv6 neighbour discovery are dropped at the port when it sends them or they
// are sent to its MAC. A broadcast or multicast frame of another port is not
// addressed to the port's MAC and is not steered to its policy. An admitted
// packet that the port sends in a group-addressed frame meets no other port's
// ingress policy.
package workloadpolicy
