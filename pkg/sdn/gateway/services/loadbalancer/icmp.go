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

import (
	"fmt"
	"net/netip"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/modes"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy/zoneflows"
)

// Priorities of the ICMP error flows. No other flow of the load balancer
// matches ICMP, so they only have to be ordered among themselves and above
// the NAT diverts of table 20 and the miss of table 29.
const (
	// prioLBErrorDivert takes an ICMP error in table 20 through the hairpin
	// zone. It outranks every NAT divert (220 and below).
	prioLBErrorDivert = 240

	// prioLBErrorConn takes an error back from the hairpin zone through the
	// connection zone, in table 29.
	prioLBErrorConn = 210

	// prioLBErrorRelated forwards an error the connection zone related to a
	// VIP connection, in table 29.
	prioLBErrorRelated = 110

	// prioLBErrorDrop drops an error sent to a VIP that is about no known
	// connection, in table 29.
	prioLBErrorDrop = 90
)

// matchICMP selects ICMP over IPv4.
const matchICMP = "dl_type=0x0800,nw_proto=1"

// icmpErrorTypes are the ICMP types that report an error about a packet
// (RFC 792): destination unreachable, which includes fragmentation needed
// (RFC 1191), time exceeded and parameter problem. Source quench is
// deprecated (RFC 6633) and a redirect is about a link.
var icmpErrorTypes = []int{3, 11, 12}

// icmpErrorRules returns the flows that translate an ICMP error about a VIP
// connection and send it to the end it is meant for (RFC 5508).
//
// The header of an error names no port; the packet it quotes names the
// connection. Conntrack looks the quoted packet up in the zone it is given
// and translates the header and the quoted packet together:
//
//   - the hairpin zone first, which translates the backend's error about a
//     hairpin connection and misses every other;
//   - the connection zone, where an error from the client's side relates to
//     the request direction (+rel-rpl) and one from the backend's side to
//     the reply direction (+rel+rpl);
//   - for the request direction the hairpin zone once more, for the
//     connection's source NAT.
//
// The lookups carry the commit flag because the kernel translates a packet
// related in the request direction only then. The flag stores nothing here:
// conntrack never makes an entry for an ICMP error, so every flow with it
// matches one error type. An error about no VIP connection takes the
// table 29 miss back to the gate, marked, as the host's own traffic.
func (s *Service) icmpErrorRules() []zoneflows.FlowRule {
	var rules []zoneflows.FlowRule
	for _, icmpType := range icmpErrorTypes {
		match := fmt.Sprintf("%s,icmp_type=%d", matchICMP, icmpType)
		rules = append(rules,
			zoneflows.FlowRule{
				Table:    int(modes.TableCTGate),
				Priority: prioLBErrorDivert,
				Match:    replyMarkClear + "," + match,
				Actions: fmt.Sprintf("%s,ct(commit,table=%d,zone=%d,nat)",
					replyMarkSet, modes.TableLBReply, s.hairpinZone),
			},
			zoneflows.FlowRule{
				Table:    int(modes.TableLBReply),
				Priority: prioLBErrorConn,
				Match:    fmt.Sprintf("ct_zone=%d,%s", s.hairpinZone, match),
				Actions:  fmt.Sprintf("ct(commit,table=%d,zone=%d,nat)", modes.TableLBReply, s.connectionZone),
			},
			zoneflows.FlowRule{
				Table:    int(modes.TableLBReply),
				Priority: prioLBErrorRelated,
				Match:    fmt.Sprintf("ct_zone=%d,ct_state=+rel-rpl+trk,%s", s.connectionZone, match),
				Actions:  fmt.Sprintf("ct(commit,table=%d,zone=%d,nat)", modes.TableMACLearning, s.hairpinZone),
			},
		)
	}
	return append(rules, zoneflows.FlowRule{
		Table:    int(modes.TableLBReply),
		Priority: prioLBErrorRelated,
		Match:    fmt.Sprintf("ct_zone=%d,ct_state=+rel+rpl+trk,%s", s.connectionZone, matchICMP),
		Actions:  fmt.Sprintf("goto_table:%d", modes.TableMACLearning),
	})
}

// icmpErrorDropRule drops an error sent to address that the connection zone
// related to no connection. The flow names no port, so every VIP on one
// address has the same one.
func (s *Service) icmpErrorDropRule(address netip.Addr) zoneflows.FlowRule {
	return zoneflows.FlowRule{
		Table:    int(modes.TableLBReply),
		Priority: prioLBErrorDrop,
		Match:    fmt.Sprintf("ct_zone=%d,%s,nw_dst=%s", s.connectionZone, matchICMP, address),
		Actions:  "drop",
	}
}

// withoutSharedDropLocked returns the flows of the VIP key without its error
// drop when another VIP on the same address still needs that flow. The
// caller holds s.mu.
func (s *Service) withoutSharedDropLocked(key vipKey, flows []zoneflows.FlowRule) []zoneflows.FlowRule {
	shared := false
	for other := range s.vips {
		if other != key && other.addr == key.addr {
			shared = true
			break
		}
	}
	if !shared {
		return flows
	}
	drop := s.icmpErrorDropRule(key.addr)
	own := make([]zoneflows.FlowRule, 0, len(flows))
	for _, flow := range flows {
		if flow.Table != drop.Table || flow.Priority != drop.Priority || flow.Match != drop.Match {
			own = append(own, flow)
		}
	}
	return own
}
