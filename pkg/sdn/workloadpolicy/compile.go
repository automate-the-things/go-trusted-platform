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

package workloadpolicy

import (
	"errors"
	"fmt"
	"math/bits"
	"net/netip"
	"strconv"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy/zoneflows"
)

// CookieOwner is the owner id in the high 16 bits of the cookie of every
// flow of this package, next to the SDN API's 0xA9F1 and 0xA9F2. The 48 bits
// below it are the caller's.
const CookieOwner uint64 = 0xA9F3 << 48

// cookieOwnerMask selects the owner id of a cookie.
const cookieOwnerMask uint64 = 0xFFFF << 48

// The OpenFlow tables of this package. No other owner of a bridge uses
// tables 1 to 9, and they are below table 10, where the gateway pipeline
// takes over an admitted packet.
const (
	// TableEgress holds what a port sends to its own MAC and addresses.
	TableEgress = 4

	// TableVerdict decides a packet after conntrack, for both directions.
	TableVerdict = 5

	// TableIngress holds what is sent to a port to the port's addresses.
	TableIngress = 6
)

// tableSteer is the bridge's first table, shared with every other owner.
const tableSteer = 0

// Flow priorities.
const (
	// The steers outrank the zone flows (up to 2000), so that no zone allow
	// bypasses the port's policy, and stay below the port hold (65535). The
	// sender's policy is first when both ends are ports of the bridge.
	prioSteerEgress  = 30001
	prioSteerIngress = 30000

	prioSelf  = 300 // TableIngress: a port to its own MAC
	prioPin   = 200 // TableEgress, TableIngress: own addresses to conntrack
	prioReply = 200 // TableVerdict: replies
	prioAllow = 100 // TableVerdict: allow rules
	prioDrop  = 1   // TableEgress, TableIngress: default deny

	// prioHandOff is below prioDrop: what a port sends to another port of
	// this package must meet that port's drop first.
	prioHandOff = 0
)

// ErrNoConntrackZone is returned for conntrack zone 0, the datapath's
// default zone, in which the connections of a port are not its own.
var ErrNoConntrackZone = errors.New("workloadpolicy: a port needs a conntrack zone of its own, not zone 0")

// ErrInvalidCookie is returned for a cookie that does not carry CookieOwner.
type ErrInvalidCookie struct {
	Cookie string
}

// Error implements the error interface.
func (e ErrInvalidCookie) Error() string {
	return fmt.Sprintf("workloadpolicy: cookie %q does not carry owner 0x%x", e.Cookie, CookieOwner)
}

// Compile returns the flows that enforce p at its port: an admitted packet
// ends in t, the port's connections are tracked in conntrack zone zone, and
// every flow carries cookie, written in the hexadecimal form that the switch
// client reads. A rule that cannot be expressed exactly is an
// error, never a wider or a missing flow.
func Compile(p PortPolicy, t zoneflows.Terminal, zone uint16, cookie string) ([]zoneflows.FlowRule, error) {
	owned, err := strconv.ParseUint(cookie, 0, 64)
	if err != nil || owned&cookieOwnerMask != CookieOwner {
		return nil, ErrInvalidCookie{Cookie: cookie}
	}
	if zone == 0 {
		return nil, ErrNoConntrackZone
	}
	if err := p.Port.validate(); err != nil {
		return nil, err
	}

	c := compiler{
		port:     p.Port,
		from:     fmt.Sprintf("in_port=%d", p.Port.OFPort),
		to:       "dl_dst=" + p.Port.mac(),
		terminal: t.String(),
		zone:     zone,
		cookie:   fmt.Sprintf("0x%x", owned),
	}
	c.deny()
	allows, err := c.allows(p.Rules)
	if err != nil {
		return nil, err
	}
	if len(allows) > 0 {
		c.track()
		c.flows = append(c.flows, allows...)
	}
	return c.flows, nil
}

// compiler holds what the flows of one port share.
type compiler struct {
	port     PortRef
	from, to string // matches of a packet from the port, and to it
	terminal string
	zone     uint16
	cookie   string
	flows    []zoneflows.FlowRule
}

// rule returns a flow with the port's cookie.
func (c *compiler) rule(table, priority int, match, actions string) zoneflows.FlowRule {
	return zoneflows.FlowRule{Table: table, Priority: priority, Match: match, Actions: actions, Cookie: c.cookie}
}

func (c *compiler) add(table, priority int, match, actions string) {
	c.flows = append(c.flows, c.rule(table, priority, match, actions))
}

// deny adds the default deny of both directions.
func (c *compiler) deny() {
	c.add(tableSteer, prioSteerEgress, c.from, gotoTable(TableEgress))
	c.add(tableSteer, prioSteerIngress, c.to, gotoTable(TableIngress))
	c.add(TableEgress, prioDrop, c.from, "drop")
	c.add(TableIngress, prioDrop, c.to, "drop")
}

// track adds what every admitted connection needs: the port's own addresses
// go through conntrack, replies pass, and what the port may send to no port
// of this package goes on to the terminal.
func (c *compiler) track() {
	track := fmt.Sprintf("ct(table=%d,zone=%d)", TableVerdict, c.zone)
	for _, addr := range []netip.Addr{c.port.IPv4, c.port.IPv6} {
		if !addr.IsValid() {
			continue
		}
		f := familyOf(addr)
		c.add(TableEgress, prioPin, fmt.Sprintf("%s,dl_src=%s,%s,%s=%s", c.from, c.port.mac(), f.ip, f.src, addr), track)
		c.add(TableIngress, prioPin, fmt.Sprintf("%s,%s,%s=%s", c.to, f.ip, f.dst, addr), track)
	}

	// A packet from the port to its own MAC would match the verdicts of both
	// directions, in one zone, and never leave the tables.
	c.add(TableIngress, prioSelf, c.from+","+c.to, "drop")
	c.add(TableIngress, prioHandOff, c.from, c.terminal)

	// Replies only (+rpl): a conntrack entry outlives a policy change, so the
	// original direction is checked against the current rules every time.
	for _, d := range []Direction{Egress, Ingress} {
		side, next := c.side(d)
		for _, state := range []string{"+est", "+rel"} {
			c.add(TableVerdict, prioReply, fmt.Sprintf("ct_state=%s+rpl+trk,ct_zone=%d,%s", state, c.zone, side), next)
		}
	}
}

// side returns the match of the port's traffic in direction d and the action
// an admitted packet continues with.
func (c *compiler) side(d Direction) (match, next string) {
	if d == Egress {
		return c.from, gotoTable(TableIngress)
	}
	return c.to, c.terminal
}

// allows compiles the allow rules: one flow per peer and port match, each
// flow once. A peer of a family the port has no address of gives no flow.
func (c *compiler) allows(rules []Rule) ([]zoneflows.FlowRule, error) {
	var out []zoneflows.FlowRule
	seen := make(map[string]struct{})
	for i, r := range rules {
		if reason := r.validate(); reason != "" {
			return nil, ErrInvalidRule{Index: i, Reason: reason}
		}
		side, next := c.side(r.Direction)
		actions := fmt.Sprintf("ct(commit,zone=%d),%s", c.zone, next)
		for _, peer := range r.Peers {
			if !c.hasFamily(peer.Prefix.Addr()) {
				continue
			}
			base := fmt.Sprintf("ct_state=-rpl-inv+trk,ct_zone=%d,%s,%s", c.zone, side, peerMatch(r.Direction, peer))
			if r.Protocol != ProtocolAny {
				base += fmt.Sprintf(",nw_proto=%d", r.Protocol)
			}
			for _, ports := range portMatches(r.Ports) {
				match := base
				if ports != "" {
					match += ",tp_dst=" + ports
				}
				if _, dup := seen[match]; dup {
					continue
				}
				seen[match] = struct{}{}
				out = append(out, c.rule(TableVerdict, prioAllow, match, actions))
			}
		}
	}
	return out, nil
}

// hasFamily reports whether the port has an address of a's family.
func (c *compiler) hasFamily(a netip.Addr) bool {
	if a.Is4() {
		return c.port.IPv4.IsValid()
	}
	return c.port.IPv6.IsValid()
}

// family is how the match grammar names an IP family and its addresses.
type family struct {
	ip, src, dst string
}

func familyOf(a netip.Addr) family {
	if a.Is4() {
		return family{ip: "ip", src: "nw_src", dst: "nw_dst"}
	}
	return family{ip: "ipv6", src: "ipv6_src", dst: "ipv6_dst"}
}

// peerMatch matches the peer as the remote end of direction d. A prefix of
// length 0 is every address of its family.
func peerMatch(d Direction, peer Peer) string {
	f := familyOf(peer.Prefix.Addr())
	if peer.Prefix.Bits() == 0 {
		return f.ip
	}
	field := f.src
	if d == Egress {
		field = f.dst
	}
	return fmt.Sprintf("%s,%s=%s", f.ip, field, peer.Prefix.Masked())
}

// portMatches returns the tp_dst values, value or value/mask, that cover r
// exactly and without overlap. Every port is one empty value.
func portMatches(r PortRange) []string {
	if r == (PortRange{}) {
		return []string{""}
	}
	var out []string
	for first, last := uint32(r.First), uint32(r.Last); first <= last; {
		// The largest block that starts at first and ends by last.
		size := uint32(1) << min(bits.TrailingZeros32(first), bits.Len32(last-first+1)-1)
		if size == 1 {
			out = append(out, strconv.FormatUint(uint64(first), 10))
		} else {
			out = append(out, fmt.Sprintf("0x%04x/0x%04x", first, 0x10000-size))
		}
		first += size
	}
	return out
}

func gotoTable(table int) string {
	return fmt.Sprintf("goto_table:%d", table)
}
