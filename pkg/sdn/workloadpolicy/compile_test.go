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
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy/zoneflows"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/zone"
)

const testZone uint16 = 7

var testCookie = fmt.Sprintf("0x%x", CookieOwner|0x500000001)

func testPort() PortRef {
	return PortRef{
		Bridge:        "br-test",
		OFPort:        5,
		MAC:           [6]byte{0x02, 0, 0, 0, 0, 0x05},
		IPv4:          netip.MustParseAddr("192.0.2.5"),
		IPv6:          netip.MustParseAddr("2001:db8::5"),
		TenantNetwork: 100001,
	}
}

func peers(prefixes ...string) []Peer {
	out := make([]Peer, 0, len(prefixes))
	for _, p := range prefixes {
		out = append(out, Peer{Prefix: netip.MustParsePrefix(p)})
	}
	return out
}

// mustCompile compiles rules for testPort and checks that the switch client
// accepts every flow and that no two flows replace each other.
func mustCompile(t *testing.T, terminal zoneflows.Terminal, rules ...Rule) []zoneflows.FlowRule {
	t.Helper()
	flows, err := Compile(PortPolicy{Port: testPort(), Rules: rules}, terminal, testZone, testCookie)
	require.NoError(t, err)
	seen := make(map[string]bool, len(flows))
	for _, f := range flows {
		require.NoError(t, ovs.ValidateFlowMod(&ovs.FlowMod{
			Table: f.Table, Priority: f.Priority, Match: f.Match, Actions: f.Actions, Cookie: f.Cookie,
		}), "%+v", f)
		match, err := ovs.CanonicalMatch(f.Match)
		require.NoError(t, err)
		key := fmt.Sprintf("%d/%d/%s", f.Table, f.Priority, match)
		require.False(t, seen[key], "two flows with one identity: %+v", f)
		seen[key] = true
	}
	return flows
}

func inTable(flows []zoneflows.FlowRule, table int) []zoneflows.FlowRule {
	var out []zoneflows.FlowRule
	for _, f := range flows {
		if f.Table == table {
			out = append(out, f)
		}
	}
	return out
}

// verdicts returns "match -> actions" of the allow flows, without the prefix
// every one of them shares, which it asserts.
func verdicts(t *testing.T, flows []zoneflows.FlowRule) []string {
	t.Helper()
	const prefix = "ct_state=-rpl-inv+trk,ct_zone=7,"
	var out []string
	for _, f := range inTable(flows, TableVerdict) {
		if strings.Contains(f.Match, "+rpl") {
			continue
		}
		require.True(t, strings.HasPrefix(f.Match, prefix), f.Match)
		out = append(out, strings.TrimPrefix(f.Match, prefix)+" -> "+f.Actions)
	}
	return out
}

func TestCompile_DefaultDenyBothDirections(t *testing.T) {
	want := []zoneflows.FlowRule{
		{Table: 0, Priority: prioSteerEgress, Match: "reg15=0,in_port=5", Actions: "goto_table:4", Cookie: testCookie},
		{Table: 0, Priority: prioSteerIngress, Match: "reg15=0,dl_dst=02:00:00:00:00:05", Actions: "goto_table:6", Cookie: testCookie},
		{Table: TableEgress, Priority: prioDrop, Match: "in_port=5", Actions: "drop", Cookie: testCookie},
		{Table: TableIngress, Priority: prioDrop, Match: "dl_dst=02:00:00:00:00:05", Actions: "drop", Cookie: testCookie},
	}
	for name, rules := range map[string][]Rule{
		"no rule":                     nil,
		"a rule whose peers are none": {{Direction: Egress, Protocol: ProtocolTCP}},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, want, mustCompile(t, zoneflows.TerminalNormal, rules...))
		})
	}

	// A packet between two ports of the bridge matches both steers: the
	// sender's policy must come first.
	assert.Greater(t, prioSteerEgress, prioSteerIngress)

	t.Run("a family the port has no address of", func(t *testing.T) {
		port := testPort()
		port.IPv6 = netip.Addr{}
		flows, err := Compile(PortPolicy{Port: port, Rules: []Rule{{Direction: Ingress, Peers: peers("2001:db8::/64")}}},
			zoneflows.TerminalNormal, testZone, testCookie)
		require.NoError(t, err)
		assert.Equal(t, want, flows)
	})
}

func TestCompile_AllowRule(t *testing.T) {
	const (
		in  = "dl_dst=02:00:00:00:00:05,"
		out = "in_port=5,"
	)
	for _, terminal := range []zoneflows.Terminal{"", zoneflows.TerminalNormal, zoneflows.TerminalGatewayPipeline} {
		const toTerminal = " -> ct(commit,zone=7),load:1->NXM_NX_REG15[],resubmit(,0)"
		const toIngress = " -> ct(commit,zone=7),goto_table:6"
		tests := []struct {
			name string
			rule Rule
			want []string
		}{
			{
				name: "ingress, one port",
				rule: Rule{Direction: Ingress, Peers: peers("192.0.2.9/32"), Protocol: ProtocolTCP, Ports: PortRange{443, 443}},
				want: []string{in + "ip,nw_src=192.0.2.9/32,nw_proto=6,tp_dst=443" + toTerminal},
			},
			{
				name: "egress, one port",
				rule: Rule{Direction: Egress, Peers: peers("192.0.2.9/32"), Protocol: ProtocolUDP, Ports: PortRange{53, 53}},
				want: []string{out + "ip,nw_dst=192.0.2.9/32,nw_proto=17,tp_dst=53" + toIngress},
			},
			{
				name: "each peer of each family, once",
				rule: Rule{Direction: Ingress, Peers: peers("192.0.2.9/32", "2001:db8::9/128", "192.0.2.9/32"), Protocol: ProtocolSCTP},
				want: []string{
					in + "ip,nw_src=192.0.2.9/32,nw_proto=132" + toTerminal,
					in + "ipv6,ipv6_src=2001:db8::9/128,nw_proto=132" + toTerminal,
				},
			},
			{
				name: "port range",
				rule: Rule{Direction: Ingress, Peers: peers("192.0.2.0/24"), Protocol: ProtocolTCP, Ports: PortRange{1000, 1010}},
				want: []string{
					in + "ip,nw_src=192.0.2.0/24,nw_proto=6,tp_dst=0x03e8/0xfff8" + toTerminal,
					in + "ip,nw_src=192.0.2.0/24,nw_proto=6,tp_dst=0x03f0/0xfffe" + toTerminal,
					in + "ip,nw_src=192.0.2.0/24,nw_proto=6,tp_dst=1010" + toTerminal,
				},
			},
			{
				name: "any protocol, any address, host bits cleared",
				rule: Rule{Direction: Egress, Peers: peers("0.0.0.0/0", "2001:db8::9/64")},
				want: []string{
					out + "ip" + toIngress,
					out + "ipv6,ipv6_dst=2001:db8::/64" + toIngress,
				},
			},
		}
		for _, tt := range tests {
			t.Run(tt.name+" to "+terminal.String(), func(t *testing.T) {
				flows := mustCompile(t, terminal, tt.rule)
				assert.Equal(t, tt.want, verdicts(t, flows))

				// An admitted packet that no other owner decides ends in the
				// terminal, above a table miss.
				assert.Contains(t, flows, zoneflows.FlowRule{
					Table: 0, Priority: prioAdmitted, Match: "reg15=1,dl_dst=02:00:00:00:00:05", Actions: terminal.String(), Cookie: testCookie,
				})

				// Admitted egress traffic to no instance port ends in the
				// terminal, below every port's drop.
				assert.Contains(t, flows, zoneflows.FlowRule{
					Table: TableIngress, Priority: prioHandOff, Match: "in_port=5", Actions: terminal.String(), Cookie: testCookie,
				})
				assert.Less(t, prioHandOff, prioDrop)
			})
		}
	}

	t.Run("two rules that overlap give one flow", func(t *testing.T) {
		rule := Rule{Direction: Ingress, Peers: peers("192.0.2.9/32"), Protocol: ProtocolTCP}
		assert.Len(t, verdicts(t, mustCompile(t, zoneflows.TerminalNormal, rule, rule)), 1)
	})

	t.Run("gotos go to a later table", func(t *testing.T) {
		flows := mustCompile(t, zoneflows.TerminalGatewayPipeline,
			Rule{Direction: Ingress, Peers: peers("192.0.2.0/24")}, Rule{Direction: Egress, Peers: peers("192.0.2.0/24")})
		for _, f := range flows {
			if _, target, ok := strings.Cut(f.Actions, "goto_table:"); ok {
				n, err := strconv.Atoi(target)
				require.NoError(t, err)
				assert.Greater(t, n, f.Table, "%+v", f)
			}
		}
	})

	t.Run("refused", func(t *testing.T) {
		peer := peers("192.0.2.9/32")
		for name, rule := range map[string]Rule{
			"no direction":          {Peers: peer},
			"unknown direction":     {Direction: 3, Peers: peer},
			"ports of any protocol": {Direction: Ingress, Peers: peer, Ports: PortRange{80, 80}},
			"ports of ICMP":         {Direction: Ingress, Peers: peer, Protocol: ProtocolICMP, Ports: PortRange{80, 80}},
			"inverted range":        {Direction: Ingress, Peers: peer, Protocol: ProtocolTCP, Ports: PortRange{81, 80}},
			"range from port 0":     {Direction: Ingress, Peers: peer, Protocol: ProtocolTCP, Ports: PortRange{0, 80}},
			"zero peer":             {Direction: Ingress, Peers: []Peer{{}}},
			"IPv4-mapped IPv6 peer": {Direction: Ingress, Peers: peers("::ffff:192.0.2.9/128")},
		} {
			t.Run(name, func(t *testing.T) {
				flows, err := Compile(PortPolicy{Port: testPort(), Rules: []Rule{{Direction: Ingress, Peers: peer}, rule}},
					zoneflows.TerminalNormal, testZone, testCookie)
				var invalid ErrInvalidRule
				require.ErrorAs(t, err, &invalid)
				assert.Equal(t, 1, invalid.Index)
				assert.Contains(t, err.Error(), "invalid rule 1")
				assert.Nil(t, flows)
			})
		}
	})
}

// replies returns "match -> actions" of the reply flows.
func replies(flows []zoneflows.FlowRule) []string {
	var out []string
	for _, f := range inTable(flows, TableVerdict) {
		if strings.Contains(f.Match, "+rpl") {
			out = append(out, f.Match+" -> "+f.Actions)
		}
	}
	return out
}

// A reply passes only while a rule allows its connection, so that a removed
// rule ends what it let in.
func TestCompile_RepliesFollowTheirRule(t *testing.T) {
	const (
		est   = "ct_state=+est+rpl+trk,ct_zone=7,"
		rel   = "ct_state=+rel+rpl+trk,ct_zone=7,"
		from  = "in_port=5,"
		to    = "dl_dst=02:00:00:00:00:05,"
		toIn  = " -> goto_table:6"
		again = " -> load:1->NXM_NX_REG15[],resubmit(,0)"
	)
	in := Rule{Direction: Ingress, Peers: peers("192.0.2.9/32"), Protocol: ProtocolTCP, Ports: PortRange{443, 443}}
	out := Rule{Direction: Egress, Peers: peers("2001:db8::9/128"), Protocol: ProtocolUDP}
	inReplies := []string{
		est + from + "ip,nw_dst=192.0.2.9/32,nw_proto=6,tp_src=443" + toIn,
		rel + from + "ip,nw_dst=192.0.2.9/32,nw_proto=1" + toIn,
	}
	outReplies := []string{
		est + to + "ipv6,ipv6_src=2001:db8::9/128,nw_proto=17" + again,
		rel + to + "ipv6,nw_proto=58" + again,
	}
	compile := func(rules ...Rule) []string {
		return replies(mustCompile(t, zoneflows.TerminalNormal, rules...))
	}
	assert.Equal(t, append(append([]string{}, inReplies...), outReplies...), compile(in, out))
	assert.Equal(t, outReplies, compile(out), "the ingress rule is removed")
	assert.Equal(t, inReplies, compile(in), "the egress rule is removed")
	assert.Greater(t, prioReply, prioAllow)
}

// A port with a rule resolves its neighbours, for its own addresses only.
func TestCompile_NeighbourResolution(t *testing.T) {
	const (
		from  = "in_port=5,dl_src=02:00:00:00:00:05,"
		to    = "dl_dst=02:00:00:00:00:05,"
		again = "load:1->NXM_NX_REG15[],resubmit(,0)"
	)
	neighbours := func(flows []zoneflows.FlowRule, table int) []string {
		var out []string
		for _, f := range inTable(flows, table) {
			if f.Priority == prioNeigh {
				out = append(out, f.Match+" -> "+f.Actions)
			}
		}
		return out
	}
	rule := Rule{Direction: Egress, Peers: peers("192.0.2.9/32")}
	flows := mustCompile(t, zoneflows.TerminalNormal, rule)
	assert.Equal(t, []string{
		from + "arp,arp_spa=192.0.2.5,arp_sha=02:00:00:00:00:05 -> goto_table:6",
		from + "icmp6,icmpv6_type=135,icmpv6_code=0,ipv6_src=2001:db8::5 -> goto_table:6",
		from + "icmp6,icmpv6_type=136,icmpv6_code=0,ipv6_src=2001:db8::5,nd_target=2001:db8::5 -> goto_table:6",
	}, neighbours(flows, TableEgress))
	assert.Equal(t, []string{
		to + "arp,arp_tpa=192.0.2.5 -> " + again,
		to + "icmp6,icmpv6_type=135,icmpv6_code=0,ipv6_dst=2001:db8::5,nd_target=2001:db8::5 -> " + again,
		to + "icmp6,icmpv6_type=136,icmpv6_code=0,ipv6_dst=2001:db8::5 -> " + again,
	}, neighbours(flows, TableIngress))
	assert.Greater(t, prioNeigh, prioPin)
	assert.Greater(t, prioSelf, prioNeigh)

	port := testPort()
	port.IPv6 = netip.Addr{}
	v4, err := Compile(PortPolicy{Port: port, Rules: []Rule{rule}}, zoneflows.TerminalNormal, testZone, testCookie)
	require.NoError(t, err)
	assert.Len(t, neighbours(v4, TableEgress), 1)
	assert.Len(t, neighbours(v4, TableIngress), 1)
}

// An admitted packet is looked up in table 0 again, past the steers, so that
// a drop of its sender by another owner of the bridge still holds.
func TestCompile_AdmittedPacketMeetsOtherOwners(t *testing.T) {
	flows := mustCompile(t, zoneflows.TerminalGatewayPipeline,
		Rule{Direction: Ingress, Peers: peers("192.0.2.0/24", "2001:db8::/64")}, Rule{Direction: Egress, Peers: peers("192.0.2.0/24")})
	for _, f := range flows {
		toPort := strings.Contains(f.Match, "dl_dst=02:00:00:00:00:05")
		switch {
		case f.Table == 0 && f.Priority == prioAdmitted:
			assert.True(t, strings.HasPrefix(f.Match, "reg15=1,"), "%+v", f)
		case f.Table == 0:
			assert.True(t, strings.HasPrefix(f.Match, "reg15=0,"), "%+v", f)
		case toPort:
			assert.NotContains(t, f.Actions, "goto_table:10", "%+v", f)
			assert.NotContains(t, f.Actions, "normal", "%+v", f)
		}
	}
}

// A tagged frame that is admitted also matches the zone mark flow of the
// gateway's firewall. Equal priorities would leave the choice to the switch.
func TestCompile_AdmittedTaggedFrameEndsInTerminal(t *testing.T) {
	zones := []zone.ZoneConfig{{Name: zone.ZoneControlPlane}}
	marks := inTable(zoneflows.CompileStatefulMatrixRules(zoneflows.MatrixRuleConfig{
		Matrix:         zone.CompileMatrix(zones),
		Zones:          zones,
		NetworksByZone: map[zone.Zone]zoneflows.NetworkSummary{zone.ZoneControlPlane: {VLAN: 100, Subnet: "192.0.2.0/24"}},
		DefaultPolicy:  "deny",
	}, map[zone.Zone]uint16{zone.ZoneControlPlane: 11}), 0)
	require.Len(t, marks, 1)

	admitted := 0
	for _, f := range inTable(mustCompile(t, zoneflows.TerminalNormal, Rule{Direction: Ingress, Peers: peers("192.0.2.0/24")}), 0) {
		if strings.HasPrefix(f.Match, "reg15=1,") {
			admitted++
			assert.Greater(t, f.Priority, marks[0].Priority)
		}
	}
	assert.Equal(t, 1, admitted)
}

// withoutNeighbours leaves out what TestCompile_NeighbourResolution asserts.
func withoutNeighbours(flows []zoneflows.FlowRule) []zoneflows.FlowRule {
	var out []zoneflows.FlowRule
	for _, f := range flows {
		if f.Priority != prioNeigh {
			out = append(out, f)
		}
	}
	return out
}

func TestCompile_SourcePinnedToPort(t *testing.T) {
	flows := mustCompile(t, zoneflows.TerminalNormal, Rule{Direction: Egress, Peers: peers("0.0.0.0/0", "::/0")})

	assert.Equal(t, []zoneflows.FlowRule{
		{Table: TableEgress, Priority: prioDrop, Match: "in_port=5", Actions: "drop", Cookie: testCookie},
		{Table: TableEgress, Priority: prioPin, Match: "in_port=5,dl_src=02:00:00:00:00:05,ip,nw_src=192.0.2.5",
			Actions: "ct(table=5,zone=7)", Cookie: testCookie},
		{Table: TableEgress, Priority: prioPin, Match: "in_port=5,dl_src=02:00:00:00:00:05,ipv6,ipv6_src=2001:db8::5",
			Actions: "ct(table=5,zone=7)", Cookie: testCookie},
	}, withoutNeighbours(inTable(flows, TableEgress)))
	assert.Greater(t, prioPin, prioDrop)

	// Nothing but an own address is delivered to the port, and a packet the
	// port sends to itself, which would match both directions, is dropped.
	assert.Equal(t, []zoneflows.FlowRule{
		{Table: TableIngress, Priority: prioDrop, Match: "dl_dst=02:00:00:00:00:05", Actions: "drop", Cookie: testCookie},
		{Table: TableIngress, Priority: prioPin, Match: "dl_dst=02:00:00:00:00:05,ip,nw_dst=192.0.2.5",
			Actions: "ct(table=5,zone=7)", Cookie: testCookie},
		{Table: TableIngress, Priority: prioPin, Match: "dl_dst=02:00:00:00:00:05,ipv6,ipv6_dst=2001:db8::5",
			Actions: "ct(table=5,zone=7)", Cookie: testCookie},
		{Table: TableIngress, Priority: prioSelf, Match: "in_port=5,dl_dst=02:00:00:00:00:05", Actions: "drop", Cookie: testCookie},
		{Table: TableIngress, Priority: prioHandOff, Match: "in_port=5", Actions: "normal", Cookie: testCookie},
	}, withoutNeighbours(inTable(flows, TableIngress)))
	assert.Greater(t, prioSelf, prioPin)

	for name, change := range map[string]func(*PortRef){
		"no OpenFlow port":       func(p *PortRef) { p.OFPort = 0 },
		"reserved OpenFlow port": func(p *PortRef) { p.OFPort = 0xfffffffe },
		"no MAC":                 func(p *PortRef) { p.MAC = [6]byte{} },
		"group MAC":              func(p *PortRef) { p.MAC[0] = 0x01 },
		"IPv6 address as IPv4":   func(p *PortRef) { p.IPv4 = p.IPv6 },
		"unspecified IPv4":       func(p *PortRef) { p.IPv4 = netip.IPv4Unspecified() },
		"IPv4 address as IPv6":   func(p *PortRef) { p.IPv6 = p.IPv4 },
		"IPv4-mapped IPv6":       func(p *PortRef) { p.IPv6 = netip.MustParseAddr("::ffff:192.0.2.5") },
		"IPv6 with a zone":       func(p *PortRef) { p.IPv6 = netip.MustParseAddr("fe80::5%eth0") },
		"multicast IPv6":         func(p *PortRef) { p.IPv6 = netip.MustParseAddr("ff02::1") },
	} {
		t.Run(name, func(t *testing.T) {
			port := testPort()
			change(&port)
			flows, err := Compile(PortPolicy{Port: port}, zoneflows.TerminalNormal, testZone, testCookie)
			var invalid ErrInvalidPort
			require.ErrorAs(t, err, &invalid)
			assert.Equal(t, port, invalid.Port)
			assert.Contains(t, err.Error(), "br-test")
			assert.Nil(t, flows)
		})
	}
}

func TestCompile_OnlyOwnTablesAndCookie(t *testing.T) {
	flows := mustCompile(t, zoneflows.TerminalGatewayPipeline,
		Rule{Direction: Ingress, Peers: peers("192.0.2.0/24", "2001:db8::/64"), Protocol: ProtocolTCP, Ports: PortRange{1, 65535}},
		Rule{Direction: Egress, Peers: peers("0.0.0.0/0", "::/0")},
	)
	for _, f := range flows {
		assert.Contains(t, []int{0, TableEgress, TableVerdict, TableIngress}, f.Table, "%+v", f)
		cookie, err := strconv.ParseUint(f.Cookie, 0, 64)
		require.NoError(t, err)
		assert.Equal(t, CookieOwner, cookie&cookieOwnerMask, "%+v", f)
	}

	// The owner differs from the SDN API's, and leaves the low half of the
	// cookie to a generation.
	assert.NotEqual(t, ovs.APIFlowCookieOwner, CookieOwner)
	_, err := ovs.NewGenerationCookie(CookieOwner)
	require.NoError(t, err)

	// The bit that marks a port hold is clear, so that a delete that spares
	// the hold does not spare these flows.
	hold, err := strconv.ParseUint(zoneflows.PortHoldCookie, 0, 64)
	require.NoError(t, err)
	assert.Zero(t, CookieOwner&hold)

	for _, cookie := range []string{"", "0x1", "none", fmt.Sprintf("0x%x", ovs.APIFlowCookieOwner|1)} {
		flows, err := Compile(PortPolicy{Port: testPort()}, zoneflows.TerminalNormal, testZone, cookie)
		var invalid ErrInvalidCookie
		require.ErrorAs(t, err, &invalid, "cookie %q", cookie)
		assert.Equal(t, cookie, invalid.Cookie)
		assert.Contains(t, err.Error(), "cookie")
		assert.Nil(t, flows)
	}

	// Every spelling of an owned cookie is installed as one form, which the
	// switch client reads as the same number.
	owned := CookieOwner | 0x500000001
	for _, cookie := range []string{
		testCookie,
		strconv.FormatUint(owned, 10),
		"0b" + strconv.FormatUint(owned, 2),
		"0o" + strconv.FormatUint(owned, 8),
		"0" + strconv.FormatUint(owned, 8),
		"0xA9F3_0005_0000_0001",
	} {
		flows, err := Compile(PortPolicy{Port: testPort()}, zoneflows.TerminalNormal, testZone, cookie)
		require.NoError(t, err, "cookie %q", cookie)
		require.NotEmpty(t, flows)
		for _, f := range flows {
			assert.Equal(t, testCookie, f.Cookie, "cookie %q", cookie)
			require.NoError(t, ovs.ValidateFlowMod(&ovs.FlowMod{
				Table: f.Table, Priority: f.Priority, Match: f.Match, Actions: f.Actions, Cookie: f.Cookie,
			}), "cookie %q", cookie)
		}
	}

	// Conntrack zone 0 is the datapath's default zone, shared with others.
	_, err = Compile(PortPolicy{Port: testPort()}, zoneflows.TerminalNormal, 0, testCookie)
	require.ErrorIs(t, err, ErrNoConntrackZone)
}

func TestPortMatches(t *testing.T) {
	for _, r := range []PortRange{{1, 65535}, {1, 1}, {65535, 65535}, {1000, 1010}, {1024, 65535}, {32768, 60999}} {
		t.Run(fmt.Sprintf("%d-%d", r.First, r.Last), func(t *testing.T) {
			matches := portMatches(r)
			for port := 0; port <= 0xffff; port++ {
				hits := 0
				for _, m := range matches {
					value, mask, masked := strings.Cut(m, "/")
					v, err := strconv.ParseUint(value, 0, 16)
					require.NoError(t, err)
					bits := uint64(0xffff)
					if masked {
						bits, err = strconv.ParseUint(mask, 0, 16)
						require.NoError(t, err)
					}
					if uint64(port)&bits == v {
						hits++
					}
				}
				want := 0
				if port >= int(r.First) && port <= int(r.Last) {
					want = 1
				}
				if hits != want {
					t.Fatalf("port %d is in %d matches of %v, want %d", port, hits, matches, want)
				}
			}
		})
	}
	assert.Equal(t, []string{""}, portMatches(PortRange{}))
}

func TestDirection_String(t *testing.T) {
	assert.Equal(t, "ingress", Ingress.String())
	assert.Equal(t, "egress", Egress.String())
	assert.Equal(t, "direction(0)", Direction(0).String())
}
