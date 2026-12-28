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

package servicevip

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/openflow"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy/zoneflows"
)

const (
	testZone  uint16 = 900
	testGroup uint32 = 0x53560010
)

var testVRF = VRF{Number: 7, Zone: testZone, HairpinZone: testZone + 50}

func testConfig() Config {
	return Config{
		Bridge: "br-test",
		Tables: Tables{Dispatch: 40, Hairpin: 41, Reply: 42, Next: 50},
		VRFMatch: func(vrf uint32) string {
			return fmt.Sprintf("reg5=%d", vrf)
		},
	}
}

func testService() Service {
	return Service{
		Key:     Key{Tenant: "acme", Namespace: "shop", Name: "web"},
		Kind:    KindCluster,
		Address: netip.MustParseAddr("198.51.100.10"),
		Ports: []Port{
			{Name: "http", Protocol: ProtocolTCP, Port: 80, TargetPort: 8080},
			{Name: "dns", Protocol: ProtocolUDP, Port: 53, TargetPort: 5353},
		},
		Endpoints: []Endpoint{
			{Instance: "web-1", Node: "n1", Address: netip.MustParseAddr("192.0.2.11")},
			{Instance: "web-2", Node: "n2", Address: netip.MustParseAddr("192.0.2.12")},
		},
	}
}

// findRule returns the one rule of table with exactly this match.
func findRule(t *testing.T, rules []zoneflows.FlowRule, table int, match string) zoneflows.FlowRule {
	t.Helper()
	var found []zoneflows.FlowRule
	for _, r := range rules {
		if r.Table == table && r.Match == match {
			found = append(found, r)
		}
	}
	require.Len(t, found, 1, "table %d match %q in %+v", table, match, rules)
	return found[0]
}

// requireNoConflicts fails when two rules share table, priority and match:
// the switch would keep only the last one.
func requireNoConflicts(t *testing.T, rules []zoneflows.FlowRule) {
	t.Helper()
	seen := map[string]struct{}{}
	for _, r := range rules {
		canonical, err := ovs.CanonicalMatch(r.Match)
		require.NoError(t, err, r.Match)
		id := fmt.Sprintf("%d/%d/%s", r.Table, r.Priority, canonical)
		require.NotContains(t, seen, id)
		seen[id] = struct{}{}
	}
}

// requireInstallable fails when the flow path would refuse a rule.
func requireInstallable(t *testing.T, rules []zoneflows.FlowRule) {
	t.Helper()
	for _, r := range rules {
		require.NoError(t, ovs.ValidateFlowMod(&ovs.FlowMod{
			Table:    r.Table,
			Priority: r.Priority,
			Match:    r.Match,
			Actions:  r.Actions,
		}), "%+v", r)
	}
}

// bucketNAT returns the destination NAT of a bucket after checking the
// conntrack action around it.
func bucketNAT(t *testing.T, bucket openflow.Bucket, zone uint16, table uint8) *openflow.ActionNAT {
	t.Helper()
	require.Len(t, bucket.Actions, 1)
	ct, ok := bucket.Actions[0].(*openflow.ActionCT)
	require.True(t, ok, "%T", bucket.Actions[0])
	assert.Equal(t, openflow.NXCTFCommit, ct.Flags)
	assert.Equal(t, zone, ct.Zone)
	assert.Equal(t, table, ct.RecircTable)
	require.Len(t, ct.Actions, 1)
	nat, ok := ct.Actions[0].(*openflow.ActionNAT)
	require.True(t, ok, "%T", ct.Actions[0])
	assert.Equal(t, openflow.NXNATFDst, nat.Flags)
	return nat
}

func TestRules_ClusterBalancesReadyEndpoints(t *testing.T) {
	cfg, svc := testConfig(), testService()
	rules, groups, err := Rules(cfg, testVRF, svc, testGroup)
	require.NoError(t, err)
	requireNoConflicts(t, rules)
	requireInstallable(t, rules)

	require.Len(t, groups, len(svc.Ports))
	for i, port := range svc.Ports {
		group := groups[i]
		assert.EqualValues(t, openflow.OFPGCAdd, group.Command)
		assert.EqualValues(t, openflow.OFPGTSelect, group.Type)
		assert.Equal(t, testGroup+uint32(i), group.GroupID)
		require.Len(t, group.Buckets, len(svc.Endpoints))
		for j, ep := range svc.Endpoints {
			assert.EqualValues(t, 1, group.Buckets[j].Weight)
			nat := bucketNAT(t, group.Buckets[j], testZone, cfg.Tables.Hairpin)
			assert.Equal(t, ep.Address, nat.AddrMin)
			assert.Equal(t, port.TargetPort, nat.ProtoMin)
		}
		_, err := group.MarshalBinary()
		require.NoError(t, err)
	}

	const (
		vip     = "reg5=7,dl_type=0x0800,nw_proto=6,nw_dst=198.51.100.10,tp_dst=80"
		tracked = "reg5=7,ct_zone=900,"
	)
	lookup := findRule(t, rules, 40, vip)
	assert.Equal(t, "ct(table=40,zone=900,nat)", lookup.Actions)

	dispatch := findRule(t, rules, 40, "ct_zone=900,ct_state=+new+trk,"+vip)
	assert.Equal(t, fmt.Sprintf("group:%d", testGroup), dispatch.Actions)

	established := findRule(t, rules, 40, tracked+"ct_state=+est+trk")
	assert.Equal(t, "goto_table:41", established.Actions)

	// A request sent again before a reply may already be translated.
	retried := findRule(t, rules, 40, tracked+"ct_state=+new+trk+dnat")
	assert.Equal(t, "goto_table:41", retried.Actions)

	// A packet the zone tracked but nothing accepted is dropped, and never
	// sent through the lookup again.
	rest := findRule(t, rules, 40, tracked+"ct_state=+trk")
	assert.Equal(t, "drop", rest.Actions)
	assert.Greater(t, dispatch.Priority, rest.Priority)
	assert.Greater(t, established.Priority, rest.Priority)
	assert.Greater(t, dispatch.Priority, retried.Priority)
	assert.Greater(t, retried.Priority, rest.Priority)
	assert.Greater(t, rest.Priority, lookup.Priority)

	// A reply is translated back from the endpoint's target port.
	reply := findRule(t, rules, 40, "reg5=7,dl_type=0x0800,nw_proto=6,nw_src=192.0.2.12,tp_src=8080")
	assert.Equal(t, "ct(table=42,zone=900,nat)", reply.Actions)
	assert.Less(t, reply.Priority, lookup.Priority)
	assert.Equal(t, "goto_table:50", findRule(t, rules, 42, "reg5=7,ct_zone=900").Actions)

	// An endpoint balanced to itself sees the service as its peer.
	hairpin := findRule(t, rules, 41,
		"reg5=7,ct_zone=900,ct_state=-inv+trk,dl_type=0x0800,nw_proto=6,nw_src=192.0.2.11,nw_dst=192.0.2.11,"+
			"ct_nw_dst=198.51.100.10,tp_dst=8080")
	assert.Equal(t, "ct(commit,table=50,zone=950,nat(src=198.51.100.10:1024-65535))", hairpin.Actions)
	pass := findRule(t, rules, 41, "reg5=7,ct_zone=900")
	assert.Equal(t, "goto_table:50", pass.Actions)
	assert.Greater(t, hairpin.Priority, pass.Priority)
	hairpinReply := findRule(t, rules, 40,
		"reg5=7,dl_type=0x0800,nw_proto=6,nw_src=192.0.2.11,nw_dst=198.51.100.10,tp_src=8080")
	assert.Equal(t, "ct(table=42,zone=950,nat)", hairpinReply.Actions)
	assert.Less(t, hairpinReply.Priority, lookup.Priority)
	assert.Greater(t, hairpinReply.Priority, reply.Priority)
	assert.Equal(t, "ct(table=42,zone=900,nat)", findRule(t, rules, 42, "reg5=7,ct_zone=950,dl_type=0x0800").Actions)

	t.Run("endpoint order does not matter", func(t *testing.T) {
		reversed := testService()
		slices.Reverse(reversed.Endpoints)
		input := slices.Clone(reversed.Endpoints)
		gotRules, gotGroups, err := Rules(cfg, testVRF, reversed, testGroup)
		require.NoError(t, err)
		assert.Equal(t, rules, gotRules)
		require.Len(t, gotGroups, len(groups))
		for i := range groups {
			want, err := groups[i].MarshalBinary()
			require.NoError(t, err)
			got, err := gotGroups[i].MarshalBinary()
			require.NoError(t, err)
			assert.Equal(t, want, got)
		}
		assert.Equal(t, input, reversed.Endpoints, "the caller's slice is not reordered")
	})

	t.Run("ports sharing a target port", func(t *testing.T) {
		shared := testService()
		shared.Ports = []Port{
			{Name: "http", Protocol: ProtocolTCP, Port: 80, TargetPort: 8080},
			{Name: "alt", Protocol: ProtocolTCP, Port: 81, TargetPort: 8080},
		}
		gotRules, gotGroups, err := Rules(cfg, testVRF, shared, testGroup)
		require.NoError(t, err)
		requireNoConflicts(t, gotRules)
		assert.Len(t, gotGroups, 2)
	})

	t.Run("no usable address", func(t *testing.T) {
		noVIP := testService()
		noVIP.Address = netip.Addr{}
		otherFamily := testService()
		otherFamily.Endpoints[1].Address = netip.MustParseAddr("2001:db8::12")
		noEndpointAddress := testService()
		noEndpointAddress.Endpoints[0].Address = netip.Addr{}
		for name, svc := range map[string]Service{
			"service": noVIP, "endpoint family": otherFamily, "endpoint": noEndpointAddress,
		} {
			rules, groups, err := Rules(cfg, testVRF, svc, testGroup)
			require.ErrorIs(t, err, ErrNoAddress, name)
			assert.Empty(t, rules, name)
			assert.Empty(t, groups, name)
		}
	})

	t.Run("unknown kind", func(t *testing.T) {
		unknown := testService()
		unknown.Kind = "loadBalancer"
		_, _, err := Rules(cfg, testVRF, unknown, testGroup)
		require.ErrorIs(t, err, ErrKind)
	})
}

func TestRules_MatchCarriesVRF(t *testing.T) {
	cfg, svc := testConfig(), testService()
	first, _, err := Rules(cfg, testVRF, svc, testGroup)
	require.NoError(t, err)
	second, _, err := Rules(cfg, VRF{Number: 8, Zone: testZone + 1, HairpinZone: testZone + 51}, svc, testGroup+16)
	require.NoError(t, err)
	require.NotEmpty(t, first)
	require.Len(t, second, len(first))

	for _, r := range first {
		assert.Contains(t, strings.Split(r.Match, ","), "reg5=7", "%+v", r)
	}
	for _, r := range second {
		assert.Contains(t, strings.Split(r.Match, ","), "reg5=8", "%+v", r)
	}
	requireNoConflicts(t, append(slices.Clone(first), second...))

	t.Run("a VRF with no match is refused", func(t *testing.T) {
		none := testConfig()
		none.VRFMatch = nil
		empty := testConfig()
		empty.VRFMatch = func(uint32) string { return "" }
		for _, cfg := range []Config{none, empty} {
			rules, groups, err := Rules(cfg, testVRF, svc, testGroup)
			require.ErrorIs(t, err, ErrUnknownVRF)
			assert.Empty(t, rules)
			assert.Empty(t, groups)
		}
	})
}

func TestRules_NoEndpointDrops(t *testing.T) {
	cfg, svc := testConfig(), testService()
	balanced, _, err := Rules(cfg, testVRF, svc, testGroup)
	require.NoError(t, err)

	svc.Endpoints = nil
	rules, groups, err := Rules(cfg, testVRF, svc, testGroup)
	require.NoError(t, err)
	assert.Empty(t, groups)
	require.Len(t, rules, len(svc.Ports))
	requireInstallable(t, rules)
	for _, match := range []string{
		"reg5=7,dl_type=0x0800,nw_proto=6,nw_dst=198.51.100.10,tp_dst=80",
		"reg5=7,dl_type=0x0800,nw_proto=17,nw_dst=198.51.100.10,tp_dst=53",
	} {
		drop := findRule(t, rules, 40, match)
		assert.Equal(t, "drop", drop.Actions)
		// Same table, priority and match as the lookup of a balanced
		// service, so installing one replaces the other.
		assert.Equal(t, findRule(t, balanced, 40, match).Priority, drop.Priority)
	}
}

func TestRules_HeadlessHasNoRules(t *testing.T) {
	svc := testService()
	svc.Kind = KindHeadless
	svc.Address = netip.Addr{}
	rules, groups, err := Rules(testConfig(), testVRF, svc, testGroup)
	require.NoError(t, err)
	assert.Empty(t, rules)
	assert.Empty(t, groups)
}

func TestRules_IPv6(t *testing.T) {
	cfg, svc := testConfig(), testService()
	svc.Address = netip.MustParseAddr("2001:db8::10")
	svc.Endpoints = []Endpoint{
		{Instance: "web-1", Node: "n1", Address: netip.MustParseAddr("2001:db8:1::11")},
		{Instance: "web-2", Node: "n2", Address: netip.MustParseAddr("2001:db8:1::12")},
	}
	rules, groups, err := Rules(cfg, testVRF, svc, testGroup)
	require.NoError(t, err)
	requireNoConflicts(t, rules)
	requireInstallable(t, rules)
	for _, r := range rules {
		assert.NotContains(t, r.Match, "0x0800")
		assert.NotContains(t, r.Match, "nw_src")
		assert.NotContains(t, r.Match, "nw_dst")
	}

	lookup := findRule(t, rules, 40, "reg5=7,dl_type=0x86dd,nw_proto=6,ipv6_dst=2001:db8::10,tp_dst=80")
	assert.Equal(t, "ct(table=40,zone=900,nat)", lookup.Actions)
	hairpin := findRule(t, rules, 41,
		"reg5=7,ct_zone=900,ct_state=-inv+trk,dl_type=0x86dd,nw_proto=17,ipv6_src=2001:db8:1::11,ipv6_dst=2001:db8:1::11,"+
			"ct_ipv6_dst=2001:db8::10,tp_dst=5353")
	assert.Equal(t, "ct(commit,table=50,zone=950,nat(src=[2001:db8::10]:1024-65535))", hairpin.Actions)
	hairpinReply := findRule(t, rules, 40,
		"reg5=7,dl_type=0x86dd,nw_proto=17,ipv6_src=2001:db8:1::11,ipv6_dst=2001:db8::10,tp_src=5353")
	assert.Equal(t, "ct(table=42,zone=950,nat)", hairpinReply.Actions)

	require.Len(t, groups, len(svc.Ports))
	for _, group := range groups {
		_, err := group.MarshalBinary()
		require.NoError(t, err)
	}
	for j, ep := range svc.Endpoints {
		nat := bucketNAT(t, groups[0].Buckets[j], testZone, cfg.Tables.Hairpin)
		assert.Equal(t, ep.Address, nat.AddrMin)
		assert.Equal(t, uint16(8080), nat.ProtoMin)
	}
}

// TestRules_CTActionsMatchAnIPType tests that every flow with a ct action
// matches the Ethernet type of its service: the switch refuses it without
// one. Each endpoint may call its own service, over TCP and UDP.
func TestRules_CTActionsMatchAnIPType(t *testing.T) {
	v6 := testService()
	v6.Address = netip.MustParseAddr("2001:db8::10")
	v6.Endpoints = []Endpoint{{Instance: "web-1", Node: "n1", Address: netip.MustParseAddr("2001:db8:1::11")}}
	for ethType, svc := range map[string]Service{"0x0800": testService(), "0x86dd": v6} {
		rules, _, err := Rules(testConfig(), testVRF, svc, testGroup)
		require.NoError(t, err)
		tracked := map[int]int{}
		for _, r := range rules {
			if !strings.Contains(r.Actions, "ct(") {
				continue
			}
			tracked[r.Table]++
			assert.Contains(t, strings.Split(r.Match, ","), "dl_type="+ethType, "%+v", r)
		}
		for _, table := range []int{40, 41, 42} {
			assert.NotZero(t, tracked[table], "table %d of %s", table, ethType)
		}
		reply := findRule(t, rules, 42, "reg5=7,ct_zone=950,dl_type="+ethType)
		assert.Equal(t, "ct(table=42,zone=900,nat)", reply.Actions)
	}
}

func TestRules_UnknownProtocolRefused(t *testing.T) {
	for _, endpoints := range [][]Endpoint{testService().Endpoints, nil} {
		for _, protocol := range []Protocol{"sctp", "icmp", "TCP", ""} {
			svc := testService()
			svc.Endpoints = endpoints
			svc.Ports[1].Protocol = protocol
			rules, groups, err := Rules(testConfig(), testVRF, svc, testGroup)
			require.ErrorIs(t, err, ErrProtocol, "%q", protocol)
			assert.Empty(t, rules, "%q", protocol)
			assert.Empty(t, groups, "%q", protocol)
		}
	}
}

// TestRules_EndpointLimit checks both sides of the size a group message can
// have: every returned group encodes, and a larger set returns nothing.
func TestRules_EndpointLimit(t *testing.T) {
	for _, tt := range []struct {
		name, vip, first string
		most             int
	}{
		{name: "IPv4", vip: "198.51.100.10", first: "10.0.0.1", most: 1023},
		{name: "IPv6", vip: "2001:db8::10", first: "2001:db8:1::1", most: 818},
	} {
		t.Run(tt.name, func(t *testing.T) {
			svc := testService()
			svc.Ports = svc.Ports[:1]
			svc.Address = netip.MustParseAddr(tt.vip)
			svc.Endpoints = nil
			addr := netip.MustParseAddr(tt.first)
			for range tt.most {
				svc.Endpoints = append(svc.Endpoints, Endpoint{Address: addr})
				addr = addr.Next()
			}
			_, groups, err := Rules(testConfig(), testVRF, svc, testGroup)
			require.NoError(t, err)
			require.Len(t, groups, 1)
			data, err := groups[0].MarshalBinary()
			require.NoError(t, err)
			assert.EqualValues(t, len(data), openflow.ByteOrder.Uint16(data[2:4]))

			svc.Endpoints = append(svc.Endpoints, Endpoint{Address: addr})
			rules, groups, err := Rules(testConfig(), testVRF, svc, testGroup)
			require.ErrorIs(t, err, ErrTooManyEndpoints)
			assert.Empty(t, rules)
			assert.Empty(t, groups)
		})
	}
}

func TestRules_ZonesRefused(t *testing.T) {
	for _, vrf := range []VRF{
		{Number: 7},
		{Number: 7, Zone: testZone},
		{Number: 7, HairpinZone: testZone},
		{Number: 7, Zone: testZone, HairpinZone: testZone},
	} {
		rules, groups, err := Rules(testConfig(), vrf, testService(), testGroup)
		require.ErrorIs(t, err, ErrZone, "%+v", vrf)
		assert.Empty(t, rules)
		assert.Empty(t, groups)
	}
}

func TestFreeSourcePorts(t *testing.T) {
	var all []Port
	for port := minSourcePort; port <= maxSourcePort; port++ {
		all = append(all, Port{Protocol: ProtocolTCP, Port: uint16(port)})
	}
	for _, tt := range []struct {
		name        string
		ports       []Port
		first, last uint16
	}{
		{name: "low port", ports: []Port{{Protocol: ProtocolTCP, Port: 80}}, first: 1024, last: 65535},
		{name: "other protocol", ports: []Port{{Protocol: ProtocolUDP, Port: 30000}}, first: 1024, last: 65535},
		{name: "above", ports: []Port{{Protocol: ProtocolTCP, Port: 8443}, {Protocol: ProtocolTCP, Port: 8080}}, first: 8444, last: 65535},
		{name: "below", ports: []Port{{Protocol: ProtocolTCP, Port: 65535}}, first: 1024, last: 65534},
		{name: "between", ports: []Port{{Protocol: ProtocolTCP, Port: 60000}, {Protocol: ProtocolTCP, Port: 2000}}, first: 2001, last: 59999},
		{name: "one left", ports: all[1:], first: 1024, last: 1024},
	} {
		t.Run(tt.name, func(t *testing.T) {
			first, last, err := freeSourcePorts(tt.ports, ProtocolTCP)
			require.NoError(t, err)
			assert.Equal(t, tt.first, first)
			assert.Equal(t, tt.last, last)
		})
	}
	_, _, err := freeSourcePorts(all, ProtocolTCP)
	require.ErrorIs(t, err, ErrNoSourcePort)
}
