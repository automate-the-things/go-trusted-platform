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
	testVRF   uint32 = 7
	testZone  uint16 = 900
	testGroup uint32 = 0x53560010
)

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
	rules, groups, err := Rules(cfg, testVRF, svc, testZone, testGroup)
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
			assert.Equal(t, ep.Address, nat.IPv4Min)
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

	// A packet the zone tracked but nothing accepted is dropped, and never
	// sent through the lookup again.
	rest := findRule(t, rules, 40, tracked+"ct_state=+trk")
	assert.Equal(t, "drop", rest.Actions)
	assert.Greater(t, dispatch.Priority, rest.Priority)
	assert.Greater(t, established.Priority, rest.Priority)
	assert.Greater(t, rest.Priority, lookup.Priority)

	// A reply is translated back from the endpoint's target port.
	reply := findRule(t, rules, 40, "reg5=7,dl_type=0x0800,nw_proto=6,nw_src=192.0.2.12,tp_src=8080")
	assert.Equal(t, "ct(table=42,zone=900,nat)", reply.Actions)
	assert.Less(t, reply.Priority, lookup.Priority)
	assert.Equal(t, "goto_table:50", findRule(t, rules, 42, "reg5=7,ct_zone=900").Actions)

	// An endpoint balanced to itself sees the service as its peer.
	hairpin := findRule(t, rules, 41,
		"reg5=7,ct_zone=900,ct_state=+trk-inv,dl_type=0x0800,nw_proto=6,ct_nw_dst=198.51.100.10,"+
			"nw_src=192.0.2.11,nw_dst=192.0.2.11,tp_dst=8080")
	assert.Equal(t, "set_field:198.51.100.10->ip_src,goto_table:50", hairpin.Actions)
	pass := findRule(t, rules, 41, "reg5=7,ct_zone=900")
	assert.Equal(t, "goto_table:50", pass.Actions)
	assert.Greater(t, hairpin.Priority, pass.Priority)
	hairpinReply := findRule(t, rules, 40,
		"reg5=7,dl_type=0x0800,nw_proto=6,nw_src=192.0.2.11,nw_dst=198.51.100.10,tp_src=8080")
	assert.Equal(t, "set_field:192.0.2.11->ip_dst,ct(table=42,zone=900,nat)", hairpinReply.Actions)
	assert.Greater(t, hairpinReply.Priority, lookup.Priority)
	assert.Less(t, hairpinReply.Priority, rest.Priority)

	t.Run("endpoint order does not matter", func(t *testing.T) {
		reversed := testService()
		slices.Reverse(reversed.Endpoints)
		input := slices.Clone(reversed.Endpoints)
		gotRules, gotGroups, err := Rules(cfg, testVRF, reversed, testZone, testGroup)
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
		gotRules, gotGroups, err := Rules(cfg, testVRF, shared, testZone, testGroup)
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
			rules, groups, err := Rules(cfg, testVRF, svc, testZone, testGroup)
			require.ErrorIs(t, err, ErrNoAddress, name)
			assert.Empty(t, rules, name)
			assert.Empty(t, groups, name)
		}
	})

	t.Run("unknown kind", func(t *testing.T) {
		unknown := testService()
		unknown.Kind = "loadBalancer"
		_, _, err := Rules(cfg, testVRF, unknown, testZone, testGroup)
		require.ErrorIs(t, err, ErrKind)
	})
}

func TestRules_MatchCarriesVRF(t *testing.T) {
	cfg, svc := testConfig(), testService()
	first, _, err := Rules(cfg, 7, svc, testZone, testGroup)
	require.NoError(t, err)
	second, _, err := Rules(cfg, 8, svc, testZone+1, testGroup+16)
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
			rules, groups, err := Rules(cfg, testVRF, svc, testZone, testGroup)
			require.ErrorIs(t, err, ErrUnknownVRF)
			assert.Empty(t, rules)
			assert.Empty(t, groups)
		}
	})
}

func TestRules_NoEndpointDrops(t *testing.T) {
	cfg, svc := testConfig(), testService()
	balanced, _, err := Rules(cfg, testVRF, svc, testZone, testGroup)
	require.NoError(t, err)

	svc.Endpoints = nil
	rules, groups, err := Rules(cfg, testVRF, svc, testZone, testGroup)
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
	rules, groups, err := Rules(testConfig(), testVRF, svc, testZone, testGroup)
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
	rules, groups, err := Rules(cfg, testVRF, svc, testZone, testGroup)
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
		"reg5=7,ct_zone=900,ct_state=+trk-inv,dl_type=0x86dd,nw_proto=17,ct_ipv6_dst=2001:db8::10,"+
			"ipv6_src=2001:db8:1::11,ipv6_dst=2001:db8:1::11,tp_dst=5353")
	assert.Equal(t, "set_field:2001:db8::10->ipv6_src,goto_table:50", hairpin.Actions)
	hairpinReply := findRule(t, rules, 40,
		"reg5=7,dl_type=0x86dd,nw_proto=17,ipv6_src=2001:db8:1::11,ipv6_dst=2001:db8::10,tp_src=5353")
	assert.Equal(t, "set_field:2001:db8:1::11->ipv6_dst,ct(table=42,zone=900,nat)", hairpinReply.Actions)

	require.Len(t, groups, len(svc.Ports))
	for j, ep := range svc.Endpoints {
		nat := bucketNAT(t, groups[0].Buckets[j], testZone, cfg.Tables.Hairpin)
		assert.Equal(t, ep.Address, nat.IPv6Min)
		assert.Equal(t, uint16(8080), nat.ProtoMin)
	}
	for _, group := range groups {
		_, err := group.MarshalBinary()
		require.NoError(t, err)
	}
}

// TestRules_SharedEndpointKeepsServicesApart builds two services over one
// endpoint and target port: a flow both have does the same for both, and a
// connection back to the endpoint gets the address it was opened to.
func TestRules_SharedEndpointKeepsServicesApart(t *testing.T) {
	for name, tt := range map[string]struct {
		vips     [2]string
		endpoint string
		hairpin  string
		action   string
	}{
		"IPv4": {
			[2]string{"198.51.100.10", "198.51.100.11"}, "192.0.2.11",
			"dl_type=0x0800,nw_proto=6,ct_nw_dst=%s,nw_src=192.0.2.11,nw_dst=192.0.2.11",
			"set_field:%s->ip_src,goto_table:50",
		},
		"IPv6": {
			[2]string{"2001:db8::10", "2001:db8::11"}, "2001:db8:1::11",
			"dl_type=0x86dd,nw_proto=6,ct_ipv6_dst=%s,ipv6_src=2001:db8:1::11,ipv6_dst=2001:db8:1::11",
			"set_field:%s->ipv6_src,goto_table:50",
		},
	} {
		t.Run(name, func(t *testing.T) {
			actions := make(map[flowID]string)
			for i, vip := range tt.vips {
				svc := bound("web", vip, tt.endpoint).Service
				rules, _, err := Rules(testConfig(), testVRF, svc, testZone, testGroup+uint32(16*i))
				require.NoError(t, err)
				requireInstallable(t, rules)
				for _, r := range rules {
					if action, ok := actions[idOf(r)]; ok {
						assert.Equal(t, action, r.Actions, "table %d match %q", r.Table, r.Match)
					}
					actions[idOf(r)] = r.Actions
				}
				hairpin := findRule(t, rules, 41,
					"reg5=7,ct_zone=900,ct_state=+trk-inv,"+fmt.Sprintf(tt.hairpin, vip)+",tp_dst=8080")
				assert.Equal(t, fmt.Sprintf(tt.action, vip), hairpin.Actions)
			}
		})
	}
}

func TestRules_UnknownProtocolRefused(t *testing.T) {
	for _, endpoints := range [][]Endpoint{testService().Endpoints, nil} {
		for _, protocol := range []Protocol{"sctp", "icmp", "TCP", ""} {
			svc := testService()
			svc.Endpoints = endpoints
			svc.Ports[1].Protocol = protocol
			rules, groups, err := Rules(testConfig(), testVRF, svc, testZone, testGroup)
			require.ErrorIs(t, err, ErrProtocol, "%q", protocol)
			assert.Empty(t, rules, "%q", protocol)
			assert.Empty(t, groups, "%q", protocol)
		}
	}
}
