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
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy/zoneflows"
)

const icmpMatch = "dl_type=0x0800,nw_proto=1"

// secondServiceOnTheAddress returns a VIP on testVIP's address with another
// port and another backend.
func secondServiceOnTheAddress() VIP {
	v := secondVIP()
	v.Address = testVIP().Address
	v.Port = 8080
	return v
}

// errorDrops returns the bridge's ICMP error drops for address.
func errorDrops(bridge *fakeOVS, address netip.Addr) []*ovs.Flow {
	var out []*ovs.Flow
	for _, flow := range bridge.flowsUnder(CookieLoadBalancer) {
		if flow.Table == 29 && flow.Priority == 90 && strings.HasSuffix(flow.Match, ",nw_dst="+address.String()) {
			out = append(out, flow)
		}
	}
	return out
}

func TestICMPErrorRules(t *testing.T) {
	deps, controller, _, _ := testDeps(testVIP())
	svc := startService(t, deps)
	conn, hairpin := svc.connectionZone, svc.hairpinZone
	if conn == hairpin {
		t.Fatalf("both zones are %d", conn)
	}

	var want []zoneflows.FlowRule
	for _, icmpType := range []int{3, 11, 12} {
		want = append(want,
			zoneflows.FlowRule{
				Table: 20, Priority: 240,
				Match:   fmt.Sprintf("reg1=0/0x1,%s,icmp_type=%d", icmpMatch, icmpType),
				Actions: fmt.Sprintf("load:1->NXM_NX_REG1[0],ct(commit,table=29,zone=%d,nat)", hairpin),
			},
			zoneflows.FlowRule{
				Table: 29, Priority: 210,
				Match:   fmt.Sprintf("ct_zone=%d,%s,icmp_type=%d", hairpin, icmpMatch, icmpType),
				Actions: fmt.Sprintf("ct(commit,table=29,zone=%d,nat)", conn),
			},
			zoneflows.FlowRule{
				Table: 29, Priority: 110,
				Match:   fmt.Sprintf("ct_zone=%d,ct_state=+rel-rpl+trk,%s,icmp_type=%d", conn, icmpMatch, icmpType),
				Actions: fmt.Sprintf("ct(commit,table=30,zone=%d,nat)", hairpin),
			},
		)
	}
	want = append(want,
		zoneflows.FlowRule{
			Table: 29, Priority: 110,
			Match:   fmt.Sprintf("ct_zone=%d,ct_state=+rel+rpl+trk,%s", conn, icmpMatch),
			Actions: "goto_table:30",
		},
		zoneflows.FlowRule{
			Table: 29, Priority: 90,
			Match:   fmt.Sprintf("ct_zone=%d,%s,nw_dst=198.19.100.10", conn, icmpMatch),
			Actions: "drop",
		},
	)

	var got []zoneflows.FlowRule
	for _, rule := range controller.allRules() {
		if strings.Contains(rule.Match, "nw_proto=1,") || strings.HasSuffix(rule.Match, "nw_proto=1") {
			got = append(got, rule)
		}
	}
	if len(got) != len(want) {
		t.Errorf("%d ICMP flows installed, want %d", len(got), len(want))
	}
	for _, w := range want {
		found := false
		for _, g := range got {
			if g.Table == w.Table && g.Priority == w.Priority && g.Match == w.Match {
				found = true
				if g.Actions != w.Actions {
					t.Errorf("table %d %q: actions = %q, want %q", w.Table, w.Match, g.Actions, w.Actions)
				}
				if cookieOf(g.Cookie)&CookieMask != CookieLoadBalancer {
					t.Errorf("table %d %q: cookie %q is not the load balancer's", w.Table, w.Match, g.Cookie)
				}
			}
		}
		if !found {
			t.Errorf("no flow in table %d at priority %d matching %q", w.Table, w.Priority, w.Match)
		}
	}
	for _, g := range got {
		mod := &ovs.FlowMod{Table: g.Table, Priority: g.Priority, Match: g.Match, Actions: g.Actions, Cookie: g.Cookie}
		if err := ovs.ValidateFlowMod(mod); err != nil {
			t.Errorf("the switch client refuses %q -> %q: %v", g.Match, g.Actions, err)
		}
	}
}

// The ICMP error flows are for IPv4, and an IPv4 match holds no IPv6 address.
func TestICMPErrorRules_IPv6VIPHasNoDrop(t *testing.T) {
	deps, controller, bridge, _ := testDeps(ipv6.vip())
	svc := startService(t, deps)

	if got := len(errorDrops(bridge, ipv6.vip().Address)); got != 0 {
		t.Errorf("%d IPv4 error drops for an IPv6 VIP, want 0", got)
	}
	rules := controller.allRules()
	if len(rules) <= len(svc.baseRules()) {
		t.Fatalf("%d flows installed, want those of the VIP too", len(rules))
	}
	for _, rule := range rules {
		mod := &ovs.FlowMod{Table: rule.Table, Priority: rule.Priority, Match: rule.Match, Actions: rule.Actions, Cookie: rule.Cookie}
		if err := ovs.ValidateFlowMod(mod); err != nil {
			t.Errorf("the switch client refuses %q -> %q: %v", rule.Match, rule.Actions, err)
		}
	}
}

// An echo that reached a flow with the commit flag would get a connection of
// its own in a zone of the VIPs. An error never does.
func TestICMPErrorRules_OnlyErrorTypesCommit(t *testing.T) {
	deps, _, _, _ := testDeps()
	svc := startService(t, deps)

	errorTypes := map[string]bool{"icmp_type=3": true, "icmp_type=11": true, "icmp_type=12": true}
	commits := 0
	for _, rule := range append(svc.icmpErrorRules(), svc.icmpErrorDropRule(testVIP().Address)) {
		if !strings.Contains(rule.Actions, "commit") {
			continue
		}
		commits++
		matched := false
		for _, field := range strings.Split(rule.Match, ",") {
			matched = matched || errorTypes[field]
		}
		if !matched {
			t.Errorf("table %d %q commits and does not match one ICMP error type", rule.Table, rule.Match)
		}
	}
	if commits == 0 {
		t.Error("no flow commits: the kernel translates no error about the request direction")
	}
}

func TestRemoveVIP_KeepsTheDropOfAnAddressStillServed(t *testing.T) {
	first, second := testVIP(), secondServiceOnTheAddress()
	deps, _, bridge, _ := testDeps(first, second)
	svc := startService(t, deps)

	if got := len(errorDrops(bridge, first.Address)); got != 1 {
		t.Fatalf("%d error drops for two VIPs on one address, want 1", got)
	}
	if err := svc.RemoveVIP(context.Background(), first.Protocol, netip.AddrPortFrom(first.Address, first.Port)); err != nil {
		t.Fatalf("RemoveVIP(first): %v", err)
	}
	if got := len(errorDrops(bridge, first.Address)); got != 1 {
		t.Errorf("%d error drops while a VIP still serves the address, want 1", got)
	}
	if err := svc.RemoveVIP(context.Background(), second.Protocol, netip.AddrPortFrom(second.Address, second.Port)); err != nil {
		t.Fatalf("RemoveVIP(second): %v", err)
	}
	if got := len(errorDrops(bridge, first.Address)); got != 0 {
		t.Errorf("%d error drops after the address's last VIP, want 0", got)
	}
}

func TestRemoveVIP_RemovesTheDropOfItsOwnAddress(t *testing.T) {
	first, other := testVIP(), secondVIP()
	deps, _, bridge, _ := testDeps(first, other)
	svc := startService(t, deps)

	if err := svc.RemoveVIP(context.Background(), first.Protocol, netip.AddrPortFrom(first.Address, first.Port)); err != nil {
		t.Fatalf("RemoveVIP: %v", err)
	}
	if got := len(errorDrops(bridge, first.Address)); got != 0 {
		t.Errorf("%d error drops left for the removed address, want 0", got)
	}
	if got := len(errorDrops(bridge, other.Address)); got != 1 {
		t.Errorf("%d error drops for the other address, want 1", got)
	}
}

func TestAddVIP_RefusedKeepsTheDropOfAnAddressStillServed(t *testing.T) {
	first := testVIP()
	deps, controller, bridge, _ := testDeps(first)
	svc := startService(t, deps)

	refused := errors.New("switch rejected")
	controller.installErr = refused
	if err := svc.AddVIP(context.Background(), secondServiceOnTheAddress()); !errors.Is(err, refused) {
		t.Fatalf("AddVIP = %v, want %v", err, refused)
	}
	controller.installErr = nil

	bridge.mu.Lock()
	undone := len(bridge.strictDeletes)
	bridge.mu.Unlock()
	if undone == 0 {
		t.Error("the refused VIP's own flows were not deleted")
	}
	if got := len(errorDrops(bridge, first.Address)); got != 1 {
		t.Errorf("%d error drops after a refused second VIP, want 1", got)
	}
}
