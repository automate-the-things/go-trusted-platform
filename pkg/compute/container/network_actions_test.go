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

package container

import (
	"testing"
)

func TestBuildActionsString_964(t *testing.T) {
	nm := &SDNNetworkManager{}
	tests := []struct {
		name    string
		actions []OpenFlowAction
		want    string
	}{
		{"no actions allow by default", nil, "NORMAL"},
		{"allow", []OpenFlowAction{{Type: ActionAllow}}, "NORMAL"},
		{"drop", []OpenFlowAction{{Type: ActionDrop}}, "drop"},
		{"forward to port", []OpenFlowAction{{Type: ActionForward, Port: "7"}}, "output:7"},
		{"forward without port falls back", []OpenFlowAction{{Type: ActionForward}}, "NORMAL"},
		{"unknown type falls back", []OpenFlowAction{{Type: "bogus"}}, "NORMAL"},
		{"goto table", []OpenFlowAction{{Type: ActionGoto, Table: 3}}, "resubmit(,3)"},
		{
			"actions joined in order",
			[]OpenFlowAction{{Type: ActionForward, Port: "2"}, {Type: ActionGoto, Table: 1}, {Type: ActionDrop}},
			"output:2,resubmit(,1),drop",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := nm.buildActionsString(tt.actions); got != tt.want {
				t.Fatalf("buildActionsString() = %q, want %q", got, tt.want)
			}
		})
	}
}

// The match strings of a configured rule, of a security group rule and of an
// internal match list the same fields in the same order; only the VLAN stands
// at another place in the internal one.
func TestMatchStringsListTheFieldsInOneOrder(t *testing.T) {
	nm := &SDNNetworkManager{}
	config := &OpenFlowMatch{
		DLType: EthTypeIPv4, NWProto: ProtocolTCP, TPSrc: 1000, TPDst: 443,
		NWSrc: "192.0.2.0/24", NWDst: "198.51.100.1", DLSrc: "02:00:00:00:00:01", DLDst: "02:00:00:00:00:02",
	}
	named := *config
	named.InPort = "LOCAL"
	internal := &InternalOpenFlowMatch{
		InPort: 5, DLType: EthTypeIPv4, NWProto: ProtocolTCP, TPSrc: 1000, TPDst: 443,
		NWSrc: "192.0.2.0/24", NWDst: "198.51.100.1", DLSrc: "02:00:00:00:00:01", DLDst: "02:00:00:00:00:02", VLANID: 100,
	}
	const fields = "dl_type=0x0800,nw_proto=6,tp_src=1000,tp_dst=443,nw_src=192.0.2.0/24,nw_dst=198.51.100.1,dl_src=02:00:00:00:00:01,dl_dst=02:00:00:00:00:02"

	tests := []struct {
		name string
		got  string
		want string
	}{
		{"configured rule", nm.buildMatchString(5, 100, config), "in_port=5,dl_vlan=100," + fields},
		{"configured rule with a named port", nm.buildMatchString(5, 0, &named), "in_port=LOCAL," + fields},
		{"configured rule without fields", nm.buildMatchString(0, 0, &OpenFlowMatch{}), ""},
		{"internal match", internal.ToMatchString(), "in_port=5," + fields + ",dl_vlan=100"},
		{
			"egress security rule",
			nm.buildSecurityRuleMatch(5, 100, &SecurityGroupRule{Direction: DirectionEgress, Protocol: "tcp", Port: 80, RemoteIP: "192.0.2.7"}),
			"in_port=5,dl_vlan=100,dl_type=0x0800,nw_proto=6,tp_src=80,nw_dst=192.0.2.7",
		},
		{
			"ingress security rule",
			nm.buildSecurityRuleMatch(5, 0, &SecurityGroupRule{Direction: DirectionIngress, Protocol: "udp", Port: 53, RemoteIP: "192.0.2.7"}),
			"dl_type=0x0800,nw_proto=17,tp_dst=53,nw_src=192.0.2.7",
		},
		{
			"security rule with an unknown protocol",
			nm.buildSecurityRuleMatch(5, 0, &SecurityGroupRule{Direction: DirectionEgress, Protocol: "bogus", Port: 80}),
			"in_port=5,dl_type=0x0800,tp_src=80",
		},
		{
			"security rule without a protocol leaves the port out",
			nm.buildSecurityRuleMatch(5, 0, &SecurityGroupRule{Direction: DirectionEgress, Port: 80}),
			"in_port=5",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.got != tt.want {
				t.Errorf("match = %q, want %q", tt.got, tt.want)
			}
		})
	}
}

func TestPortNamePrefixDefault(t *testing.T) {
	unset := &NetworkManagerConfig{OVSBridge: "br0"}
	if got := unset.GetPortPrefix(); got != "ctr-" {
		t.Errorf("GetPortPrefix() = %q, want %q", got, "ctr-")
	}
	if err := unset.Validate(); err != nil {
		t.Fatalf("Validate() = %v", err)
	}
	if unset.PortNamePrefix != "ctr-" {
		t.Errorf("Validate() set the prefix %q, want %q", unset.PortNamePrefix, "ctr-")
	}
}
