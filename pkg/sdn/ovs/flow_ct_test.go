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

package ovs

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/openflow"
)

// TestParseCTState tests the ct_state match grammar.
func TestParseCTState(t *testing.T) {
	tests := []struct {
		name      string
		spec      string
		wantValue uint32
		wantMask  uint32
		wantErr   bool
	}{
		{
			name:      "new and tracked",
			spec:      "+new+trk",
			wantValue: openflow.CTStateNew | openflow.CTStateTrk,
			wantMask:  openflow.CTStateNew | openflow.CTStateTrk,
		},
		{
			name:      "positive and negative bits",
			spec:      "+new-est+trk",
			wantValue: openflow.CTStateNew | openflow.CTStateTrk,
			wantMask:  openflow.CTStateNew | openflow.CTStateEst | openflow.CTStateTrk,
		},
		{
			name:      "established tracked",
			spec:      "+est+trk",
			wantValue: openflow.CTStateEst | openflow.CTStateTrk,
			wantMask:  openflow.CTStateEst | openflow.CTStateTrk,
		},
		{
			name:      "all bit names",
			spec:      "+new+est+rel+rpl+inv+trk+snat+dnat",
			wantValue: 0xff,
			wantMask:  0xff,
		},
		{name: "empty", spec: "", wantErr: true},
		{name: "missing prefix", spec: "new+trk", wantErr: true},
		{name: "unknown bit", spec: "+bogus", wantErr: true},
		{name: "trailing prefix", spec: "+new+", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			value, mask, err := parseCTState(tt.spec)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantValue, value)
			assert.Equal(t, tt.wantMask, mask)
		})
	}
}

// TestParseCTMark tests the ct_mark match grammar.
func TestParseCTMark(t *testing.T) {
	tests := []struct {
		name     string
		spec     string
		wantMark uint32
		wantMask uint32
		wantErr  bool
	}{
		{name: "decimal exact", spec: "42", wantMark: 42, wantMask: 0xffffffff},
		{name: "hex exact", spec: "0xdead", wantMark: 0xdead, wantMask: 0xffffffff},
		{name: "hex with hex mask", spec: "0x1/0xff", wantMark: 0x1, wantMask: 0xff},
		{name: "decimal with decimal mask", spec: "5/255", wantMark: 5, wantMask: 255},
		{name: "invalid mark", spec: "junk", wantErr: true},
		{name: "invalid mask", spec: "1/junk", wantErr: true},
		{name: "mark overflow", spec: "0x1ffffffff", wantErr: true},
		{name: "mask overflow", spec: "1/0x1ffffffff", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mark, mask, err := parseCTMark(tt.spec)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantMark, mark)
			assert.Equal(t, tt.wantMask, mask)
		})
	}
}

// TestParseMatchString_Conntrack tests ct field parsing through the public
// match-string entry point.
func TestParseMatchString_Conntrack(t *testing.T) {
	t.Run("ct_state ct_zone ct_mark parse", func(t *testing.T) {
		match := openflow.NewMatch()
		err := parseMatchString(match, "ct_state=+new+trk,ct_zone=7,ct_mark=0x5/0xff")
		require.NoError(t, err)

		want := openflow.NewMatch()
		want.AddCTState(openflow.CTStateNew|openflow.CTStateTrk, openflow.CTStateNew|openflow.CTStateTrk)
		want.AddCTZone(7)
		want.AddCTMark(0x5, 0xff)

		gotBytes, err := match.MarshalBinary()
		require.NoError(t, err)
		wantBytes, err := want.MarshalBinary()
		require.NoError(t, err)
		assert.Equal(t, wantBytes, gotBytes)
	})

	t.Run("original destination", func(t *testing.T) {
		for spec, header := range map[string][]byte{
			"ct_nw_dst=198.51.100.10":  {0x00, 0x01, 121 << 1, 4, 198, 51, 100, 10},
			"ct_ipv6_dst=2001:db8::10": {0x00, 0x01, 123 << 1, 16, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10},
		} {
			match := openflow.NewMatch()
			require.NoError(t, parseMatchString(match, spec))
			assert.Equal(t, spec, formatMatchString(match))
			data, err := match.MarshalBinary()
			require.NoError(t, err)
			assert.Equal(t, header, data[4:4+len(header)], spec)
		}
		for _, spec := range []string{
			"ct_nw_dst=2001:db8::10", "ct_nw_dst=bogus", "ct_ipv6_dst=198.51.100.10",
			"ct_ipv6_dst=::ffff:198.51.100.10", "ct_ipv6_dst=fe80::1%eth0",
		} {
			require.Error(t, parseMatchString(openflow.NewMatch(), spec), spec)
		}
	})

	t.Run("invalid ct_state", func(t *testing.T) {
		err := parseMatchString(openflow.NewMatch(), "ct_state=bogus")
		require.Error(t, err)
	})

	t.Run("invalid ct_zone", func(t *testing.T) {
		err := parseMatchString(openflow.NewMatch(), "ct_zone=70000")
		require.Error(t, err)
	})

	t.Run("invalid ct_mark", func(t *testing.T) {
		err := parseMatchString(openflow.NewMatch(), "ct_mark=zz")
		require.Error(t, err)
	})
}

// TestSplitTopLevel tests paren-aware action splitting.
func TestSplitTopLevel(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want []string
	}{
		{name: "plain", in: "a,b,c", want: []string{"a", "b", "c"}},
		{name: "single", in: "drop", want: []string{"drop"}},
		{name: "nested parens", in: "ct(commit,zone=5),goto_table:30", want: []string{"ct(commit,zone=5)", "goto_table:30"}},
		{
			name: "doubly nested",
			in:   "ct(commit,zone=5,nat(src=192.0.2.1:1-2)),goto_table:30",
			want: []string{"ct(commit,zone=5,nat(src=192.0.2.1:1-2))", "goto_table:30"},
		},
		{name: "unbalanced close ignored", in: "a),b", want: []string{"a)", "b"}},
		{name: "empty", in: "", want: []string{""}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, splitTopLevel(tt.in))
		})
	}
}

// buildStructured constructs an openflow.FlowMod directly with the
// structured builders, mirroring what the parser should produce.
func buildStructured(table uint8, priority uint16, build func(f *openflow.FlowMod)) *openflow.FlowMod {
	f := openflow.NewFlowMod(0)
	f.TableID = table
	f.Priority = priority
	build(f)
	return f
}

// TestConvertToOpenFlow_ConntrackRoundTrip proves the string grammar by
// byte-comparing parser output against FlowMods built directly with the
// structured (golden-validated) encoders.
func TestConvertToOpenFlow_ConntrackRoundTrip(t *testing.T) {
	mustAddr := func(s string) netip.Addr {
		addr, err := netip.ParseAddr(s)
		require.NoError(t, err)
		return addr
	}

	tests := []struct {
		name    string
		flow    *FlowMod
		printed string // the match as printed; empty: as written
		want    *openflow.FlowMod
	}{
		{
			name: "ct gate flow",
			flow: &FlowMod{
				Table:    20,
				Priority: 100,
				Match:    "dl_vlan=100,dl_type=0x0800",
				Actions:  "ct(table=21,zone=11)",
			},
			want: buildStructured(20, 100, func(f *openflow.FlowMod) {
				f.Match.AddVLANVid(100)
				f.Match.AddEthType(0x0800)
				f.Instructions = append(f.Instructions,
					openflow.NewInstructionApplyActions(openflow.NewActionCT(0, 11, 21)))
			}),
		},
		{
			name: "ct commit with goto",
			flow: &FlowMod{
				Table:    21,
				Priority: 100,
				Match:    "ct_state=+new+trk,dl_vlan=100,dl_type=0x0800,nw_dst=198.51.100.0/24",
				Actions:  "ct(commit,zone=11),goto_table:30",
			},
			want: buildStructured(21, 100, func(f *openflow.FlowMod) {
				trk := openflow.CTStateNew | openflow.CTStateTrk
				f.Match.AddCTState(trk, trk)
				f.Match.AddVLANVid(100)
				f.Match.AddEthType(0x0800)
				_, ipNet, err := net.ParseCIDR("198.51.100.0/24")
				require.NoError(t, err)
				f.Match.AddIPv4DstMasked(ipNet.IP, ipNet.Mask)
				f.Instructions = append(f.Instructions,
					openflow.NewInstructionApplyActions(openflow.NewActionCTCommit(11)),
					openflow.NewInstructionGotoTable(30))
			}),
		},
		{
			name: "snat commit",
			flow: &FlowMod{
				Table:    25,
				Priority: 100,
				Match:    "ct_state=+new+trk,dl_type=0x0800,nw_src=203.0.113.0/24",
				Actions:  "ct(commit,zone=9,nat(src=203.0.113.10:1024-65535)),goto_table:30",
			},
			want: buildStructured(25, 100, func(f *openflow.FlowMod) {
				trk := openflow.CTStateNew | openflow.CTStateTrk
				f.Match.AddCTState(trk, trk)
				f.Match.AddEthType(0x0800)
				_, ipNet, err := net.ParseCIDR("203.0.113.0/24")
				require.NoError(t, err)
				f.Match.AddIPv4SrcMasked(ipNet.IP, ipNet.Mask)
				nat := openflow.NewActionNATSrc(mustAddr("203.0.113.10"), netip.Addr{}, 1024, 65535)
				f.Instructions = append(f.Instructions,
					openflow.NewInstructionApplyActions(openflow.NewActionCTCommit(9, nat)),
					openflow.NewInstructionGotoTable(30))
			}),
		},
		{
			name: "snat address range",
			flow: &FlowMod{
				Table:    25,
				Priority: 100,
				Match:    "dl_type=0x0800",
				Actions:  "ct(commit,zone=9,nat(src=203.0.113.10-203.0.113.20:1024-65535))",
			},
			want: buildStructured(25, 100, func(f *openflow.FlowMod) {
				f.Match.AddEthType(0x0800)
				nat := openflow.NewActionNATSrc(mustAddr("203.0.113.10"), mustAddr("203.0.113.20"), 1024, 65535)
				f.Instructions = append(f.Instructions,
					openflow.NewInstructionApplyActions(openflow.NewActionCTCommit(9, nat)))
			}),
		},
		{
			name: "dnat commit",
			flow: &FlowMod{
				Table:    25,
				Priority: 200,
				Match:    "ct_state=+new+trk,in_port=7,dl_type=0x0800,nw_proto=6,nw_dst=203.0.113.10,tp_dst=443",
				Actions:  "ct(commit,zone=9,nat(dst=203.0.113.5:8443)),goto_table:30",
			},
			want: buildStructured(25, 200, func(f *openflow.FlowMod) {
				trk := openflow.CTStateNew | openflow.CTStateTrk
				f.Match.AddCTState(trk, trk)
				f.Match.AddInPort(7)
				f.Match.AddEthType(0x0800)
				f.Match.AddIPProto(6)
				f.Match.AddIPv4Dst(net.ParseIP("203.0.113.10"))
				f.Match.AddTCPDst(443)
				nat := openflow.NewActionNATDst(mustAddr("203.0.113.5"), 8443)
				f.Instructions = append(f.Instructions,
					openflow.NewInstructionApplyActions(openflow.NewActionCTCommit(9, nat)),
					openflow.NewInstructionGotoTable(30))
			}),
		},
		{
			name: "goto only",
			flow: &FlowMod{
				Table:    20,
				Priority: 1,
				Actions:  "goto_table:30",
			},
			want: buildStructured(20, 1, func(f *openflow.FlowMod) {
				f.Instructions = append(f.Instructions, openflow.NewInstructionGotoTable(30))
			}),
		},
		{
			name: "group action",
			flow: &FlowMod{
				Table:    21,
				Priority: 50,
				Match:    "dl_type=0x0800",
				Actions:  "group:7",
			},
			want: buildStructured(21, 50, func(f *openflow.FlowMod) {
				f.Match.AddEthType(0x0800)
				f.Instructions = append(f.Instructions,
					openflow.NewInstructionApplyActions(openflow.NewActionGroup(7)))
			}),
		},
		// The numbers and the values of these fields are written out, so that a
		// changed field number or length does not change both sides.
		{
			name: "ipv4 reply",
			flow: &FlowMod{
				Table:    40,
				Priority: 100,
				Match:    "dl_type=0x0800,ct_state=+est+trk,ct_nw_proto=6,ct_nw_src=192.0.2.0/24,ct_nw_dst=198.51.100.7,ct_tp_dst=443",
				Actions:  "goto_table:30",
			},
			want: buildStructured(40, 100, func(f *openflow.FlowMod) {
				f.Match.AddField(0x8000, 5, []byte{0x08, 0x00}, nil)
				f.Match.AddField(0x0001, 105, []byte{0, 0, 0, 0x22}, []byte{0, 0, 0, 0x22})
				f.Match.AddField(0x0001, 119, []byte{6}, nil)
				f.Match.AddField(0x0001, 120, []byte{192, 0, 2, 0}, []byte{255, 255, 255, 0})
				f.Match.AddField(0x0001, 121, []byte{198, 51, 100, 7}, nil)
				f.Match.AddField(0x0001, 125, []byte{0x01, 0xbb}, nil)
				f.Instructions = append(f.Instructions, openflow.NewInstructionGotoTable(30))
			}),
		},
		{
			name: "ipv4 reply to a port range",
			flow: &FlowMod{
				Table:    40,
				Priority: 100,
				Match:    "dl_type=0x0800,ct_state=+est+trk,ct_nw_proto=6,ct_nw_src=192.0.2.0/24,ct_nw_dst=198.51.100.7,ct_tp_dst=0x0400/0xfc00",
				Actions:  "goto_table:30",
			},
			want: buildStructured(40, 100, func(f *openflow.FlowMod) {
				f.Match.AddField(0x8000, 5, []byte{0x08, 0x00}, nil)
				f.Match.AddField(0x0001, 105, []byte{0, 0, 0, 0x22}, []byte{0, 0, 0, 0x22})
				f.Match.AddField(0x0001, 119, []byte{6}, nil)
				f.Match.AddField(0x0001, 120, []byte{192, 0, 2, 0}, []byte{255, 255, 255, 0})
				f.Match.AddField(0x0001, 121, []byte{198, 51, 100, 7}, nil)
				f.Match.AddField(0x0001, 125, []byte{0x04, 0x00}, []byte{0xfc, 0x00})
				f.Instructions = append(f.Instructions, openflow.NewInstructionGotoTable(30))
			}),
		},
		{
			name: "ipv6 reply",
			flow: &FlowMod{
				Table:    40,
				Priority: 100,
				Match:    "dl_type=0x86dd,ct_state=+est+trk,ct_nw_proto=17,ct_ipv6_src=2001:db8::/32,ct_ipv6_dst=2001:db8::7,ct_tp_dst=443",
				Actions:  "goto_table:30",
			},
			want: buildStructured(40, 100, func(f *openflow.FlowMod) {
				f.Match.AddField(0x8000, 5, []byte{0x86, 0xdd}, nil)
				f.Match.AddField(0x0001, 105, []byte{0, 0, 0, 0x22}, []byte{0, 0, 0, 0x22})
				f.Match.AddField(0x0001, 119, []byte{17}, nil)
				f.Match.AddField(0x0001, 122, []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, []byte{0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
				f.Match.AddField(0x0001, 123, []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x07}, nil)
				f.Match.AddField(0x0001, 125, []byte{0x01, 0xbb}, nil)
				f.Instructions = append(f.Instructions, openflow.NewInstructionGotoTable(30))
			}),
		},
		{
			name: "ipv6 reply to a port range",
			flow: &FlowMod{
				Table:    40,
				Priority: 100,
				Match:    "dl_type=0x86dd,ct_state=+est+trk,ct_nw_proto=17,ct_ipv6_src=2001:db8::/32,ct_ipv6_dst=2001:db8::7,ct_tp_dst=0x0400/0xfc00",
				Actions:  "goto_table:30",
			},
			want: buildStructured(40, 100, func(f *openflow.FlowMod) {
				f.Match.AddField(0x8000, 5, []byte{0x86, 0xdd}, nil)
				f.Match.AddField(0x0001, 105, []byte{0, 0, 0, 0x22}, []byte{0, 0, 0, 0x22})
				f.Match.AddField(0x0001, 119, []byte{17}, nil)
				f.Match.AddField(0x0001, 122, []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, []byte{0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
				f.Match.AddField(0x0001, 123, []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x07}, nil)
				f.Match.AddField(0x0001, 125, []byte{0x04, 0x00}, []byte{0xfc, 0x00})
				f.Instructions = append(f.Instructions, openflow.NewInstructionGotoTable(30))
			}),
		},
		{
			name: "arp reply",
			flow: &FlowMod{
				Table:    40,
				Priority: 200,
				Match:    "dl_type=0x0806,arp_op=2,arp_spa=192.0.2.5,arp_tpa=192.0.2.6,arp_sha=02:00:00:00:00:05",
				Actions:  "goto_table:30",
			},
			want: buildStructured(40, 200, func(f *openflow.FlowMod) {
				f.Match.AddField(0x8000, 5, []byte{0x08, 0x06}, nil)
				f.Match.AddField(0x8000, 21, []byte{0, 2}, nil)
				f.Match.AddField(0x8000, 22, []byte{192, 0, 2, 5}, nil)
				f.Match.AddField(0x8000, 23, []byte{192, 0, 2, 6}, nil)
				f.Match.AddField(0x8000, 24, []byte{0x02, 0, 0, 0, 0, 0x05}, nil)
				f.Instructions = append(f.Instructions, openflow.NewInstructionGotoTable(30))
			}),
		},
		{
			name: "neighbour advertisement",
			flow: &FlowMod{
				Table:    40,
				Priority: 200,
				Match:    "dl_type=0x86dd,nw_proto=58,icmpv6_type=136,icmpv6_code=0,nd_target=2001:db8::5,nd_tll=02:00:00:00:00:05",
				Actions:  "goto_table:30",
			},
			printed: "dl_type=0x86dd,nw_proto=58,icmp_type=136,icmp_code=0,nd_target=2001:db8::5,nd_tll=02:00:00:00:00:05",
			want: buildStructured(40, 200, func(f *openflow.FlowMod) {
				f.Match.AddField(0x8000, 5, []byte{0x86, 0xdd}, nil)
				f.Match.AddField(0x8000, 10, []byte{58}, nil)
				f.Match.AddField(0x8000, 29, []byte{136}, nil)
				f.Match.AddField(0x8000, 30, []byte{0}, nil)
				f.Match.AddField(0x8000, 31, []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x05}, nil)
				f.Match.AddField(0x8000, 33, []byte{0x02, 0, 0, 0, 0, 0x05}, nil)
				f.Instructions = append(f.Instructions, openflow.NewInstructionGotoTable(30))
			}),
		},
		{
			name: "neighbour solicitation",
			flow: &FlowMod{
				Table:    40,
				Priority: 200,
				Match:    "dl_type=0x86dd,nw_proto=58,icmpv6_type=135,icmpv6_code=0,nd_target=2001:db8::5,nd_sll=02:00:00:00:00:05",
				Actions:  "goto_table:30",
			},
			printed: "dl_type=0x86dd,nw_proto=58,icmp_type=135,icmp_code=0,nd_target=2001:db8::5,nd_sll=02:00:00:00:00:05",
			want: buildStructured(40, 200, func(f *openflow.FlowMod) {
				f.Match.AddField(0x8000, 5, []byte{0x86, 0xdd}, nil)
				f.Match.AddField(0x8000, 10, []byte{58}, nil)
				f.Match.AddField(0x8000, 29, []byte{135}, nil)
				f.Match.AddField(0x8000, 30, []byte{0}, nil)
				f.Match.AddField(0x8000, 31, []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x05}, nil)
				f.Match.AddField(0x8000, 32, []byte{0x02, 0, 0, 0, 0, 0x05}, nil)
				f.Instructions = append(f.Instructions, openflow.NewInstructionGotoTable(30))
			}),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := convertToOpenFlow(tt.flow)
			require.NoError(t, err)

			gotBytes, err := got.MarshalBinary()
			require.NoError(t, err)
			wantBytes, err := tt.want.MarshalBinary()
			require.NoError(t, err)

			assert.Equal(t, wantBytes, gotBytes)

			// And back: the match lies behind the 48 bytes of the header and
			// the fixed body.
			decoded := openflow.NewMatch()
			require.NoError(t, decoded.UnmarshalBinary(gotBytes[48:]))
			printed := tt.printed
			if printed == "" {
				printed = tt.flow.Match
			}
			assert.Equal(t, printed, formatMatchString(decoded))
			again := openflow.NewMatch()
			require.NoError(t, parseMatchString(again, printed))
			assert.Equal(t, got.Match.Fields, again.Fields)
		})
	}
}

// TestParseCTAction_Errors tests ct(...) action error handling.
func TestParseCTAction_Errors(t *testing.T) {
	tests := []struct {
		name string
		spec string
	}{
		{name: "unterminated", spec: "ct(commit"},
		{name: "bad table", spec: "ct(table=999)"},
		{name: "bad zone", spec: "ct(zone=70000)"},
		{name: "unknown argument", spec: "ct(frobnicate)"},
		{name: "bad nested nat", spec: "ct(nat(src=not-an-ip))"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseCTAction(tt.spec)
			require.Error(t, err)
		})
	}
}

// TestParseCTAction_Empty tests the bare ct() action.
func TestParseCTAction_Empty(t *testing.T) {
	action, err := parseCTAction("ct()")
	require.NoError(t, err)
	assert.Equal(t, uint16(0), action.Flags)
	assert.Equal(t, openflow.CTRecircNone, action.RecircTable)
	assert.Empty(t, action.Actions)
}

// TestParseNATAction_Errors tests nat(...) error handling.
func TestParseNATAction_Errors(t *testing.T) {
	tests := []struct {
		name string
		spec string
	}{
		{name: "unterminated", spec: "nat(src=1.2.3.4"},
		{name: "no direction", spec: "nat(1.2.3.4)"},
		{name: "empty value", spec: "nat(src=)"},
		{name: "bad direction", spec: "nat(both=1.2.3.4)"},
		{name: "ipv4-mapped src", spec: "nat(src=::ffff:192.0.2.1)"},
		{name: "unclosed bracket", spec: "nat(dst=[2001:db8::1)"},
		{name: "bracketed ipv4", spec: "nat(dst=[192.0.2.1]:80)"},
		{name: "text after the bracket", spec: "nat(dst=[2001:db8::1]80)"},
		{name: "bad src range max", spec: "nat(src=1.2.3.4-bogus)"},
		{name: "bad src port range", spec: "nat(src=1.2.3.4:a-b)"},
		{name: "bad src port range max", spec: "nat(src=1.2.3.4:1-b)"},
		{name: "bad dst addr", spec: "nat(dst=bogus)"},
		{name: "bad dst port", spec: "nat(dst=1.2.3.4:notaport)"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseNATAction(tt.spec)
			require.Error(t, err)
		})
	}
}

// TestParseNATAction_SinglePort tests the single-port SNAT form.
func TestParseNATAction_SinglePort(t *testing.T) {
	nat, err := parseNATAction("nat(src=203.0.113.10:4000)")
	require.NoError(t, err)
	assert.Equal(t, uint16(4000), nat.ProtoMin)
	assert.Equal(t, uint16(4000), nat.ProtoMax)
	assert.Equal(t, openflow.NXNATFSrc, nat.Flags&openflow.NXNATFSrc)
}

// TestParseNATAction_IPv6 tests the IPv6 forms, bracketed when they carry a
// port.
func TestParseNATAction_IPv6(t *testing.T) {
	low, high := netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::9")
	for spec, want := range map[string]*openflow.ActionNAT{
		"nat(src=2001:db8::1)":                            openflow.NewActionNATSrc(low, netip.Addr{}, 0, 0),
		"nat(src=[2001:db8::1])":                          openflow.NewActionNATSrc(low, netip.Addr{}, 0, 0),
		"nat(src=2001:db8::1-2001:db8::9)":                openflow.NewActionNATSrc(low, high, 0, 0),
		"nat(src=[2001:db8::1]-[2001:db8::9]:1024-65535)": openflow.NewActionNATSrc(low, high, 1024, 65535),
		"nat(dst=[2001:db8::1]:80)":                       openflow.NewActionNATDst(low, 80),
	} {
		got, err := parseNATAction(spec)
		require.NoError(t, err, spec)
		assert.Equal(t, want, got, spec)
	}
}

// TestValidateFlowMod_Encodes tests that a flow that parses but has no
// encoding is refused.
func TestValidateFlowMod_Encodes(t *testing.T) {
	require.NoError(t, ValidateFlowMod(&FlowMod{Match: "dl_type=0x86dd", Actions: "ct(commit,nat(dst=[2001:db8::1]:80))"}))
	err := ValidateFlowMod(&FlowMod{Match: "dl_type=0x0800", Actions: "ct(commit,nat(src=192.0.2.1-2001:db8::1))"})
	require.ErrorIs(t, err, openflow.ErrInvalidAction)
}

// TestParseActions_InvalidComposite tests error propagation through the
// top-level action parser.
func TestParseActions_InvalidComposite(t *testing.T) {
	tests := []string{
		"ct(commit,zone=bogus)",
		"group:notanumber",
		"goto_table:999",
		"goto_table:notanumber",
	}
	for _, spec := range tests {
		t.Run(spec, func(t *testing.T) {
			_, _, err := parseActions(spec)
			require.Error(t, err)
		})
	}
}

// TestDeleteFlowsByCookie_Validation tests argument validation.
func TestDeleteFlowsByCookie_Validation(t *testing.T) {
	ctx := context.Background()

	t.Run("empty bridge name", func(t *testing.T) {
		client, _ := setupTestClient(t)
		err := client.DeleteFlowsByCookie(ctx, "", 0x1, ^uint64(0))
		assert.ErrorIs(t, err, ErrInvalidBridgeName)
	})

	t.Run("zero cookie mask", func(t *testing.T) {
		client, _ := setupTestClient(t)
		err := client.DeleteFlowsByCookie(ctx, "br0", 0x1, 0)
		assert.ErrorIs(t, err, ErrInvalidCookieMask)
	})

	t.Run("not connected", func(t *testing.T) {
		client, _ := setupTestClient(t)
		client.connected.Store(false)
		err := client.DeleteFlowsByCookie(ctx, "br0", 0x1, ^uint64(0))
		assert.ErrorIs(t, err, ErrConnectionFailed)
	})

	t.Run("getOpenFlowClient failure", func(t *testing.T) {
		// Connected but no OpenFlow socket exists to dial.
		client, _ := setupTestClient(t)
		err := client.DeleteFlowsByCookie(ctx, "br0", 0x1, ^uint64(0))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to get OpenFlow client")
	})
}

// TestDeleteFlowStrict_Validation tests argument validation and fail-fast
// conversion before any connection is attempted.
func TestDeleteFlowStrict_Validation(t *testing.T) {
	ctx := context.Background()

	t.Run("empty bridge name", func(t *testing.T) {
		client, _ := setupTestClient(t)
		err := client.DeleteFlowStrict(ctx, "", &FlowMod{Priority: 1})
		assert.ErrorIs(t, err, ErrInvalidBridgeName)
	})

	t.Run("nil flow", func(t *testing.T) {
		client, _ := setupTestClient(t)
		err := client.DeleteFlowStrict(ctx, "br0", nil)
		assert.ErrorIs(t, err, ErrInvalidFlow)
	})

	t.Run("invalid match fails before dialing", func(t *testing.T) {
		client, _ := setupTestClient(t)
		err := client.DeleteFlowStrict(ctx, "br0", &FlowMod{Match: "in_port=bogus"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to convert flow")
	})

	t.Run("invalid cookie fails before dialing", func(t *testing.T) {
		client, _ := setupTestClient(t)
		err := client.DeleteFlowStrict(ctx, "br0", &FlowMod{Cookie: "not-a-cookie"})
		var invalid *ErrInvalidCookie
		require.ErrorAs(t, err, &invalid)
	})

	t.Run("not connected", func(t *testing.T) {
		client, _ := setupTestClient(t)
		client.connected.Store(false)
		err := client.DeleteFlowStrict(ctx, "br0", &FlowMod{Priority: 1, Cookie: "0xf1be000100000000"})
		assert.ErrorIs(t, err, ErrConnectionFailed)
	})

	t.Run("getOpenFlowClient failure", func(t *testing.T) {
		// Connected but no OpenFlow socket exists to dial.
		client, _ := setupTestClient(t)
		err := client.DeleteFlowStrict(ctx, "br0", &FlowMod{Priority: 1, Cookie: "0xf1be000100000000"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to get OpenFlow client")
	})
}

// TestParseMatchString_ConnectionOrigin tests the fields of a connection's
// original direction against the bytes the switch reads.
func TestParseMatchString_ConnectionOrigin(t *testing.T) {
	const v4, v6 = "ip,ct_state=+trk+est,", "ipv6,ct_state=+trk+est,"
	ones16 := []byte{
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	}
	host6 := []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x05}
	net6 := []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	mask32 := []byte{0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}

	cases := []struct {
		prefix, token string
		formatted     string // the token as printed; empty: as written
		field         uint8
		value, mask   []byte
		canonical     string
	}{
		{v4, "ct_nw_proto=0", "", 119, []byte{0}, nil, "0001:77:0:00/"},
		{v4, "ct_nw_proto=6", "", 119, []byte{6}, nil, "0001:77:0:06/"},
		{v6, "ct_nw_proto=255", "", 119, []byte{255}, nil, "0001:77:0:ff/"},
		{v4, "ct_nw_src=192.0.2.5", "", 120, []byte{192, 0, 2, 5}, nil, "0001:78:0:c0000205/"},
		{v4, "ct_nw_src=192.0.2.0/24", "", 120, []byte{192, 0, 2, 0}, []byte{255, 255, 255, 0}, "0001:78:1:c0000200/ffffff00"},
		{v4, "ct_nw_src=192.0.2.5/24", "ct_nw_src=192.0.2.0/24", 120, []byte{192, 0, 2, 0}, []byte{255, 255, 255, 0}, "0001:78:1:c0000200/ffffff00"},
		{v4, "ct_nw_src=192.0.2.5/32", "", 120, []byte{192, 0, 2, 5}, []byte{255, 255, 255, 255}, "0001:78:0:c0000205/"},
		{v4, "ct_nw_dst=198.51.100.7", "", 121, []byte{198, 51, 100, 7}, nil, "0001:79:0:c6336407/"},
		{v4, "ct_nw_dst=198.51.100.0/25", "", 121, []byte{198, 51, 100, 0}, []byte{255, 255, 255, 128}, "0001:79:1:c6336400/ffffff80"},
		{v6, "ct_ipv6_src=2001:db8::5", "", 122, host6, nil, "0001:7a:0:20010db8000000000000000000000005/"},
		{v6, "ct_ipv6_src=2001:db8::/32", "", 122, net6, mask32, "0001:7a:1:20010db8000000000000000000000000/ffffffff000000000000000000000000"},
		{v6, "ct_ipv6_src=2001:db8::5/128", "ct_ipv6_src=2001:db8::5", 122, host6, nil, "0001:7a:0:20010db8000000000000000000000005/"},
		{v6, "ct_ipv6_dst=2001:db8::5", "", 123, host6, nil, "0001:7b:0:20010db8000000000000000000000005/"},
		{v6, "ct_ipv6_dst=2001:db8::5/32", "ct_ipv6_dst=2001:db8::/32", 123, net6, mask32, "0001:7b:1:20010db8000000000000000000000000/ffffffff000000000000000000000000"},
		{v4, "ct_tp_dst=443", "", 125, []byte{0x01, 0xbb}, nil, "0001:7d:0:01bb/"},
		{v6, "ct_tp_dst=0x0400/0xfc00", "", 125, []byte{0x04, 0x00}, []byte{0xfc, 0x00}, "0001:7d:1:0400/fc00"},
		{v4, "ct_tp_dst=443/0xffff", "ct_tp_dst=443", 125, []byte{0x01, 0xbb}, nil, "0001:7d:0:01bb/"},
	}
	for _, tc := range cases {
		t.Run(tc.token, func(t *testing.T) {
			m := openflow.NewMatch()
			require.NoError(t, parseMatchString(m, tc.prefix+tc.token))
			require.Len(t, m.Fields, 3)
			f := m.Fields[2]
			assert.Equal(t, uint16(0x0001), f.Class)
			assert.Equal(t, tc.field, f.Field)
			assert.Equal(t, tc.value, f.Value)
			assert.Equal(t, tc.mask != nil, f.HasMask)
			assert.Equal(t, len(tc.value)+len(tc.mask), int(f.Length))
			if tc.mask != nil {
				assert.Equal(t, tc.mask, f.Mask)
			}

			want := tc.formatted
			if want == "" {
				want = tc.token
			}
			formatted := formatMatchString(m)
			assert.Contains(t, splitTopLevel(formatted), want, "formatted %q", formatted)
			again := openflow.NewMatch()
			require.NoError(t, parseMatchString(again, formatted))
			assert.Equal(t, m.Fields, again.Fields)

			canonical, err := CanonicalMatch(tc.token)
			require.NoError(t, err)
			assert.Equal(t, tc.canonical, canonical)
			written, err := CanonicalMatch(tc.prefix + tc.token)
			require.NoError(t, err)
			printed, err := CanonicalMatch(formatted)
			require.NoError(t, err)
			assert.Equal(t, written, printed)
		})
	}

	// A field the parser never builds: a value or a mask of another length is
	// not printed, and a mask that is no prefix is printed whole.
	for _, tc := range []struct {
		field       uint8
		value, mask []byte
		want        string
	}{
		{119, []byte{0, 6}, nil, ""},
		{120, host6, nil, ""},
		{120, []byte{192, 0, 2, 5}, []byte{255}, ""},
		{121, []byte{192, 0, 2, 5}, []byte{255, 0, 0, 255}, "ct_nw_dst=192.0.2.5/255.0.0.255"},
		{122, []byte{192, 0, 2, 5}, nil, ""},
		{123, host6, ones16[:4], ""},
		{123, host6, ones16, "ct_ipv6_dst=2001:db8::5/128"},
		{125, []byte{1}, nil, ""},
		{125, []byte{1, 0}, []byte{1}, ""},
	} {
		m := openflow.NewMatch()
		m.AddField(openflow.OFPXMCNxm1, tc.field, tc.value, tc.mask)
		assert.Equal(t, tc.want, formatMatchString(m), "field %d value %x mask %x", tc.field, tc.value, tc.mask)
	}
}

// TestParseMatchString_ConnectionOriginRefused tests that a value a field does
// not take is refused by the name of the field.
func TestParseMatchString_ConnectionOriginRefused(t *testing.T) {
	for _, tc := range []struct{ key, value string }{
		{"ct_nw_proto", ""},
		{"ct_nw_proto", "tcp"},
		{"ct_nw_proto", "-1"},
		{"ct_nw_proto", "256"},
		{"ct_nw_proto", "6/0xff"},
		{"ct_nw_src", ""},
		{"ct_nw_src", "2001:db8::5"},
		{"ct_nw_src", "2001:db8::/32"},
		{"ct_nw_src", "::ffff:192.0.2.5"},
		{"ct_nw_src", "192.0.2.0/33"},
		{"ct_nw_dst", ""},
		{"ct_nw_dst", "2001:db8::5"},
		{"ct_nw_dst", "192.0.2.0/"},
		{"ct_ipv6_src", ""},
		{"ct_ipv6_src", "192.0.2.5"},
		{"ct_ipv6_src", "192.0.2.0/24"},
		{"ct_ipv6_src", "2001:db8::/129"},
		{"ct_ipv6_src", "2001:db8::5%eth0"},
		{"ct_ipv6_dst", ""},
		{"ct_ipv6_dst", "192.0.2.5"},
		{"ct_tp_dst", ""},
		{"ct_tp_dst", "65536"},
		{"ct_tp_dst", "443/0"},
		{"ct_tp_dst", "0x0401/0xfc00"},
		{"ct_tp_dst", "0x0400/0x1fc00"},
	} {
		t.Run(tc.key+"="+tc.value, func(t *testing.T) {
			err := parseMatchString(openflow.NewMatch(), "ct_state=+trk+est,"+tc.key+"="+tc.value)
			var msgErr *MessageError
			require.ErrorAs(t, err, &msgErr)
			assert.Contains(t, msgErr.Msg, "invalid "+tc.key)
		})
	}
}

// TestParseMatchString_KeepsWrittenOrder tests that the fields reach the
// switch in the order they are written: it checks the prerequisites of a field
// against the fields before it.
func TestParseMatchString_KeepsWrittenOrder(t *testing.T) {
	type id struct {
		class uint16
		field uint8
	}
	for _, tc := range []struct {
		match string
		want  []id
	}{
		{"arp,arp_op=1,arp_spa=192.0.2.5,arp_tpa=192.0.2.6,arp_sha=02:00:00:00:00:05",
			[]id{{0x8000, 5}, {0x8000, 21}, {0x8000, 22}, {0x8000, 23}, {0x8000, 24}}},
		{"icmp6,icmpv6_type=135,icmpv6_code=0,nd_target=2001:db8::5,nd_sll=02:00:00:00:00:05",
			[]id{{0x8000, 5}, {0x8000, 10}, {0x8000, 29}, {0x8000, 30}, {0x8000, 31}, {0x8000, 32}}},
		{"icmp6,icmpv6_type=136,icmpv6_code=0,nd_target=2001:db8::5,nd_tll=02:00:00:00:00:05",
			[]id{{0x8000, 5}, {0x8000, 10}, {0x8000, 29}, {0x8000, 30}, {0x8000, 31}, {0x8000, 33}}},
		{"ip,ct_state=+trk+est+rpl,ct_nw_src=192.0.2.0/24,ct_nw_dst=198.51.100.7,ct_nw_proto=6,ct_tp_dst=443",
			[]id{{0x8000, 5}, {1, 105}, {1, 120}, {1, 121}, {1, 119}, {1, 125}}},
	} {
		t.Run(tc.match, func(t *testing.T) {
			m := openflow.NewMatch()
			require.NoError(t, parseMatchString(m, tc.match))
			// The order holds on the wire and after the formatter too.
			data, err := m.MarshalBinary()
			require.NoError(t, err)
			decoded := openflow.NewMatch()
			require.NoError(t, decoded.UnmarshalBinary(data))
			again := openflow.NewMatch()
			require.NoError(t, parseMatchString(again, formatMatchString(m)))
			for _, match := range []*openflow.Match{m, decoded, again} {
				got := make([]id, 0, len(match.Fields))
				for _, f := range match.Fields {
					got = append(got, id{f.Class, f.Field})
				}
				assert.Equal(t, tc.want, got)
			}
		})
	}
}
