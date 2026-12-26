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
	"net/netip"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/openflow"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseMatchString_NeighbourFields(t *testing.T) {
	v4 := netip.MustParseAddr("192.0.2.5").AsSlice()
	v6 := netip.MustParseAddr("2001:db8::5").AsSlice()
	cases := []struct {
		prefix, token string
		field         int
		value         []byte
	}{
		{"arp,", "arp_spa=192.0.2.5", int(openflow.OFPXMTOFBArpSpa), v4},
		{"arp,", "arp_tpa=192.0.2.5", int(openflow.OFPXMTOFBArpTpa), v4},
		{"arp,", "arp_sha=02:00:00:00:00:05", int(openflow.OFPXMTOFBArpSha), []byte{2, 0, 0, 0, 0, 5}},
		{"icmp6,icmpv6_type=135,", "nd_target=2001:db8::5", int(openflow.OFPXMTOFBIPv6NdTarget), v6},
		{"arp,", "arp_op=1", int(openflow.OFPXMTOFBArpOp), []byte{0, 1}},
		{"arp,", "arp_op=65535", int(openflow.OFPXMTOFBArpOp), []byte{0xff, 0xff}},
		{"icmp6,icmpv6_type=135,", "nd_sll=02:00:00:00:00:05", int(openflow.OFPXMTOFBIPv6NdSll), []byte{2, 0, 0, 0, 0, 5}},
		{"icmp6,icmpv6_type=136,", "nd_tll=02:00:00:00:00:05", int(openflow.OFPXMTOFBIPv6NdTll), []byte{2, 0, 0, 0, 0, 5}},
	}
	for _, tc := range cases {
		t.Run(tc.token, func(t *testing.T) {
			m := openflow.NewMatch()
			require.NoError(t, parseMatchString(m, tc.prefix+tc.token))
			var got []openflow.OXMField
			for _, f := range m.Fields {
				if f.Class == openflow.OFPXMCOpenflowBasic && int(f.Field) == tc.field {
					got = append(got, f)
				}
			}
			require.Len(t, got, 1)
			assert.False(t, got[0].HasMask)
			assert.Equal(t, tc.value, []byte(got[0].Value))

			formatted := formatMatchString(m)
			assert.Contains(t, strings.Split(formatted, ","), tc.token, "formatted %q", formatted)

			again := openflow.NewMatch()
			require.NoError(t, parseMatchString(again, formatted))
			assert.Equal(t, m.Fields, again.Fields)
		})
	}

	// Hexadecimal is read as the same operation code.
	m := openflow.NewMatch()
	require.NoError(t, parseMatchString(m, "arp,arp_op=0x2"))
	assert.Equal(t, "dl_type=0x0806,arp_op=2", formatMatchString(m))
}

func TestParseMatchString_NeighbourFieldsRefused(t *testing.T) {
	for _, tc := range []struct{ prefix, key, value string }{
		{"arp,", "arp_spa", "2001:db8::5"},
		{"arp,", "arp_spa", "192.0.2.0/24"},
		{"arp,", "arp_tpa", "nowhere"},
		{"arp,", "arp_sha", "02:00:00:00:00"},
		{"arp,", "arp_sha", "02:00:00:00:00:00:00:05"},
		{"icmp6,icmpv6_type=135,", "nd_target", "2001:db8::/64"},
		{"icmp6,icmpv6_type=135,", "nd_target", "2001:db8::5/128"},
		{"icmp6,icmpv6_type=135,", "nd_target", "fe80::5%eth0"},
		{"icmp6,icmpv6_type=135,", "nd_target", "::ffff:192.0.2.5"},
		{"icmp6,icmpv6_type=135,", "nd_target", "192.0.2.5"},
		{"arp,", "arp_op", ""},
		{"arp,", "arp_op", "request"},
		{"arp,", "arp_op", "65536"},
		{"arp,", "arp_op", "0x10001"},
		{"arp,", "arp_op", "1/0xffff"},
		{"arp,", "arp_sha", "02:00:00:00:00:05/ff:ff:ff:ff:ff:ff"},
		{"icmp6,icmpv6_type=135,", "nd_sll", "02:00:00:00:00"},
		{"icmp6,icmpv6_type=135,", "nd_sll", "02:00:00:00:00:00:00:05"},
		{"icmp6,icmpv6_type=135,", "nd_sll", "02:00:00:00:00:05/ff:ff:ff:ff:ff:ff"},
		{"icmp6,icmpv6_type=136,", "nd_tll", "02:00:00:00:00"},
		{"icmp6,icmpv6_type=136,", "nd_tll", "02:00:00:00:00:00:00:05"},
		{"icmp6,icmpv6_type=136,", "nd_tll", "02:00:00:00:00:05/ff:ff:ff:ff:ff:ff"},
	} {
		t.Run(tc.key+"="+tc.value, func(t *testing.T) {
			err := parseMatchString(openflow.NewMatch(), tc.prefix+tc.key+"="+tc.value)
			var msgErr *MessageError
			require.ErrorAs(t, err, &msgErr)
			assert.Contains(t, msgErr.Msg, "invalid "+tc.key)
		})
	}
}
