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
	"net/netip"
	"regexp"
	"strings"
	"testing"
)

// testFamily runs one test body with the addresses of one family. A test
// writes its addresses and flow matches in their IPv4 form, and the family
// renders them as its own.
type testFamily struct {
	ipv6 bool
}

// The IPv4 forms a test writes: a /24 prefix, an address with a port, the
// source of a nat() action, and an address alone.
var (
	ipv4PrefixText   = regexp.MustCompile(`\b(\d+)\.(\d+)\.(\d+)\.(\d+)/24\b`)
	ipv4AddrPortText = regexp.MustCompile(`\b(\d+)\.(\d+)\.(\d+)\.(\d+):(\d+)\b`)
	ipv4NATText      = regexp.MustCompile(`nat\(src=(\d+)\.(\d+)\.(\d+)\.(\d+)\)`)
	ipv4AddrText     = regexp.MustCompile(`\b(\d+)\.(\d+)\.(\d+)\.(\d+)\b`)
	ipv4TypeText     = regexp.MustCompile(`dl_type=0x0800`)
	ipv4MatchText    = regexp.MustCompile(`nw_(src|dst)=`)
)

// text renders s, written in its IPv4 form, in the family.
func (f testFamily) text(s string) string {
	if !f.ipv6 {
		return s
	}
	s = ipv4PrefixText.ReplaceAllString(s, "2001:db8:$1:$2:$3::$4/80")
	s = strings.ReplaceAll(s, "::0/80", "::/80")
	s = ipv4AddrPortText.ReplaceAllString(s, "[2001:db8:$1:$2:$3::$4]:$5")
	s = ipv4NATText.ReplaceAllString(s, "nat(src=[2001:db8:$1:$2:$3::$4])")
	s = ipv4AddrText.ReplaceAllString(s, "2001:db8:$1:$2:$3::$4")
	s = ipv4TypeText.ReplaceAllString(s, "dl_type=0x86dd")
	return ipv4MatchText.ReplaceAllString(s, "ipv6_$1=")
}

func (f testFamily) addr(s string) netip.Addr         { return netip.MustParseAddr(f.text(s)) }
func (f testFamily) addrPort(s string) netip.AddrPort { return netip.MustParseAddrPort(f.text(s)) }
func (f testFamily) prefix(s string) netip.Prefix     { return netip.MustParsePrefix(f.text(s)) }

// vip builds a two-backend TCP VIP.
func (f testFamily) vip() VIP {
	return VIP{
		Address:  f.addr("198.19.100.10"),
		Port:     443,
		Protocol: ProtocolTCP,
		Backends: []Backend{
			{Address: f.addr("198.18.1.5"), Port: 8443, Weight: 2},
			{Address: f.addr("198.18.1.6"), Port: 8443},
		},
	}
}

// eachFamily runs test as the subtests ipv4 and ipv6.
func eachFamily(t *testing.T, test func(t *testing.T, f testFamily)) {
	t.Helper()
	t.Run("ipv4", func(t *testing.T) { test(t, testFamily{}) })
	t.Run("ipv6", func(t *testing.T) { test(t, testFamily{ipv6: true}) })
}
