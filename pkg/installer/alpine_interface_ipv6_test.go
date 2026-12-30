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

package installer

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestGenerateInterfaceConfig_StaticIPv6OnlyWritesNoEmptyIPv4Address pins the
// whole stanza of a static interface for each address family it can carry.
func TestGenerateInterfaceConfig_StaticIPv6OnlyWritesNoEmptyIPv4Address(t *testing.T) {
	const (
		common = "    mtu 9000\n" +
			"    dns-nameservers 2001:db8::53\n" +
			"    up ip route add 2001:db8:1::/48 via 2001:db8::2\n"
		inet6 = "\niface eth0 inet6 static\n" +
			"    address 2001:db8::10/64\n" +
			"    gateway 2001:db8::1\n"
		inet4 = "iface eth0 inet static\n" +
			"    address 198.51.100.10\n" +
			"    netmask 255.255.255.0\n" +
			"    gateway 198.51.100.1\n"
		head = "# Interface: eth0\nauto eth0\n"
	)
	cases := []struct {
		name       string
		ipv4, ipv6 bool
		want       string
	}{
		{"IPv6 only", false, true, head + "iface eth0 inet manual\n" + common + inet6 + "\n"},
		{"IPv4 only", true, false, head + inet4 + common + "\n"},
		{"both", true, true, head + inet4 + common + inet6 + "\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// The netmask and gateway stay set without an IPv4 address: they
			// must not be written on their own.
			iface := &InterfaceConfig{
				Name:        "eth0",
				Type:        InterfaceTypeStatic,
				AutoStart:   true,
				IPv4Netmask: "255.255.255.0",
				IPv4Gateway: "198.51.100.1",
				MTU:         9000,
				DNS:         []string{"2001:db8::53"},
				Routes:      []RouteConfig{{Destination: "2001:db8:1::/48", Gateway: "2001:db8::2"}},
			}
			if tc.ipv4 {
				iface.IPv4Address = "198.51.100.10"
			}
			if tc.ipv6 {
				iface.IPv6Address = "2001:db8::10/64"
				iface.IPv6Gateway = "2001:db8::1"
			}
			ai := &alpineInstaller{logger: createTestLogger(), config: &OSConfig{OS: OSAlpine}}
			got := ai.generateInterfaceConfig(iface)
			for line := range strings.Lines(got) {
				assert.NotEqual(t, "address", strings.TrimSpace(line), "an address line with no value")
			}
			assert.Equal(t, tc.want, got)
		})
	}
}
