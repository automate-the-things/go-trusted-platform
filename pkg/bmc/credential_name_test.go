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

package bmc

import "testing"

func TestCredentialName(t *testing.T) {
	for _, tc := range []struct {
		address string
		port    int
		want    string
	}{
		{"192.0.2.10", 0, "192.0.2.10"},
		{"192.0.2.10", 443, "192.0.2.10"},
		{"192.0.2.10", 623, "192.0.2.10"},
		{"192.0.2.10", 8443, "192.0.2.10:8443"},
		{"bmc.example.test", 443, "bmc.example.test"},
		{"bmc.example.test", 6230, "bmc.example.test:6230"},
		{"2001:db8::10", 443, "2001:db8::10"},
		{"2001:db8::10", 8443, "[2001:db8::10]:8443"},
	} {
		got := CredentialName(tc.address, tc.port)
		if got != tc.want {
			t.Errorf("CredentialName(%q, %d) = %q, want %q", tc.address, tc.port, got, tc.want)
		}
		if err := validateName(got); err != nil {
			t.Errorf("CredentialName(%q, %d) is not a valid store name: %v", tc.address, tc.port, err)
		}
		if back := NameFromCredentialPath(CredentialPath(got)); back != got {
			t.Errorf("name from the path of %q = %q", got, back)
		}
	}
}

// Only IPMI on UDP 623 and Redfish on TCP 443 are one controller and share a
// name. On any other port number the UDP and the TCP service have a name each.
func TestConfigCredentialName_UDPAndTCPServices(t *testing.T) {
	for _, tc := range []struct {
		address  string
		port     int
		protocol Protocol
		want     string
	}{
		{"192.0.2.10", 443, ProtocolRedfish, "192.0.2.10"},
		{"192.0.2.10", 0, ProtocolRedfish, "192.0.2.10"},
		{"192.0.2.10", 623, ProtocolIPMI, "192.0.2.10"},
		{"192.0.2.10", 623, ProtocolRedfish, "192.0.2.10:623"},
		{"2001:db8::10", 623, ProtocolRedfish, "[2001:db8::10]:623"},
		{"192.0.2.10", 8443, ProtocolRedfish, "192.0.2.10:8443"},
		{"192.0.2.10", 0, ProtocolIPMI, "192.0.2.10"},
		{"192.0.2.10", 8443, ProtocolIPMI, "192.0.2.10:udp-8443"},
		{"192.0.2.10", 443, ProtocolIPMI, "192.0.2.10:udp-443"},
		{"2001:db8::10", 8443, ProtocolIPMI, "[2001:db8::10]:udp-8443"},
	} {
		cfg := &Config{Address: tc.address, Port: tc.port, Protocol: tc.protocol}
		if got := ConfigCredentialName(cfg); got != tc.want {
			t.Errorf("ConfigCredentialName(%s, %d, %s) = %q, want %q", tc.address, tc.port, tc.protocol, got, tc.want)
		}
		if err := validateName(tc.want); err != nil {
			t.Errorf("%q is not a valid store name: %v", tc.want, err)
		}
		if back := NameFromCredentialPath(CredentialPath(tc.want)); back != tc.want {
			t.Errorf("name from the path of %q = %q", tc.want, back)
		}
	}
}

// An IPv6 address that ends like a port never names another controller.
func TestCredentialName_ControllersStayApart(t *testing.T) {
	type controller struct {
		address string
		port    int
	}
	seen := map[string]controller{}
	for _, c := range []controller{
		{"192.0.2.10", 443}, {"192.0.2.10", 8443}, {"192.0.2.10", 8444},
		{"bmc.example.test", 443}, {"bmc.example.test", 8443},
		{"2001:db8::10", 443}, {"2001:db8::10", 8443}, {"2001:db8::10:8443", 443},
	} {
		name := CredentialName(c.address, c.port)
		if other, ok := seen[name]; ok {
			t.Errorf("%v and %v share the name %q", c, other, name)
		}
		seen[name] = c
	}
}
