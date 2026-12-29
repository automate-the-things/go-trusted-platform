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

package app

import (
	"context"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/dns"
)

// TestRunEnrollCore_StepDNSRegister_AddressIsOneLabel checks that a BMC
// addressed by IP is registered under one label, so that DNS registration
// puts the record in the configured zone. With the dots of the address in the
// name the record goes to a new zone, which refuses the next enrollment.
func TestRunEnrollCore_StepDNSRegister_AddressIsOneLabel(t *testing.T) {
	const zone = "example.internal."
	tests := []struct {
		name string
		host string
		want string
	}{
		{"IPv4", "192.0.2.10", "192-0-2-10"},
		{"IPv6", "2001:db8::10", "2001-db8--10"},
		{"Label", "node-01", "node-01"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gotHostname, gotAddress string
			core := minimalCore(t)
			core.dnsRegister = func(_ context.Context, hostname, address, zoneName string) (string, error) {
				gotHostname, gotAddress = hostname, address
				return hostname + "-bmc." + zoneName, nil
			}

			result, err := runEnrollCore(context.Background(), 1, tt.host, "bmc:443", zone, enrollmentFlags{DNSRegister: true}, core)
			if err != nil {
				t.Fatalf("runEnrollCore: %v", err)
			}
			if gotHostname != tt.want {
				t.Errorf("registered host name = %q, want %q", gotHostname, tt.want)
			}
			if gotAddress != tt.host {
				t.Errorf("registered address = %q, want %q", gotAddress, tt.host)
			}

			hostname, subdomains, rootDomain, _, err := dns.ParseDomainName(result.DNSName)
			if err != nil {
				t.Fatalf("ParseDomainName(%q): %v", result.DNSName, err)
			}
			if hostname != tt.want+"-bmc" || subdomains != "" || rootDomain != "example.internal" {
				t.Errorf("%q is record %q in zone %q below %q, want record %q in the configured zone",
					result.DNSName, hostname, subdomains, rootDomain, tt.want+"-bmc")
			}
		})
	}
}
