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

package dns

import "testing"

func TestZoneForHostname(t *testing.T) {
	zones := []string{"internal.example.", "example.com.", "", "lab.example.com"}
	cases := []struct {
		hostname string
		want     string
	}{
		{"www.example.com", "example.com."},
		{"www.example.com.", "example.com."},
		{"WWW.Example.COM", "example.com."},
		{"example.com", "example.com."},
		{"node1.internal.example", "internal.example."},
		// The longest configured zone wins.
		{"pi.lab.example.com", "lab.example.com"},
		// A label boundary is required: "badexample.com" is not under "example.com.".
		{"badexample.com", ""},
		{"www.other.org", ""},
		{"", ""},
	}
	for _, tc := range cases {
		if got := ZoneForHostname(tc.hostname, zones...); got != tc.want {
			t.Errorf("ZoneForHostname(%q) = %q, want %q", tc.hostname, got, tc.want)
		}
	}
	if got := ZoneForHostname("www.example.com"); got != "" {
		t.Errorf("ZoneForHostname with no zones = %q, want empty", got)
	}
}
