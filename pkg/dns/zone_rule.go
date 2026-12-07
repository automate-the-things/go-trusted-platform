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

import "strings"

// ZoneForHostname returns the zone among zones that hostname falls under:
// the zone is the hostname itself or a parent of it on a label boundary.
// When several match, the longest (most specific) wins. Names compare
// case-insensitively with or without a trailing dot; the zone is returned
// as given. Empty zones are ignored; "" means no zone matches.
//
// This is the one rule for choosing the zone a certificate's TLSA record
// is published in: pkg/app's DANE publisher and the ACME TLSA hook both
// use it, so the two paths cannot drift.
func ZoneForHostname(hostname string, zones ...string) string {
	fqdn := canonicalName(hostname)
	if fqdn == "." {
		return ""
	}
	best, bestLen := "", 0
	for _, zone := range zones {
		z := canonicalName(zone)
		if z == "." {
			continue
		}
		if fqdn != z && !strings.HasSuffix(fqdn, "."+z) {
			continue
		}
		if len(z) > bestLen {
			best, bestLen = zone, len(z)
		}
	}
	return best
}

// canonicalName lower-cases name and makes it dot-terminated.
func canonicalName(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	return name
}
