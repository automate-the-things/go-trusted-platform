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
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/config"
	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/entities"
)

// examplesDir is the repository's examples/ tree, relative to this package.
const examplesDir = "../../examples"

// loadExampleConfig decodes one platform config document the way the yaml
// loaders do: unknown keys in the strict sections are refused, then the
// document is decoded into App (a duplicate key fails the decode).
func loadExampleConfig(doc []byte) error {
	if err := CheckPlatformConfigYAML(doc); err != nil {
		return err
	}
	var platform App
	return config.DecodeYAML(doc, &platform)
}

// exampleConfigPaths returns every config.yaml under root.
func exampleConfigPaths(t *testing.T, root string) []string {
	t.Helper()
	var paths []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && d.Name() == "config.yaml" {
			paths = append(paths, path)
		}
		return nil
	})
	require.NoError(t, err)
	return paths
}

// TestExampleConfigsLoad decodes every examples/**/config.yaml with the
// platform config loader, so a shipped example with a duplicate or unknown
// key fails the build (#1172).
func TestExampleConfigsLoad(t *testing.T) {
	paths := exampleConfigPaths(t, examplesDir)
	require.NotEmpty(t, paths, "no config.yaml found under %s", examplesDir)

	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			doc, err := os.ReadFile(path)
			require.NoError(t, err)
			require.NoError(t, loadExampleConfig(doc))
		})
	}
}

// TestLoadExampleConfigRefusesBadDocuments proves the loader the examples
// test relies on rejects the defects it is there to catch.
func TestLoadExampleConfigRefusesBadDocuments(t *testing.T) {
	tests := []struct {
		name string
		doc  string
	}{
		{
			name: "duplicate key",
			doc:  "tpm:\n  platform-pcr-bank: sha256\n  platform-pcr-bank: sha256\n",
		},
		{
			name: "unknown key in a strict section",
			doc:  "sdn:\n  no-such-key: true\n",
		},
		{
			name: "malformed yaml",
			doc:  "tpm: [\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Error(t, loadExampleConfig([]byte(tt.doc)))
		})
	}
}


// documentationPrefixes are the ranges set aside for documentation: the three
// RFC 5737 IPv4 blocks and the RFC 3849 IPv6 block. No host answers there, so a
// server example must not forward to them or publish a record in them.
var documentationPrefixes = []netip.Prefix{
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("2001:db8::/32"),
}

// isDocumentationAddress reports whether value, an address with or without a
// port (and with or without a scheme), lies in a documentation range. A value
// that is not an address, such as a ${...} placeholder, is not one.
func isDocumentationAddress(value string) bool {
	value = strings.TrimSpace(value)
	if strings.Contains(value, "${") {
		return false
	}
	if i := strings.Index(value, "://"); i >= 0 {
		value = value[i+3:]
	}
	addr, err := netip.ParseAddr(value)
	if err != nil {
		host, _, splitErr := net.SplitHostPort(value)
		if splitErr != nil {
			return false
		}
		if addr, err = netip.ParseAddr(host); err != nil {
			return false
		}
	}
	addr = addr.Unmap()
	for _, prefix := range documentationPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// zoneOwnerName returns the fully qualified, lower-case owner name of a record
// name inside zone: "@" is the apex, a name ending in a dot is absolute and
// any other name is relative to the zone.
func zoneOwnerName(name, zone string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	switch {
	case name == "@" || name == "":
		return zone
	case strings.HasSuffix(name, "."):
		return name
	default:
		return name + "." + zone
	}
}

// zoneDNSViolations returns what in one server's forwarders and zone would
// leave it unable to answer: a forwarder or an A or AAAA value in a
// documentation range, and an NS record that names a host inside the zone
// with no A or AAAA record there.
func zoneDNSViolations(server string, forwarders []string, zone entities.Zone) []string {
	var violations []string
	for _, forwarder := range forwarders {
		if isDocumentationAddress(forwarder) {
			violations = append(violations, fmt.Sprintf("%s: forwarder %s is a documentation address", server, forwarder))
		}
	}
	zoneName := strings.ToLower(strings.TrimSpace(zone.Name))
	if zoneName != "" && !strings.HasSuffix(zoneName, ".") {
		zoneName += "."
	}
	addressed := map[string]bool{}
	for _, record := range zone.RecordSet.ARecords {
		if record == nil {
			continue
		}
		addressed[zoneOwnerName(record.Name, zoneName)] = true
		if isDocumentationAddress(record.Value) {
			violations = append(violations, fmt.Sprintf("%s: A %s is a documentation address (%s)", server, record.Name, record.Value))
		}
	}
	for _, record := range zone.RecordSet.AAAARecords {
		if record == nil {
			continue
		}
		addressed[zoneOwnerName(record.Name, zoneName)] = true
		if isDocumentationAddress(record.Value) {
			violations = append(violations, fmt.Sprintf("%s: AAAA %s is a documentation address (%s)", server, record.Name, record.Value))
		}
	}
	for _, record := range zone.RecordSet.NSRecords {
		if record == nil {
			continue
		}
		host := zoneOwnerName(record.Value, zoneName)
		if host != zoneName && !strings.HasSuffix(host, "."+zoneName) {
			continue // out of zone: its address is another zone's business
		}
		if !addressed[host] {
			violations = append(violations, fmt.Sprintf("%s: NS %s names %s, which has no A or AAAA record in the zone", server, record.Name, host))
		}
	}
	return violations
}

// exampleDNSViolations decodes one platform config document into App, as
// loadExampleConfig does, and returns the violations of its internal and
// public DNS servers. hasDNS reports whether the document has a server to
// check.
func exampleDNSViolations(doc []byte) (violations []string, hasDNS bool, err error) {
	var platform App
	if err := config.DecodeYAML(doc, &platform); err != nil {
		return nil, false, err
	}
	if platform.DNSConfig == nil {
		return nil, false, nil
	}
	if internal := platform.DNSConfig.InternalServer; internal != nil {
		hasDNS = true
		violations = append(violations, zoneDNSViolations("internal", internal.Forwarders, internal.Zone)...)
	}
	if public := platform.DNSConfig.PublicServer; public != nil {
		hasDNS = true
		violations = append(violations, zoneDNSViolations("public", public.Forwarders, public.Zone)...)
	}
	return violations, hasDNS, nil
}

// TestExampleConfigsServeNoDocumentationDNSAddresses requires every example
// server config to forward to no documentation address, to publish no A or
// AAAA record at one, and to give every in-zone name server an address: a
// server started from an example must be able to answer (#3250).
func TestExampleConfigsServeNoDocumentationDNSAddresses(t *testing.T) {
	paths := exampleConfigPaths(t, examplesDir)
	require.NotEmpty(t, paths)
	checked := 0
	for _, path := range paths {
		doc, err := os.ReadFile(path)
		require.NoError(t, err, path)
		violations, hasDNS, err := exampleDNSViolations(doc)
		require.NoError(t, err, path)
		if hasDNS {
			checked++
		}
		require.Empty(t, violations, path)
	}
	require.Positive(t, checked, "no example config has a DNS section to check")
}

// TestExampleDNSViolationsCatchBadDocuments shows the check catches each kind
// of violation and passes a document that has none.
func TestExampleDNSViolationsCatchBadDocuments(t *testing.T) {
	const zone = "  internal:\n    zone:\n      name: dev.example.internal.\n      records:\n"
	tests := []struct {
		name string
		doc  string
		want string
	}{
		{
			name: "documentation forwarder",
			doc:  "dns:\n  internal:\n    forwarders:\n    - 198.51.100.1\n",
			want: "forwarder 198.51.100.1",
		},
		{
			name: "documentation forwarder with a port",
			doc:  "dns:\n  public:\n    forwarders:\n    - 203.0.113.1:53\n",
			want: "forwarder 203.0.113.1:53",
		},
		{
			name: "documentation A value",
			doc:  "dns:\n" + zone + "        a:\n        - name: ns2\n          value: 192.0.2.7\n",
			want: "A ns2",
		},
		{
			name: "documentation AAAA value",
			doc:  "dns:\n" + zone + "        aaaa:\n        - name: ns2\n          value: 2001:db8::7\n",
			want: "AAAA ns2",
		},
		{
			name: "NS host without an address",
			doc: "dns:\n" + zone + "        a:\n        - name: ns1\n          value: ${PRIVATE_IPv4}\n" +
				"        ns:\n        - name: dev.example.internal.\n          value: ns2.dev.example.internal.\n",
			want: "names ns2.dev.example.internal.",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			violations, hasDNS, err := exampleDNSViolations([]byte(tt.doc))
			require.NoError(t, err)
			require.True(t, hasDNS)
			require.Len(t, violations, 1)
			require.Contains(t, violations[0], tt.want)
		})
	}

	good := "dns:\n  internal:\n    forwarders: []\n    zone:\n      name: dev.example.internal.\n      records:\n" +
		"        a:\n        - name: ns1\n          value: ${PRIVATE_IPv4}\n" +
		"        ns:\n        - name: dev.example.internal.\n          value: ns1.dev.example.internal.\n" +
		"        - name: dev.example.internal.\n          value: ns.example.net.\n"
	violations, hasDNS, err := exampleDNSViolations([]byte(good))
	require.NoError(t, err)
	require.True(t, hasDNS)
	require.Empty(t, violations)
}
