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

package daemon

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	// publicAddressKeyLine matches a top-level public-ipv4 or public-ipv6 key,
	// set or commented out.
	publicAddressKeyLine = regexp.MustCompile(`(?m)^(# ?)?public-ipv[46]:`)
	// publicIPLookupOnLine matches a top-level public-ip-lookup key set to true.
	publicIPLookupOnLine = regexp.MustCompile(`(?m)^public-ip-lookup:\s*true\b`)
)

// TestShippedTemplates_PublicAddressKeyNamed holds every shipped template to
// docs/daemon/configuration.md §Public addresses: a template that uses
// ${PUBLIC_IPv4} or ${PUBLIC_IPv6} names the public-ipv4 or public-ipv6 key
// that fills it, and no shipped template turns the outside lookup on.
func TestShippedTemplates_PublicAddressKeyNamed(t *testing.T) {
	users := 0
	err := filepath.WalkDir(shippedTemplateRoot, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || filepath.Ext(path) != ".yaml" {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		text := string(raw)
		if publicIPLookupOnLine.MatchString(text) {
			t.Errorf("%s sets public-ip-lookup: true; a shipped template never turns the outside request on", path)
		}
		if !strings.Contains(text, "${PUBLIC_IPv4}") && !strings.Contains(text, "${PUBLIC_IPv6}") {
			return nil
		}
		users++
		if !publicAddressKeyLine.MatchString(text) {
			t.Errorf("%s uses a public address macro but names no top-level public-ipv4 or public-ipv6 key", path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", shippedTemplateRoot, err)
	}
	if users == 0 {
		t.Fatal("no shipped template uses a public address macro; the check above proved nothing")
	}
}
