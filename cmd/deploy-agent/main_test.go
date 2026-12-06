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

package main

import (
	"errors"
	"io"
	"slices"
	"testing"
)

// TestParseArgsRequiresDeployer: the agent serves named deployers only, so
// -deployer is required; it is repeatable and takes comma-separated names.
func TestParseArgsRequiresDeployer(t *testing.T) {
	base := []string{"-cert=a.crt", "-key=a.key", "-client-ca=ca.pem"}

	for _, extra := range [][]string{nil, {"-deployer="}, {"-deployer= , "}} {
		_, err := parseArgs(append(slices.Clone(base), extra...), io.Discard)
		if !errors.Is(err, errUsage) {
			t.Fatalf("parseArgs(%q) error = %v, want errUsage", extra, err)
		}
	}

	c, err := parseArgs(append(slices.Clone(base),
		"-deployer=ops.example, ci.example", "-deployer=backup.example"), io.Discard)
	if err != nil {
		t.Fatalf("parseArgs: %v", err)
	}
	want := []string{"ops.example", "ci.example", "backup.example"}
	if !slices.Equal(c.deployers, want) {
		t.Fatalf("deployers = %q, want %q", c.deployers, want)
	}
}
