// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

//go:build integration

package vpn

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// recordingCLI returns a CLI adapter whose platformctl is a script that writes
// its arguments, one per line, to the returned file and prints an empty list.
func recordingCLI(t *testing.T) (*CLIAdapter, string) {
	t.Helper()
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args")
	script := filepath.Join(dir, "platformctl")
	body := "#!/bin/sh\nprintf '%s\\n' \"$@\" > '" + argsFile + "'\necho '[]'\n"
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatalf("write the recording platformctl: %v", err)
	}
	t.Setenv(envPlatformCTL, script)

	cli := NewCLIAdapter()
	if err := cli.Setup(context.Background()); err != nil {
		t.Fatalf("CLI setup: %v", err)
	}
	t.Cleanup(func() { _ = cli.Teardown() })
	return cli, argsFile
}

// TestCLIAdapter_ListsOmitTheTenantFlagWhenEmpty: both list verbs run without
// --tenant for an empty tenant, the omission the tenant scope tests check, and
// pass the flag and its value otherwise.
func TestCLIAdapter_ListsOmitTheTenantFlagWhenEmpty(t *testing.T) {
	cli, argsFile := recordingCLI(t)
	verbs := map[string]func(tenantID string) error{
		"vpn peer list": func(tenantID string) error {
			_, err := cli.ListPeers(context.Background(), tenantID)
			return err
		},
		"vpn posture-policy list": func(tenantID string) error {
			_, err := cli.ListPosturePolicies(context.Background(), tenantID)
			return err
		},
	}
	for verb, list := range verbs {
		for _, tenantID := range []string{"", "acme"} {
			if err := list(tenantID); err != nil {
				t.Fatalf("%s for tenant %q: %v", verb, tenantID, err)
			}
			recorded, err := os.ReadFile(argsFile)
			if err != nil {
				t.Fatalf("read the recorded arguments: %v", err)
			}
			args := strings.Split(strings.TrimSuffix(string(recorded), "\n"), "\n")
			if !strings.Contains(strings.Join(args, " "), verb) {
				t.Fatalf("platformctl ran with %q, want %q among them", args, verb)
			}
			at := slices.Index(args, "--tenant")
			switch {
			case tenantID == "" && at >= 0:
				t.Errorf("%s with no tenant ran with %q, want no --tenant", verb, args)
			case tenantID != "" && (at < 0 || at+1 >= len(args) || args[at+1] != tenantID):
				t.Errorf("%s ran with %q, want --tenant %s", verb, args, tenantID)
			}
		}
	}
}
