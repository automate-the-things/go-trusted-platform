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

package kms

import (
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
)

func TestParseDuration_ValidDurations(t *testing.T) {
	tests := []struct {
		input    string
		expected time.Duration
	}{
		{"1h", time.Hour},
		{"24h", 24 * time.Hour},
		{"30m", 30 * time.Minute},
		{"1s", time.Second},
		{"1d", 24 * time.Hour},
		{"7d", 7 * 24 * time.Hour},
		{"30d", 30 * 24 * time.Hour},
		{"365d", 365 * 24 * time.Hour},
		{"2h30m", 2*time.Hour + 30*time.Minute},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			result, err := parseDuration(tt.input)
			if err != nil {
				t.Errorf("unexpected error for %q: %v", tt.input, err)
			}
			if result != tt.expected {
				t.Errorf("parseDuration(%q) = %v, want %v", tt.input, result, tt.expected)
			}
		})
	}
}

func TestParseDuration_InvalidDurations(t *testing.T) {
	invalidInputs := []string{
		"",
		"invalid",
		"abc",
		"1y", // years not supported
		"-1d",
	}

	for _, input := range invalidInputs {
		t.Run(input, func(t *testing.T) {
			_, err := parseDuration(input)
			if err == nil {
				t.Errorf("expected error for %q", input)
			}
		})
	}
}

func TestErrInvalidWrappingAlgorithm_Error(t *testing.T) {
	err := ErrInvalidWrappingAlgorithm{Algorithm: "test-alg"}
	errStr := err.Error()

	if !strings.Contains(errStr, "invalid wrapping algorithm") {
		t.Errorf("error message %q should contain 'invalid wrapping algorithm'", errStr)
	}
	if !strings.Contains(errStr, "test-alg") {
		t.Errorf("error message %q should contain 'test-alg'", errStr)
	}
}

func TestErrInvalidExportFormat_Error(t *testing.T) {
	err := ErrInvalidExportFormat{Format: "bad-format"}
	errStr := err.Error()

	if !strings.Contains(errStr, "invalid export format") {
		t.Errorf("error message %q should contain 'invalid export format'", errStr)
	}
	if !strings.Contains(errStr, "bad-format") {
		t.Errorf("error message %q should contain 'bad-format'", errStr)
	}
}

func TestErrSetKeyPolicyFailed_Error(t *testing.T) {
	err := ErrSetKeyPolicyFailed{KeyID: "my-key", Err: ErrInvalidKeyAlgorithm{Algorithm: "test"}}
	errStr := err.Error()

	if !strings.Contains(errStr, "failed to set policy") {
		t.Errorf("error message %q should contain 'failed to set policy'", errStr)
	}
	if !strings.Contains(errStr, "my-key") {
		t.Errorf("error message %q should contain 'my-key'", errStr)
	}
}

func TestErrInvalidDuration_Error(t *testing.T) {
	err := ErrInvalidDuration{Value: "1y", Err: ErrInvalidKeyAlgorithm{Algorithm: "test"}}
	errStr := err.Error()

	if !strings.Contains(errStr, "invalid duration format") {
		t.Errorf("error message %q should contain 'invalid duration format'", errStr)
	}
	if !strings.Contains(errStr, "1y") {
		t.Errorf("error message %q should contain '1y'", errStr)
	}
}

func TestErrKeyRevokeFailed_Error(t *testing.T) {
	err := ErrKeyRevokeFailed{KeyID: "my-key", Err: ErrInvalidKeyAlgorithm{Algorithm: "test"}}
	errStr := err.Error()

	if !strings.Contains(errStr, "failed to revoke key") {
		t.Errorf("error message %q should contain 'failed to revoke key'", errStr)
	}
	if !strings.Contains(errStr, "my-key") {
		t.Errorf("error message %q should contain 'my-key'", errStr)
	}
}

func TestErrRevocationReasonRequired_Error(t *testing.T) {
	err := ErrRevocationReasonRequired{}
	errStr := err.Error()

	if !strings.Contains(errStr, "revocation reason is required") {
		t.Errorf("error message %q should contain 'revocation reason is required'", errStr)
	}
}

func TestKeyExportCommand_Flags(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	cmd := newKeyExportCommand(getFlags)

	// Check required flags exist
	if cmd.Flags().Lookup("wrapping-key") == nil {
		t.Error("missing --wrapping-key flag")
	}
	if cmd.Flags().Lookup("wrapping-algorithm") == nil {
		t.Error("missing --wrapping-algorithm flag")
	}
	if cmd.Flags().Lookup("format") == nil {
		t.Error("missing --format flag")
	}
	if cmd.Flags().Lookup("version") == nil {
		t.Error("missing --version flag")
	}
	if cmd.Flags().Lookup("output-file") == nil {
		t.Error("missing --output-file flag")
	}
}

func TestKeyUnwrapCommand_Flags(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	cmd := newKeyUnwrapCommand(getFlags)

	// Check flags exist
	if cmd.Flags().Lookup("key-id") == nil {
		t.Error("missing --key-id flag")
	}
	if cmd.Flags().Lookup("wrapping-key") == nil {
		t.Error("missing --wrapping-key flag")
	}
	if cmd.Flags().Lookup("algorithm") == nil {
		t.Error("missing --algorithm flag")
	}
}

func TestKeyVersionsCommand_Flags(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	cmd := newKeyVersionsCommand(getFlags)

	// Check flags exist
	if cmd.Flags().Lookup("limit") == nil {
		t.Error("missing --limit flag")
	}
	if cmd.Flags().Lookup("cursor") == nil {
		t.Error("missing --cursor flag")
	}
}

func TestKeyPolicySetCommand_Flags(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	cmd := newKeyPolicySetCommand(getFlags)

	// Check flags exist
	if cmd.Flags().Lookup("allow-principal") == nil {
		t.Error("missing --allow flag")
	}
	if cmd.Flags().Lookup("deny-principal") == nil {
		t.Error("missing --deny flag")
	}
	if cmd.Flags().Lookup("expires-in") == nil {
		t.Error("missing --expires-in flag")
	}
}

func TestKeyMetadataUpdateCommand_Flags(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	cmd := newKeyMetadataUpdateCommand(getFlags)

	// Check flags exist
	if cmd.Flags().Lookup("name") == nil {
		t.Error("missing --name flag")
	}
	if cmd.Flags().Lookup("description") == nil {
		t.Error("missing --description flag")
	}
	if cmd.Flags().Lookup("tag") == nil {
		t.Error("missing --tag flag")
	}
}

func TestKeyCommand_ShippedSubcommandsPresent(t *testing.T) {
	cmd := NewKeyCommand(func() *cli.CommonFlags { return &cli.CommonFlags{} })

	actual := make(map[string]bool)
	for _, sub := range cmd.Commands() {
		actual[sub.Name()] = true
	}
	for _, expected := range []string{
		"generate", "get", "list", "delete", "rotate",
		"export", "import", "versions", "revoke",
		"status", "metadata", "policy",
		"algorithms", "backend-test", "unwrap",
	} {
		if !actual[expected] {
			t.Errorf("missing subcommand: %s", expected)
		}
	}
}
