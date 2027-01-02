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

package container

import (
	"testing"

	"github.com/spf13/cobra"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
)

func TestNewCommand(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{
			OutputFormat: cli.OutputFormatTable,
		}
	}

	cmd := NewCommand(getFlags)

	if cmd == nil {
		t.Fatal("NewCommand returned nil")
	}

	if cmd.Use != "container" {
		t.Errorf("expected Use to be 'container', got %q", cmd.Use)
	}

	if cmd.Short != "Container orchestration operations" {
		t.Errorf("unexpected Short description: %q", cmd.Short)
	}
}

func TestNewCommand_HasLongDescription(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	cmd := NewCommand(getFlags)

	if cmd.Long == "" {
		t.Error("Long description should not be empty")
	}

	if len(cmd.Long) < 100 {
		t.Error("Long description should be descriptive (at least 100 chars)")
	}
}

func TestNewCommand_HasAllSubcommands(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	cmd := NewCommand(getFlags)

	expectedSubcommands := []string{
		"create",
		"start",
		"stop",
		"remove",
		"list",
		"logs",
		"attest",
		"get",
		"exec",
		"metrics",
	}

	subcommands := cmd.Commands()

	if len(subcommands) < len(expectedSubcommands) {
		t.Errorf("expected at least %d subcommands, got %d", len(expectedSubcommands), len(subcommands))
	}

	for _, expected := range expectedSubcommands {
		found := false
		for _, subcmd := range subcommands {
			if subcmd.Name() == expected {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("expected subcommand %q not found", expected)
		}
	}
}

func TestNewCommand_SubcommandCount(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	cmd := NewCommand(getFlags)
	subcommands := cmd.Commands()

	expectedCount := 10
	if len(subcommands) != expectedCount {
		t.Errorf("expected exactly %d subcommands, got %d", expectedCount, len(subcommands))
		for _, subcmd := range subcommands {
			t.Logf("  found subcommand: %s", subcmd.Name())
		}
	}
}

func TestNewCommand_SubcommandDetails(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	cmd := NewCommand(getFlags)

	tests := []struct {
		name          string
		expectedShort string
	}{
		{
			name:          "create",
			expectedShort: "Create a new container",
		},
		{
			name:          "start",
			expectedShort: "Start a container",
		},
		{
			name:          "stop",
			expectedShort: "Stop a running container",
		},
		{
			name:          "remove",
			expectedShort: "Remove a container",
		},
		{
			name:          "list",
			expectedShort: "List containers",
		},
		{
			name:          "logs",
			expectedShort: "Get container logs",
		},
		{
			name:          "attest",
			expectedShort: "Attest container integrity",
		},
		{
			name:          "get",
			expectedShort: "Get container details",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var foundCmd *struct {
				Short string
			}

			for _, subcmd := range cmd.Commands() {
				if subcmd.Name() == tt.name {
					foundCmd = &struct{ Short string }{Short: subcmd.Short}
					break
				}
			}

			if foundCmd == nil {
				t.Fatalf("subcommand %q not found", tt.name)
			}

			if foundCmd.Short != tt.expectedShort {
				t.Errorf("subcommand %q: expected Short %q, got %q",
					tt.name, tt.expectedShort, foundCmd.Short)
			}
		})
	}
}

func TestNewCommand_NilGetFlagsHandling(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return nil
	}

	cmd := NewCommand(getFlags)

	if cmd == nil {
		t.Fatal("NewCommand should create command even with nil-returning getFlags")
	}

	if len(cmd.Commands()) != 10 {
		t.Errorf("expected 10 subcommands, got %d", len(cmd.Commands()))
	}
}

func TestNewCommand_CommandConfiguration(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	cmd := NewCommand(getFlags)

	if cmd.RunE != nil {
		t.Error("container root command should not have RunE set (it's a grouping command)")
	}

	if !cmd.HasSubCommands() {
		t.Error("container command should have subcommands")
	}
}

func TestNewCommand_FlagsFunction(t *testing.T) {
	callCount := 0
	getFlags := func() *cli.CommonFlags {
		callCount++
		return &cli.CommonFlags{
			OutputFormat: cli.OutputFormatJSON,
			Verbose:      true,
		}
	}

	cmd := NewCommand(getFlags)

	if callCount != 0 {
		t.Errorf("getFlags should not be called during command creation, but was called %d times", callCount)
	}

	if cmd == nil {
		t.Fatal("command should be created successfully")
	}
}

// Test that all commands have proper Long descriptions
func TestAllCommands_HaveLongDescriptions(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	commands := []struct {
		name string
		cmd  func(func() *cli.CommonFlags) *cobra.Command
	}{
		{"create", newCreateCommand},
		{"start", newStartCommand},
		{"stop", newStopCommand},
		{"remove", newRemoveCommand},
		{"list", newListCommand},
		{"logs", newLogsCommand},
		{"attest", newAttestCommand},
		{"get", newGetCommand},
	}

	for _, tc := range commands {
		t.Run(tc.name, func(t *testing.T) {
			cmd := tc.cmd(getFlags)
			if cmd.Long == "" {
				t.Errorf("%s command should have Long description", tc.name)
			}
			if len(cmd.Long) < 50 {
				t.Errorf("%s command Long description should be at least 50 chars", tc.name)
			}
		})
	}
}

// Test that commands requiring args have proper Args validation
func TestCommandsWithArgs_HaveArgsValidation(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	argsCommands := []struct {
		name string
		cmd  func(func() *cli.CommonFlags) *cobra.Command
	}{
		{"start", newStartCommand},
		{"stop", newStopCommand},
		{"remove", newRemoveCommand},
		{"logs", newLogsCommand},
		{"attest", newAttestCommand},
		{"get", newGetCommand},
	}

	for _, tc := range argsCommands {
		t.Run(tc.name, func(t *testing.T) {
			cmd := tc.cmd(getFlags)
			if cmd.Args == nil {
				t.Errorf("%s command should have Args validation", tc.name)
			}
		})
	}
}
