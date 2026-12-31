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

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
)

// Tests for newLogsCommand edge cases
func TestNewLogsCommand_RunEHandler(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{
			OutputFormat: cli.OutputFormatJSON,
		}
	}

	cmd := newLogsCommand(getFlags)

	// Verify RunE is set
	if cmd.RunE == nil {
		t.Error("RunE should be set on logs command")
	}
}

func TestNewLogsCommand_FlagUsage(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	cmd := newLogsCommand(getFlags)

	expectedFlags := []string{"follow", "tail", "timestamps", "stdout", "stderr"}

	for _, flagName := range expectedFlags {
		flag := cmd.Flags().Lookup(flagName)
		if flag == nil {
			t.Errorf("flag %q not found", flagName)
			continue
		}
		if flag.Usage == "" {
			t.Errorf("flag %q has no usage string", flagName)
		}
	}
}

// Test for runLogs with missing container ID validation
func TestRunLogs_MissingContainerID(t *testing.T) {
	flags := &cli.CommonFlags{
		OutputFormat: cli.OutputFormatTable,
	}

	opts := &logsOptions{
		follow:     false,
		tail:       0,
		timestamps: false,
		stdout:     true,
		stderr:     true,
	}

	err := runLogs(flags, "", opts)
	if err == nil {
		t.Error("expected error for missing container ID")
	}

	if _, ok := err.(ErrInvalidContainerConfig); !ok {
		t.Errorf("expected ErrInvalidContainerConfig, got %T", err)
	}
}
