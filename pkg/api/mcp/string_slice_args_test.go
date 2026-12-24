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

package mcp

import (
	"context"
	"errors"
	"testing"
)

// TestGetStringSliceReadsOnlyJSONArrays pins the shared helper to the JSON
// shape a tool call decodes to ([]interface{}): a Go []string is not a
// decoded argument, and the list_services filter reads its own (#3463).
func TestGetStringSliceReadsOnlyJSONArrays(t *testing.T) {
	args := map[string]interface{}{
		"json": []interface{}{"a", 1, "b"},
		"go":   []string{"a", "b"},
	}
	if got := getStringSlice(args, "json"); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("getStringSlice(json) = %v, want [a b]", got)
	}
	if got := getStringSlice(args, "go"); got != nil {
		t.Fatalf("getStringSlice([]string) = %v, want nil", got)
	}
}

// TestContainerExecRefusesGoStringSliceCommand checks that container_exec
// reads its command as before #3421: a []string command is no command.
func TestContainerExecRefusesGoStringSliceCommand(t *testing.T) {
	registry := NewToolRegistry(newMockServiceProvider(), newTestLogger())
	_, err := registry.ExecuteTool(context.Background(), "container_exec", map[string]interface{}{
		"id":      "c1",
		"command": []string{"ls"},
	})
	var cerr *ContainerError
	if !errors.As(err, &cerr) || cerr.Code != "CONTAINER_COMMAND_REQUIRED" {
		t.Fatalf("container_exec with a []string command: err = %v, want CONTAINER_COMMAND_REQUIRED", err)
	}
}
