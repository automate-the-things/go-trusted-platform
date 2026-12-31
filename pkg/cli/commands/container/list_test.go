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
	"bytes"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	computesvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/compute"
)

func TestNewListCommand(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{
			OutputFormat: cli.OutputFormatTable,
		}
	}

	cmd := newListCommand(getFlags)

	if cmd == nil {
		t.Fatal("newListCommand returned nil")
	}

	if cmd.Use != "list" {
		t.Errorf("expected Use to be 'list', got %q", cmd.Use)
	}

	if cmd.Short != "List containers" {
		t.Errorf("unexpected Short description: %q", cmd.Short)
	}
}

func TestNewListCommand_HasAliases(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	cmd := newListCommand(getFlags)

	expectedAliases := []string{"ls", "ps"}
	if len(cmd.Aliases) != len(expectedAliases) {
		t.Errorf("expected %d aliases, got %d", len(expectedAliases), len(cmd.Aliases))
	}

	for i, alias := range expectedAliases {
		if cmd.Aliases[i] != alias {
			t.Errorf("expected alias %q at index %d, got %q", alias, i, cmd.Aliases[i])
		}
	}
}

func TestNewListCommand_HasLongDescription(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	cmd := newListCommand(getFlags)

	if cmd.Long == "" {
		t.Error("Long description should not be empty")
	}
}

func TestNewListCommand_Flags(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	cmd := newListCommand(getFlags)

	tests := []struct {
		name      string
		shorthand string
		defValue  string
	}{
		{"all", "a", "false"},
		{"filter", "f", "[]"},
		{"limit", "l", "100"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			flag := cmd.Flags().Lookup(tt.name)
			if flag == nil {
				t.Errorf("--%s flag not found", tt.name)
				return
			}

			if flag.Shorthand != tt.shorthand {
				t.Errorf("--%s flag shorthand: got %q, want %q", tt.name, flag.Shorthand, tt.shorthand)
			}

			if flag.DefValue != tt.defValue {
				t.Errorf("--%s flag default: got %q, want %q", tt.name, flag.DefValue, tt.defValue)
			}
		})
	}
}

func TestParseFilters(t *testing.T) {
	tests := []struct {
		name        string
		filters     []string
		expectErr   bool
		expectState bool
		expectLabel bool
	}{
		{
			name:        "empty filters",
			filters:     []string{},
			expectErr:   false,
			expectState: false,
			expectLabel: false,
		},
		{
			name:        "state filter",
			filters:     []string{"state=running"},
			expectErr:   false,
			expectState: true,
			expectLabel: false,
		},
		{
			name:        "label filter",
			filters:     []string{"label=app=myapp"},
			expectErr:   false,
			expectState: false,
			expectLabel: true,
		},
		{
			name:        "name filter",
			filters:     []string{"name=mycontainer"},
			expectErr:   false,
			expectState: false,
			expectLabel: true,
		},
		{
			name:        "invalid filter format",
			filters:     []string{"invalid"},
			expectErr:   true,
			expectState: false,
			expectLabel: false,
		},
		{
			name:        "unknown filter key",
			filters:     []string{"unknown=value"},
			expectErr:   true,
			expectState: false,
			expectLabel: false,
		},
		{
			name:        "invalid state value",
			filters:     []string{"state=invalid"},
			expectErr:   true,
			expectState: false,
			expectLabel: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			selector, states, err := parseFilters(tt.filters)

			if tt.expectErr {
				if err == nil {
					t.Error("expected error, got nil")
				}
				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if tt.expectState && len(states) == 0 {
				t.Error("expected states, got none")
			}

			if tt.expectLabel && selector == nil {
				t.Error("expected selector, got nil")
			}
		})
	}
}

func TestParseFilters_MultipleFilters(t *testing.T) {
	filters := []string{"state=running", "label=app=myapp", "name=test"}

	selector, states, err := parseFilters(filters)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(states) != 1 {
		t.Errorf("expected 1 state, got %d", len(states))
	}

	if selector == nil {
		t.Fatal("expected selector, got nil")
	}

	if len(selector) != 2 {
		t.Errorf("expected 2 labels in selector, got %d", len(selector))
	}
}

func TestFormatPorts(t *testing.T) {
	tests := []struct {
		name     string
		ports    []*computesvc.PortMapping
		expected string
	}{
		{
			name:     "empty ports",
			ports:    nil,
			expected: "",
		},
		{
			name:     "empty slice",
			ports:    []*computesvc.PortMapping{},
			expected: "",
		},
		{
			name: "single port",
			ports: []*computesvc.PortMapping{
				{HostPort: 8080, ContainerPort: 80, Protocol: "tcp"},
			},
			expected: "8080->80/tcp",
		},
		{
			name: "multiple ports",
			ports: []*computesvc.PortMapping{
				{HostPort: 8080, ContainerPort: 80, Protocol: "tcp"},
				{HostPort: 443, ContainerPort: 443, Protocol: "tcp"},
			},
			expected: "8080->80/tcp, 443->443/tcp",
		},
		{
			name: "port with host IP",
			ports: []*computesvc.PortMapping{
				{HostIP: "127.0.0.1", HostPort: 8080, ContainerPort: 80, Protocol: "tcp"},
			},
			expected: "127.0.0.1:8080->80/tcp",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := formatPorts(tt.ports)
			if result != tt.expected {
				t.Errorf("formatPorts() = %q, want %q", result, tt.expected)
			}
		})
	}
}

func TestListOptions_Defaults(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	cmd := newListCommand(getFlags)

	all, err := cmd.Flags().GetBool("all")
	if err != nil {
		t.Fatalf("error getting all flag: %v", err)
	}
	if all {
		t.Error("expected default all to be false")
	}

	pageSize, err := cmd.Flags().GetInt32("limit")
	if err != nil {
		t.Fatalf("error getting limit flag: %v", err)
	}
	if pageSize != 100 {
		t.Errorf("expected default limit to be 100, got %d", pageSize)
	}
}

// Tests for printContainerList edge cases
func TestPrintContainerList_EmptyList(t *testing.T) {
	var buf bytes.Buffer
	printer := cli.NewPrinterWithWriter(cli.OutputFormatTable, true, &buf)

	resp := &computesvc.ListContainersResult{
		Containers: []*computesvc.Container{},
	}

	err := printContainerList(printer, resp)
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestPrintContainerList_ContainersWithNilConfig(t *testing.T) {
	var buf bytes.Buffer
	printer := cli.NewPrinterWithWriter(cli.OutputFormatTable, true, &buf)

	resp := &computesvc.ListContainersResult{
		Containers: []*computesvc.Container{
			{
				ID:        "container-1",
				State:     computesvc.ContainerStateRunning,
				Config:    nil, // No config
				CreatedAt: time.Now(),
			},
		},
	}

	err := printContainerList(printer, resp)
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestPrintContainerList_MultipleContainersWithPorts(t *testing.T) {
	var buf bytes.Buffer
	printer := cli.NewPrinterWithWriter(cli.OutputFormatTable, true, &buf)

	resp := &computesvc.ListContainersResult{
		Containers: []*computesvc.Container{
			{
				ID:    "container-1",
				State: computesvc.ContainerStateRunning,
				Config: &computesvc.ContainerConfig{
					Name:  "web-app",
					Image: "nginx:latest",
					Ports: []*computesvc.PortMapping{
						{HostPort: 8080, ContainerPort: 80, Protocol: "tcp"},
						{HostPort: 443, ContainerPort: 443, Protocol: "tcp", HostIP: "0.0.0.0"},
					},
				},
				CreatedAt: time.Now(),
			},
			{
				ID:    "container-2",
				State: computesvc.ContainerStateStopped,
				Config: &computesvc.ContainerConfig{
					Name:  "db",
					Image: "postgres:14",
				},
				CreatedAt: time.Now(),
			},
		},
	}

	err := printContainerList(printer, resp)
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
}

// Additional tests for parseFilters edge cases
func TestParseFilters_MultipleStates(t *testing.T) {
	filters := []string{"state=running", "state=stopped"}

	_, states, err := parseFilters(filters)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(states) != 2 {
		t.Errorf("expected 2 states, got %d", len(states))
	}
}

func TestParseFilters_MixedFilters(t *testing.T) {
	filters := []string{
		"state=running",
		"label=env=production",
		"name=my-container",
		"image=nginx",
	}

	selector, states, err := parseFilters(filters)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(states) != 1 {
		t.Errorf("expected 1 state, got %d", len(states))
	}

	if selector == nil {
		t.Fatal("expected selector, got nil")
	}

	// Should have label, name, and image in MatchLabels
	if len(selector) != 3 {
		t.Errorf("expected 3 labels, got %d", len(selector))
	}
}

// Tests for formatPorts edge cases
func TestFormatPorts_WithEmptySlice(t *testing.T) {
	result := formatPorts([]*computesvc.PortMapping{})
	if result != "" {
		t.Errorf("expected empty string, got %q", result)
	}
}

func TestFormatPorts_WithMixedHostIPs(t *testing.T) {
	ports := []*computesvc.PortMapping{
		{HostPort: 8080, ContainerPort: 80, Protocol: "tcp"},
		{HostPort: 8443, ContainerPort: 443, Protocol: "tcp", HostIP: "192.0.2.1"},
		{HostPort: 53, ContainerPort: 53, Protocol: "udp", HostIP: ""},
	}

	result := formatPorts(ports)
	if result == "" {
		t.Error("expected non-empty result")
	}
}

// Tests for newListCommand edge cases
func TestNewListCommand_RunEHandler(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{
			OutputFormat: cli.OutputFormatTable,
		}
	}

	cmd := newListCommand(getFlags)

	// Verify RunE is set
	if cmd.RunE == nil {
		t.Error("RunE should be set on list command")
	}
}

func TestNewListCommand_FlagUsage(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	cmd := newListCommand(getFlags)

	expectedFlags := []string{"all", "filter", "limit"}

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

// Test for parseFilters edge case - image filter
func TestParseFilters_ImageFilter(t *testing.T) {
	filters := []string{"image=nginx:latest"}

	selector, states, err := parseFilters(filters)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(states) != 0 {
		t.Errorf("expected no states, got %d", len(states))
	}

	if selector == nil {
		t.Fatal("expected selector, got nil")
	}

	if val, ok := selector["image"]; !ok || val != "nginx:latest" {
		t.Errorf("expected image=nginx:latest in labels, got %v", selector)
	}
}

// Test for parseFilters with label key only (no value)
func TestParseFilters_LabelKeyOnly(t *testing.T) {
	filters := []string{"label=environment"}

	selector, _, err := parseFilters(filters)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if selector == nil {
		t.Fatal("expected selector, got nil")
	}

	if val, ok := selector["environment"]; !ok || val != "" {
		t.Errorf("expected empty value for environment, got %q", val)
	}
}
