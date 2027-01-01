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

package tenant

import (
	"bytes"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
)

// TestRunTenantUsage_AsksTheServer: usage is fetched from the server in every
// output format, not filled in as zeros from the quota.
func TestRunTenantUsage_AsksTheServer(t *testing.T) {
	_, flags := startTenantServer(t)
	for _, format := range []cli.OutputFormat{cli.OutputFormatTable, cli.OutputFormatJSON, cli.OutputFormatYAML} {
		name := "acme-" + string(format)
		f := flags(format)
		require.NoError(t, runTenantCreate(f, &createTenantOptions{Name: name, MaxVMs: 5}))
		require.NoError(t, runTenantUsage(f, name))
	}
}

func TestRunTenantUsage_Errors(t *testing.T) {
	srv, flags := startTenantServer(t)
	f := flags(cli.OutputFormatTable)
	require.NoError(t, runTenantCreate(f, &createTenantOptions{Name: "acme"}))

	var notFound ErrTenantNotFound
	assert.True(t, errors.As(runTenantUsage(f, "ghost"), &notFound))

	var badFormat cli.ErrInvalidOutputFormat
	assert.True(t, errors.As(runTenantUsage(flags("xml"), "acme"), &badFormat))

	srv.mu.Lock()
	srv.fail = status.Error(codes.Internal, "usage tracker down")
	srv.mu.Unlock()
	var usageErr ErrUsageRetrievalFailed
	require.True(t, errors.As(runTenantUsage(f, "acme"), &usageErr), "a failed usage call is reported, not printed as zero usage")
	assert.NotEmpty(t, usageErr.TenantID)
}

func TestFormatQuotaLimit(t *testing.T) {
	tests := []struct {
		name     string
		limit    int64
		expected string
	}{
		{"zero is unlimited", 0, "unlimited"},
		{"negative is unlimited", -1, "unlimited"},
		{"positive value", 100, "100"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, formatQuotaLimit(tt.limit))
		})
	}
}

// TestPrintUsageTable: every resource gets a row with what is used and its
// limit, and a 0 limit reads as unlimited.
func TestPrintUsageTable(t *testing.T) {
	output := &bytes.Buffer{}
	printer := cli.NewPrinterWithWriter(cli.OutputFormatTable, true, output)

	summary := &UsageSummary{
		Compute: ComputeUsageSummary{VMs: UsageItem{Used: 3, Max: 50}},
		Storage: StorageUsageSummary{VolumesGB: UsageItem{Used: 80, Max: 0}},
	}

	require.NoError(t, printUsageTable(printer, summary))
	text := output.String()
	for _, label := range []string{"VMs", "Containers", "vCPUs", "Memory (MB)", "Bridges", "Ports", "Bandwidth (Mbps)", "Volumes (GB)", "Snapshots"} {
		assert.Contains(t, text, label)
	}
	assert.Regexp(t, `VMs\s+3\s+50`, text)
	assert.Regexp(t, `Volumes \(GB\)\s+80\s+unlimited`, text)
}

func TestNewUsageCommand_Structure(t *testing.T) {
	cmd := NewUsageCommand(func() *cli.CommonFlags { return &cli.CommonFlags{} })
	assert.Contains(t, cmd.Use, "usage")
	assert.NotNil(t, cmd.RunE)
	assert.NotEmpty(t, cmd.Long)
}
