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
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	computesvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/compute"
)

func (f *fakeComputeServer) GetContainerMetrics(_ context.Context, req *platformv1.GetContainerMetricsRequest) (*platformv1.ContainerMetricsResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastID = req.GetId()
	if f.err != nil {
		return nil, f.err
	}
	return &platformv1.ContainerMetricsResponse{Metrics: f.metrics}, nil
}

func TestRunMetrics_PrintsTheServersAnswer(t *testing.T) {
	srv := &fakeComputeServer{metrics: &platformv1.ContainerMetrics{
		CpuUsagePercent: 12.5,
		MemoryUsedMb:    64,
		MemoryLimitMb:   256,
		DiskReadBytes:   1,
		DiskWriteBytes:  2,
		NetworkRxBytes:  3,
		NetworkTxBytes:  4,
		UptimeSeconds:   90,
	}}
	sock := startComputeServer(t, srv)
	want := computesvc.ContainerMetrics{
		CPUUsagePercent: 12.5,
		MemoryUsedMB:    64,
		MemoryLimitMB:   256,
		DiskReadBytes:   1,
		DiskWriteBytes:  2,
		NetworkRxBytes:  3,
		NetworkTxBytes:  4,
		UptimeSeconds:   90,
	}

	metrics := func(format cli.OutputFormat, id string) (string, error) {
		return runCaptured(t, func() error {
			cmd := newMetricsCommand(func() *cli.CommonFlags { return computeFlags(sock, format) })
			cmd.SilenceErrors = true
			cmd.SilenceUsage = true
			cmd.SetArgs([]string{id})
			return cmd.Execute()
		})
	}

	out, err := metrics(cli.OutputFormatTable, "c-964")
	require.NoError(t, err)
	assert.Equal(t, "c-964", srv.requestedID())
	for _, line := range []string{
		"CPU Usage: 12.50%",
		"Memory Used: 64 MB",
		"Memory Limit: 256 MB",
		"Disk Read: " + formatBytes(1),
		"Disk Write: " + formatBytes(2),
		"Network RX: " + formatBytes(3),
		"Network TX: " + formatBytes(4),
		"Uptime: " + formatDuration(90),
	} {
		assert.Contains(t, out, line+"\n")
	}

	out, err = metrics(cli.OutputFormatJSON, "c-964")
	require.NoError(t, err)
	var got computesvc.ContainerMetrics
	require.NoError(t, json.Unmarshal([]byte(out), &got))
	assert.Equal(t, want, got)

	out, err = metrics(cli.OutputFormatYAML, "c-964")
	require.NoError(t, err)
	got = computesvc.ContainerMetrics{}
	require.NoError(t, yaml.Unmarshal([]byte(out), &got))
	assert.Equal(t, want, got)

	_, err = metrics(cli.OutputFormat("xml"), "c-964")
	assert.ErrorAs(t, err, &cli.ErrInvalidOutputFormat{})

	_, err = metrics(cli.OutputFormatJSON, "")
	assert.ErrorAs(t, err, &ErrInvalidContainerConfig{})

	srv.metrics = nil
	out, err = metrics(cli.OutputFormatJSON, "c-964")
	assert.Equal(t, ErrMetricsMissingFromResponse{ID: "c-964"}, err)
	assert.Empty(t, out, "an answer without figures is not printed as zeros")

	srv.err = errDaemon
	_, err = metrics(cli.OutputFormatTable, "c-404")
	var opErr ErrContainerOperationFailed
	require.ErrorAs(t, err, &opErr)
	assert.Equal(t, "metrics", opErr.Operation)
	assert.ErrorContains(t, err, "daemon refused")
}
