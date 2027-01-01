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
	"fmt"

	"github.com/spf13/cobra"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	computesvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/compute"
)

// newMetricsCommand creates the container metrics subcommand
func newMetricsCommand(getFlags func() *cli.CommonFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "metrics <container-id>",
		Short: "Show container resource usage",
		Long: `Show the resource usage of a container: CPU, memory, disk, network and uptime.

The figures are those the server reads when it answers.

Examples:
  # Show the figures as a table
  platformctl container metrics myapp

  # Show the figures as JSON
  platformctl container metrics myapp --output json`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runMetrics(getFlags(), args[0])
		},
	}
}

// runMetrics executes the container metrics command
func runMetrics(flags *cli.CommonFlags, containerID string) error {
	if containerID == "" {
		return ErrInvalidContainerConfig{Field: "id", Reason: "container ID is required"}
	}

	base, err := cli.NewBaseCommand(flags)
	if err != nil {
		return err
	}
	defer base.Close()

	grpcClient := base.Client().Compute()
	if grpcClient == nil {
		return ErrContainerClientNotInitialized{}
	}

	answer, err := computesvc.NewClientFromGRPC(grpcClient).GetContainerMetrics(base.Context(), containerID)
	if err != nil {
		return ErrContainerOperationFailed{Operation: "metrics", ID: containerID, Err: err}
	}
	metrics := computesvc.ContainerFromProto(&platformv1.Container{Metrics: answer}).Metrics
	if metrics == nil {
		return ErrMetricsMissingFromResponse{ID: containerID}
	}

	printer := base.Printer()

	switch flags.OutputFormat {
	case cli.OutputFormatJSON, cli.OutputFormatYAML:
		return printer.Print(metrics)

	case cli.OutputFormatTable:
		printContainerMetrics(printer, metrics)
		return nil

	default:
		return cli.ErrInvalidOutputFormat{Format: string(flags.OutputFormat)}
	}
}

// printContainerMetrics prints the figures of a container as key-value lines
func printContainerMetrics(printer *cli.Printer, metrics *computesvc.ContainerMetrics) {
	printer.PrintInfo("Metrics")
	printer.PrintKeyValue("  CPU Usage", fmt.Sprintf("%.2f%%", metrics.CPUUsagePercent))
	printer.PrintKeyValue("  Memory Used", fmt.Sprintf("%d MB", metrics.MemoryUsedMB))
	if metrics.MemoryLimitMB > 0 {
		printer.PrintKeyValue("  Memory Limit", fmt.Sprintf("%d MB", metrics.MemoryLimitMB))
	}
	printer.PrintKeyValue("  Disk Read", formatBytes(metrics.DiskReadBytes))
	printer.PrintKeyValue("  Disk Write", formatBytes(metrics.DiskWriteBytes))
	printer.PrintKeyValue("  Network RX", formatBytes(metrics.NetworkRxBytes))
	printer.PrintKeyValue("  Network TX", formatBytes(metrics.NetworkTxBytes))
	if metrics.UptimeSeconds > 0 {
		printer.PrintKeyValue("  Uptime", formatDuration(metrics.UptimeSeconds))
	}
}
