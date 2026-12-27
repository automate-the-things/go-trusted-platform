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

package commands

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	daemonsvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/daemon"
)

// NewServiceCommand creates the service management command
func NewServiceCommand(getFlags func() *cli.CommonFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "service",
		Short: "Query platform services",
		Long:  "List platform services and query the status of one. Every service\nbelongs to the platformd process, so there is no start, stop or restart.",
		// A runnable parent with no arguments: bare `service` prints help,
		// and a removed verb (`service restart webservice`) fails with
		// "unknown command" and a nonzero exit instead of printing help and
		// exiting zero, so automation never takes it for a restart (#3355).
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return cmd.Help()
		},
	}
	// Bare `platformctl service` only prints help, so it needs no
	// configuration: a runnable group would otherwise run the root's
	// PersistentPreRunE and fail on a malformed config before printing help
	// (docs/daemon/cli.md §1, §4.4). The group's own run still checks the
	// global -o and --transport values. Cobra validates Args before this
	// hook, so a removed verb still fails as an unknown command. Every
	// subcommand runs the nearest ancestor hook as before.
	cmd.PersistentPreRunE = func(c *cobra.Command, args []string) error {
		if c == cmd {
			return validateGlobalFlags()
		}
		return runParentPersistentPreRun(cmd, c, args)
	}

	cmd.AddCommand(newServiceListCommand(getFlags))
	cmd.AddCommand(newServiceStatusCommand(getFlags))

	return cmd
}

// runParentPersistentPreRun runs the persistent pre-run hook of the nearest
// ancestor of group that has one, for the executing command c, as Cobra would
// had group no hook of its own.
func runParentPersistentPreRun(group, c *cobra.Command, args []string) error {
	for p := group.Parent(); p != nil; p = p.Parent() {
		if p.PersistentPreRunE != nil {
			return p.PersistentPreRunE(c, args)
		}
		if p.PersistentPreRun != nil {
			p.PersistentPreRun(c, args)
			return nil
		}
	}
	return nil
}

// newServiceListCommand creates the service list subcommand
func newServiceListCommand(getFlags func() *cli.CommonFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List all services",
		Long:  "Display a list of all platform services and their status",
		RunE: func(cmd *cobra.Command, args []string) error {
			flags := getFlags()
			return runServiceList(flags)
		},
	}
}

// newServiceStatusCommand creates the service status subcommand
func newServiceStatusCommand(getFlags func() *cli.CommonFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "status <service-type>",
		Short: "Get service status",
		Long:  "Display the status of a specific platform service",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			flags := getFlags()
			return runServiceStatus(flags, args[0])
		},
	}
}

func runServiceList(flags *cli.CommonFlags) error {
	base, err := cli.NewBaseCommand(flags)
	if err != nil {
		return err
	}
	defer base.Close()

	daemonClient := daemonsvc.NewClientFromGRPC(base.Client().Daemon())

	ctx := base.Context()
	services, err := daemonClient.ListServicesDomain(ctx)
	if err != nil {
		return err
	}

	printer := base.Printer()

	switch flags.OutputFormat {
	case cli.OutputFormatJSON, cli.OutputFormatYAML:
		return printer.Print(services)

	case cli.OutputFormatTable:
		table := cli.NewTableData("Name", "Type", "Status", "Health", "Uptime", "Version")
		for _, svc := range services {
			table.AddRow(
				svc.Name,
				string(svc.Type),
				string(svc.Status),
				string(svc.Health),
				fmt.Sprintf("%ds", svc.UptimeSeconds),
				svc.Version,
			)
		}
		return printer.Print(*table)

	default:
		return cli.ErrInvalidOutputFormat{Format: string(flags.OutputFormat)}
	}
}

func runServiceStatus(flags *cli.CommonFlags, serviceType string) error {
	base, err := cli.NewBaseCommand(flags)
	if err != nil {
		return err
	}
	defer base.Close()

	daemonClient := daemonsvc.NewClientFromGRPC(base.Client().Daemon())

	ctx := base.Context()
	svc, err := daemonClient.GetServiceStatusDomain(ctx, serviceType)
	if err != nil {
		return err
	}

	printer := base.Printer()

	switch flags.OutputFormat {
	case cli.OutputFormatJSON, cli.OutputFormatYAML:
		return printer.Print(svc)

	case cli.OutputFormatTable:
		if svc != nil {
			printer.PrintKeyValue("Name", svc.Name)
			printer.PrintKeyValue("Type", string(svc.Type))
			printer.PrintKeyValue("Status", string(svc.Status))
			printer.PrintKeyValue("Health", string(svc.Health))
			printer.PrintKeyValue("Version", svc.Version)
			printer.PrintKeyValue("Uptime", fmt.Sprintf("%d seconds", svc.UptimeSeconds))
		}
		return nil

	default:
		return cli.ErrInvalidOutputFormat{Format: string(flags.OutputFormat)}
	}
}
