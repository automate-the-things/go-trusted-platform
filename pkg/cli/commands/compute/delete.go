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

package compute

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	computesvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/compute"
)

// deleteOptions holds the options for the delete command
type deleteOptions struct {
	force       bool
	deleteDisks bool
}

// newDeleteCommand creates the compute delete subcommand
func newDeleteCommand(getFlags func() *cli.CommonFlags) *cobra.Command {
	opts := &deleteOptions{}

	cmd := &cobra.Command{
		Use:     "delete <vm-id>",
		Aliases: []string{"rm", "remove"},
		Short:   "Delete a virtual machine",
		Long: `Delete a virtual machine from the system.

A running VM is stopped first. What is removed with the VM depends on the
host that runs it:

  QEMU:       the directory of the VM with its boot disk and serial log is
              removed. Disk images outside that directory are kept.
  Containers: the container and its files are removed. Mounted volumes are
              kept.
  AWS:        the volumes marked to be deleted with the instance are removed.
              The others are kept.
  GCP:        the disks marked to be deleted with the instance are removed.
              The others are kept.
  Azure:      the disks whose delete option is Delete are removed.
              Those with Detach are kept.

The flags --force and --delete-disks are accepted and change nothing of this.

Examples:
  # Delete a VM
  platformctl compute delete myvm

  # Delete VM with JSON output
  platformctl compute delete myvm --output json`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			flags := getFlags()
			return runDelete(flags, args[0], opts)
		},
	}

	cmd.Flags().BoolVarP(&opts.force, "force", "f", false, "accepted, has no effect: a running VM is always stopped and deleted")
	cmd.Flags().BoolVar(&opts.deleteDisks, "delete-disks", false, "accepted, has no effect: see above for the disks that are removed")

	return cmd
}

// runDelete executes the compute delete command
func runDelete(flags *cli.CommonFlags, vmID string, opts *deleteOptions) error {
	if vmID == "" {
		return ErrInvalidVMConfig{Field: "id", Reason: "VM ID is required"}
	}

	base, err := cli.NewBaseCommand(flags)
	if err != nil {
		return err
	}
	defer base.Close()

	grpcClient := base.Client().Compute()
	if grpcClient == nil {
		return ErrComputeClientNotInitialized{}
	}

	sdkClient := computesvc.NewClientFromGRPC(grpcClient)

	params := &computesvc.DeleteVMParams{
		ID:          vmID,
		DeleteDisks: opts.deleteDisks,
	}

	ctx := base.Context()
	status, err := sdkClient.DeleteVMDomain(ctx, params)
	if err != nil {
		return ErrVMOperationFailed{Operation: "delete", ID: vmID, Err: err}
	}

	printer := base.Printer()

	switch flags.OutputFormat {
	case cli.OutputFormatJSON, cli.OutputFormatYAML:
		if err := printer.Print(status); err != nil {
			return err
		}

	case cli.OutputFormatTable:
		if status != nil && status.Success {
			printer.PrintSuccess(fmt.Sprintf("VM deleted successfully: %s", vmID))
		} else if status != nil {
			printer.PrintError(fmt.Sprintf("Failed to delete VM: %s", cli.RefusalReason(status.Message)))
		}

	default:
		return cli.ErrInvalidOutputFormat{Format: string(flags.OutputFormat)}
	}

	return checkStatus("delete", vmID, status)
}
