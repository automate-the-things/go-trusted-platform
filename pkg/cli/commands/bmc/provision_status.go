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

package bmc

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	"github.com/jeremyhahn/go-trusted-platform/pkg/provisioning/baremetal"
)

// provisionStatusResponse is what provision-status prints.
type provisionStatusResponse struct {
	ProfileID   string    `json:"profile_id" yaml:"profile_id"`
	ProvisionID string    `json:"provision_id" yaml:"provision_id"`
	Status      string    `json:"status" yaml:"status"`
	Message     string    `json:"message,omitempty" yaml:"message,omitempty"`
	StartedAt   time.Time `json:"started_at" yaml:"started_at"`
	UpdatedAt   time.Time `json:"updated_at" yaml:"updated_at"`
}

// newProvisionStatusCommand creates the provision-status subcommand.
func newProvisionStatusCommand(getFlags func() *cli.CommonFlags) *cobra.Command {
	var flags bmcFlags
	var standalone standaloneBMCFlags

	cmd := &cobra.Command{
		Use:   "provision-status",
		Short: "Get the state of a bare metal provisioning run",
		Long: `Query the state of the provisioning run of a server.

platformd holds this state, so the command has no standalone mode.

Examples:
  platformctl bmc provision-status \
    --server-url https://platform:8443 \
    --profile-id 42`,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := checkModeConflict(&standalone, &flags); err != nil {
				return err
			}
			if standalone.isSet() {
				return ErrBMCRequiresDaemon{Subcommand: "provision-status", Reason: "platformd holds the provisioning state"}
			}
			return runProvisionStatus(cmd.Context(), &flags, getFlags)
		},
	}

	cmd.Flags().StringVar(&flags.serverURL, "server-url", "", "platformd server URL (required)")
	cmd.Flags().StringVar(&flags.caCert, "ca-cert", "", "CA bundle to verify the platformd TLS certificate (defaults to $PLATFORM_CA_CERT)")
	cmd.Flags().StringVar(&flags.clientCert, "client-cert", "", "client certificate for mutual TLS (defaults to $PLATFORM_CLIENT_CERT)")
	cmd.Flags().StringVar(&flags.clientKey, "client-key", "", "client key for mutual TLS (defaults to $PLATFORM_CLIENT_KEY)")
	cmd.Flags().StringVar(&flags.profileID, "profile-id", "", "BMC profile ID (required)")
	addStandaloneFlags(cmd, &standalone)

	return cmd
}

// runProvisionStatus queries the state of a provisioning run via the BMC API.
func runProvisionStatus(ctx context.Context, flags *bmcFlags, getFlags func() *cli.CommonFlags) error {
	if err := validateBMCFlags(flags); err != nil {
		return err
	}

	client, err := newBMCHTTPClient(flags)
	if err != nil {
		return err
	}

	var run baremetal.ProvisionResult
	if err := doGet(ctx, client, buildURL(flags.serverURL, flags.profileID, "provision"), &run); err != nil {
		return err
	}
	resp := provisionStatusResponse{
		ProfileID:   flags.profileID,
		ProvisionID: run.ProvisionID,
		Status:      string(run.Status),
		Message:     run.Message,
		StartedAt:   run.StartedAt,
		UpdatedAt:   run.UpdatedAt,
	}

	if commonFlags := getFlags(); commonFlags != nil {
		switch commonFlags.OutputFormat {
		case cli.OutputFormatJSON:
			return json.NewEncoder(os.Stdout).Encode(resp)
		case cli.OutputFormatYAML:
			return cli.NewPrinter(cli.OutputFormatYAML, commonFlags.NoColor).Print(resp)
		}
	}

	fmt.Fprintf(os.Stdout, "Profile:      %s\nProvision ID: %s\nStatus:       %s\n",
		resp.ProfileID, resp.ProvisionID, resp.Status)
	if resp.Message != "" {
		fmt.Fprintf(os.Stdout, "Message:      %s\n", resp.Message)
	}
	fmt.Fprintf(os.Stdout, "Started:      %s\nUpdated:      %s\n",
		resp.StartedAt.Format(time.RFC3339), resp.UpdatedAt.Format(time.RFC3339))
	return nil
}
