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
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
)

// discoverHostMACs is the package-level entry point for out-of-band host
// MAC discovery. Tests override it to exercise the command without a BMC
// on the network (same pattern as newBMCClient in standalone.go).
var discoverHostMACs = bmc.DiscoverMACs

// newMACCommand creates the mac subcommand.
func newMACCommand(getFlags func() *cli.CommonFlags) *cobra.Command {
	var flags bmcFlags
	var standalone standaloneBMCFlags

	cmd := &cobra.Command{
		Use:   "mac",
		Short: "Discover host NIC MAC addresses via BMC",
		Long: `Discover the host system's NIC MAC addresses out-of-band via its BMC.

Prints every address the BMC reports, the primary first. With --profile-id
platformd asks the BMC of that device profile. With --bmc-host the command
asks the BMC itself, without platformd.

Over Redfish the EthernetInterfaces collection is queried. Over IPMI,
Supermicro-family BMCs (including rebadged boards such as the VeloCloud
EDGE840) answer the OEM command NetFn 0x30 / Cmd 0x21, which returns the
host LAN1 MAC — the only out-of-band path on X10 ATEN firmware, whose
Redfish EthernetInterfaces collection is unpopulated. Non-Supermicro
vendors on the IPMI protocol fall through to a Redfish probe.

Examples:
  platformctl bmc mac \
    --server-url https://platform:8443 \
    --profile-id 42

  platformctl bmc mac \
    --bmc-host 192.0.2.103 \
    --bmc-user ADMIN \
    --bmc-pass-file ~/.bmc-pass \
    --bmc-protocol ipmi`,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := checkModeConflict(&standalone, &flags); err != nil {
				return err
			}
			if standalone.isSet() {
				return runStandaloneMAC(cmd.Context(), &standalone, getFlags)
			}
			return runMAC(cmd.Context(), &flags, getFlags)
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

// runMAC asks platformd for the host MAC addresses of a device profile and
// prints every one of them, the primary first.
func runMAC(ctx context.Context, flags *bmcFlags, getFlags func() *cli.CommonFlags) error {
	if err := validateBMCFlags(flags); err != nil {
		return err
	}
	profileID, err := parseProfileID(flags.profileID)
	if err != nil {
		return err
	}
	client, err := newBMCHTTPClient(flags)
	if err != nil {
		return err
	}

	resp := profileMACResponse{ProfileID: profileID}
	if err := doGet(ctx, client, buildURL(flags.serverURL, profileID, "macs"), &resp); err != nil {
		return err
	}

	done, err := emitStructured(getFlags, resp)
	if err != nil || done {
		return err
	}

	fmt.Fprintf(os.Stdout, "Profile: %s\n", resp.ProfileID)
	for _, mac := range resp.MACs {
		fmt.Fprintf(os.Stdout, "MAC:     %s\n", mac)
	}
	return nil
}

// runStandaloneMAC builds the standalone BMC config and runs out-of-band
// host MAC discovery against it, printing every MAC found (primary first).
func runStandaloneMAC(ctx context.Context, standalone *standaloneBMCFlags, getFlags func() *cli.CommonFlags) error {
	cfg, err := newStandaloneConfig(ctx, standalone)
	if err != nil {
		return err
	}

	macs, err := discoverHostMACs(ctx, cfg, standaloneLogger())
	if err != nil {
		return err
	}

	resp := macResponse{Host: standalone.host, MACs: macs}
	done, err := emitStructured(getFlags, resp)
	if err != nil || done {
		return err
	}

	fmt.Fprintf(os.Stdout, "Host: %s\n", resp.Host)
	for _, mac := range resp.MACs {
		fmt.Fprintf(os.Stdout, "MAC:  %s\n", mac)
	}
	return nil
}
