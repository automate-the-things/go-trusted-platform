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

package install

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/spf13/cobra"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
)

// newConfiguredDiskCommand creates the query the autoinstall script chooses
// its target disk with. It reads the file as install system does, so the
// script and the installer agree on the disk.
func newConfiguredDiskCommand(_ func() *cli.CommonFlags) *cobra.Command {
	var configPath string

	cmd := &cobra.Command{
		Use:   "configured-disk",
		Short: "Print the target disk an installer config file names",
		Long: `Print the disk.device of an installer config file, read exactly as
"install system" reads it. Nothing is installed or changed.

Only the device goes to stdout; logs go to stderr. When the file names no
device, nothing is printed and the command succeeds: a default device is never
reported. The command fails when the file is missing, cannot be read or is not
a valid configuration, or when the device holds a control character such as a
newline.`,
		Example: `  platformctl install configured-disk --config /etc/platformd/install.yaml`,
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			config, err := loadUnifiedConfig(getInstallLogger(false, false), configPath)
			if err != nil {
				return ErrConfigLoadFailed{Path: configPath, Err: err}
			}
			if config.Disk == nil || config.Disk.Device == "" {
				return nil
			}
			// The script reads this through a command substitution, which drops
			// trailing newlines and NULs: such a device would reach it changed,
			// or empty, and an empty one makes it scan for a disk to wipe.
			if strings.ContainsFunc(config.Disk.Device, unicode.IsControl) {
				return ErrInvalidDiskDevice{Device: config.Disk.Device}
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), config.Disk.Device)
			return err
		},
	}

	cmd.Flags().StringVar(&configPath, "config", defaultInstallConfigPath, "Path to config file")

	return cmd
}
