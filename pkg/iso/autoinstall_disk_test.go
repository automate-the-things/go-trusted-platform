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

package iso

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// runConfiguredDisk runs the autoinstall's configured_disk, the exact shell
// the live environment runs, against the configuration file at path.
func runConfiguredDisk(path string) (string, error) {
	script := configuredDiskFunction + "\nconfigured_disk \"$1\"\n"
	out, err := exec.Command("sh", "-c", script, "sh", path).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func writeDiskConfig(t *testing.T, config string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "installer.yaml")
	require.NoError(t, os.WriteFile(path, []byte(config), 0o600))
	return path
}

func TestConfiguredDisk_PrintsTheConfiguredDevice(t *testing.T) {
	for name, tt := range map[string]struct{ config, want string }{
		"plain":         {"disk:\n  device: /dev/sdb\n", "/dev/sdb"},
		"four spaces":   {"os:\n    os: alpine\ndisk:\n    filesystem: ext4\n    device: /dev/nvme1n1\n", "/dev/nvme1n1"},
		"double quotes": {"disk:\n  device: \"/dev/sdb\"\n", "/dev/sdb"},
		"single quotes": {"disk:\n  device: '/dev/sdb'\n", "/dev/sdb"},
		"comments":      {"disk: # target\n# note\n\n    # note\n  device: /dev/sdb # data disk\n", "/dev/sdb"},
		"by-id link":    {"disk:\n  device: /dev/disk/by-id/ata-disk-1\n", "/dev/disk/by-id/ata-disk-1"},
		"after a nested device": {
			"disk:\n  encryption:\n    device: /dev/tpmrm0\n  device: /dev/sdb\n", "/dev/sdb"},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := runConfiguredDisk(writeDiskConfig(t, tt.config))

			require.NoError(t, err, out)
			assert.Equal(t, tt.want, out)
		})
	}
}

func TestConfiguredDisk_NoConfiguredDeviceScansDisks(t *testing.T) {
	for name, config := range map[string]string{
		"empty file":      "",
		"no disk section": "os:\n  os: alpine\n",
		"no device":       "disk:\n  filesystem: ext4\n",
		"empty string":    "disk:\n  device: \"\"\n",
		"empty, comment":  "disk:\n  device: \"\" # auto-detect\n",
		"no value":        "disk:\n  device:\n",
		"null":            "disk:\n  device: null\n",
		"commented out":   "disk:\n  # device: /dev/sdb\n  filesystem: ext4\n",
		"nested device":   "disk:\n  encryption:\n    device: /dev/tpmrm0\n",
		"other section":   "disk:\n  filesystem: ext4\ntpm:\n  device: /dev/tpmrm0\n",
	} {
		t.Run(name, func(t *testing.T) {
			out, err := runConfiguredDisk(writeDiskConfig(t, config))

			require.Error(t, err)
			assert.Empty(t, out)
		})
	}

	t.Run("no configuration file", func(t *testing.T) {
		for _, path := range []string{"", filepath.Join(t.TempDir(), "missing")} {
			out, err := runConfiguredDisk(path)

			require.Error(t, err)
			assert.Empty(t, out)
		}
	})
}

func TestAutoinstallScript_ParsesForEachAfterInstallAction(t *testing.T) {
	for _, afterInstall := range []string{"reboot", "poweroff"} {
		t.Run(afterInstall, func(t *testing.T) {
			out, err := exec.Command("sh", "-n", "-c", autoinstallScriptFor(t, afterInstall)).CombinedOutput()

			require.NoError(t, err, string(out))
		})
	}
}

// The installer wipes the disk it is given, so the live environment uses the
// configured disk before it scans, and a configured disk that is missing
// ends the install instead of moving it to another disk.
func TestAutoinstallScript_ConfiguredDiskBeforeDiskScan(t *testing.T) {
	script := autoinstallScriptFor(t, "poweroff")

	nbd := strings.Index(script, "if INSTALL_DISK=$(nbd_install_target /proc/cmdline); then")
	pick := strings.Index(script, `elif INSTALL_DISK=$(configured_disk "$INSTALLER_CONFIG"); then`)
	scan := strings.Index(script, "for disk in /dev/sda")
	require.GreaterOrEqual(t, pick, 0, "the autoinstall never asks for the configured disk")
	assert.Contains(t, script, configuredDiskFunction)
	assert.Less(t, nbd, pick)
	require.Less(t, pick, scan)

	branch, _, found := strings.Cut(script[pick:scan], "\nelse\n")
	require.True(t, found, "the local-disk scan is not the configured disk's else branch")
	missing := strings.Index(branch, `if [ ! -b "$INSTALL_DISK" ]; then`)
	require.GreaterOrEqual(t, missing, 0, "a missing configured disk is not detected")
	assert.Contains(t, branch[missing:], `error "Configured installation disk $INSTALL_DISK is not a block device"`)
}
