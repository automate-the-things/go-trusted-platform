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
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
)

// queryConfiguredDisk runs "install configured-disk" on the file at path and
// returns its stdout.
func queryConfiguredDisk(path string) (string, error) {
	var stdout bytes.Buffer
	cmd := NewCommand(getTestFlagsWithFormat(cli.OutputFormatTable))
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	cmd.SetOut(&stdout)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"configured-disk", "--config", path})
	err := cmd.Execute()
	return stdout.String(), err
}

func writeInstallerConfig(t *testing.T, config string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "installer.yaml")
	require.NoError(t, os.WriteFile(path, []byte(config), 0o600))
	return path
}

func TestConfiguredDisk_PrintsTheConfiguredDevice(t *testing.T) {
	t.Setenv("TEST_DEVICE", "/dev/sdc")

	for name, tt := range map[string]struct{ config, want string }{
		"block style":          {"disk:\n  device: /dev/sdb\n", "/dev/sdb"},
		"flow style":           {"disk: {device: /dev/sdb}\n", "/dev/sdb"},
		"flow style, document": {"{disk: {root-filesystem: ext4, device: /dev/sdb}}\n", "/dev/sdb"},
		"four spaces":          {"os:\n    os: alpine\ndisk:\n    root-filesystem: ext4\n    device: /dev/nvme1n1\n", "/dev/nvme1n1"},
		"double quotes":        {"disk:\n  device: \"/dev/sdb\"\n", "/dev/sdb"},
		"single quotes":        {"disk:\n  device: '/dev/sdb'\n", "/dev/sdb"},
		"quoted keys":          {"\"disk\":\n  \"device\": /dev/sdb\n", "/dev/sdb"},
		"comments":             {"disk: # target\n# note\n\n    # note\n  device: /dev/sdb # data disk\n", "/dev/sdb"},
		"by-id link":           {"disk:\n  device: /dev/disk/by-id/ata-disk-1\n", "/dev/disk/by-id/ata-disk-1"},
		"after a nested device": {
			"disk:\n  encryption:\n    device: /dev/tpmrm0\n  device: /dev/sdb\n", "/dev/sdb"},
		// The installer's loader expands no variables; the query must not either.
		"environment variable": {"disk:\n  device: ${TEST_DEVICE}\n", "${TEST_DEVICE}"},
	} {
		t.Run(name, func(t *testing.T) {
			path := writeInstallerConfig(t, tt.config)
			out, err := queryConfiguredDisk(path)

			require.NoError(t, err)
			assert.Equal(t, tt.want+"\n", out)

			installed, _, err := loadConfig(getInstallLogger(false, false),
				newSystemCommand(getTestFlagsWithFormat(cli.OutputFormatTable)), &systemFlags{config: path})
			require.NoError(t, err)
			assert.Equal(t, tt.want, installed.Disk.Device, "install system reads another disk")
		})
	}
}

func TestConfiguredDisk_NoConfiguredDevicePrintsNothing(t *testing.T) {
	for name, config := range map[string]string{
		"empty file":      "",
		"no disk section": "os:\n  os: alpine\n",
		"no device":       "disk:\n  root-filesystem: ext4\n",
		"empty string":    "disk:\n  device: \"\"\n",
		"empty, comment":  "disk:\n  device: \"\" # auto-detect\n",
		"no value":        "disk:\n  device:\n",
		"null":            "disk:\n  device: null\n",
		"commented out":   "disk:\n  # device: /dev/sdb\n  root-filesystem: ext4\n",
		"nested device":   "disk:\n  encryption:\n    device: /dev/tpmrm0\n",
		"other section":   "disk:\n  root-filesystem: ext4\ntpm:\n  device: /dev/tpmrm0\n",
	} {
		t.Run(name, func(t *testing.T) {
			out, err := queryConfiguredDisk(writeInstallerConfig(t, config))

			require.NoError(t, err)
			assert.Empty(t, out)
		})
	}
}

func TestConfiguredDisk_UnreadableConfigFails(t *testing.T) {
	for name, path := range map[string]string{
		"invalid YAML":          writeInstallerConfig(t, "disk: {device: /dev/sdb\n"),
		"device not a string":   writeInstallerConfig(t, "disk:\n  device: [/dev/sda, /dev/sdb]\n"),
		"stale network key":     writeInstallerConfig(t, "disk:\n  device: /dev/sdb\nnetwork:\n  bridges:\n    - name: br0\n      members: [bond0]\n"),
		"missing file":          filepath.Join(t.TempDir(), "missing.yaml"),
		"directory, not a file": t.TempDir(),
	} {
		t.Run(name, func(t *testing.T) {
			out, err := queryConfiguredDisk(path)

			var target ErrConfigLoadFailed
			require.ErrorAs(t, err, &target)
			assert.Equal(t, path, target.Path)
			assert.Empty(t, out)
		})
	}
}

// A command substitution drops trailing newlines and NULs, so the autoinstall
// would take such a device for another one, or for none and scan.
func TestConfiguredDisk_ControlCharacterInTheDeviceFails(t *testing.T) {
	for name, tt := range map[string]struct{ config, device string }{
		"newline only":     {`disk: {device: "\n"}`, "\n"},
		"newlines only":    {`disk: {device: "\n\n"}`, "\n\n"},
		"trailing newline": {"disk:\n  device: |\n    /dev/sdb\n", "/dev/sdb\n"},
		"inner newline":    {`disk: {device: "/dev/sda\n/dev/sdb"}`, "/dev/sda\n/dev/sdb"},
		"NUL only":         {`disk: {device: "\0"}`, "\x00"},
		"inner NUL":        {`disk: {device: "/dev/sd\0b"}`, "/dev/sd\x00b"},
		"carriage return":  {`disk: {device: "/dev/sdb\r"}`, "/dev/sdb\r"},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := queryConfiguredDisk(writeInstallerConfig(t, tt.config))

			var target ErrInvalidDiskDevice
			require.ErrorAs(t, err, &target)
			assert.Equal(t, tt.device, target.Device)
			assert.Empty(t, out)
		})
	}
}
