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

const diskScanLog = "Auto-detecting installation disk..."

// diskSelection is one run of the autoinstall's disk selection.
type diskSelection struct {
	output string // the log and the error lines
	disk   string // INSTALL_DISK, empty when the script stopped
	args   string // the arguments platformctl got, empty when it never ran
	err    error
}

// runDiskSelection runs the autoinstall's disk selection under set -e, as the
// live environment does, for the configuration file config. The body of the
// stand-in for platformctl is query. The scan looks for its disks in an empty
// directory, never at the host's, so it finds none. A regular file passes as
// a block device when blockDevices is false: a test host may have none.
func runDiskSelection(t *testing.T, config, query string, blockDevices bool) diskSelection {
	t.Helper()
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args")
	diskFile := filepath.Join(dir, "disk")
	platformctl := filepath.Join(dir, "platformctl")
	require.NoError(t, os.WriteFile(platformctl,
		[]byte("#!/bin/sh\necho \"$@\" > '"+argsFile+"'\n"+query+"\n"), 0o700))

	const scanned, isBlock = "for disk in /dev/sda ", `[ ! -b "$INSTALL_DISK" ]`
	selection := installDiskSelection
	require.Contains(t, selection, scanned)
	require.Contains(t, selection, isBlock)
	selection = strings.Replace(selection, " /dev/sda /dev/sdb /dev/sdc /dev/nvme0n1 /dev/vda;", " "+filepath.Join(dir, "sda")+";", 1)
	require.NotContains(t, selection, "/dev/sda")
	if !blockDevices {
		selection = strings.Replace(selection, isBlock, `[ ! -f "$INSTALL_DISK" ]`, 1)
	}

	script := `set -e
log() { echo "LOG $1"; }
error() { echo "ERROR $1"; exit 1; }
PLATFORM_BIN="$1"
INSTALLER_CONFIG="$2"
` + selection + `
echo "$INSTALL_DISK" > "$3"
`
	out, err := exec.Command("sh", "-c", script, "sh", platformctl, config, diskFile).CombinedOutput()
	return diskSelection{output: string(out), disk: readTrimmed(t, diskFile), args: readTrimmed(t, argsFile), err: err}
}

// readTrimmed returns the content of the file at path, empty when it is
// missing.
func readTrimmed(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if !os.IsNotExist(err) {
		require.NoError(t, err)
	}
	return strings.TrimSpace(string(data))
}

func TestDiskSelection_UsesTheConfiguredDisk(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	disk := filepath.Join(dir, "sdb")
	link := filepath.Join(dir, "ata-disk-1")
	require.NoError(t, os.WriteFile(disk, nil, 0o600))
	require.NoError(t, os.Symlink(disk, link))

	for name, device := range map[string]string{"kernel name": disk, "by-id link": link} {
		t.Run(name, func(t *testing.T) {
			got := runDiskSelection(t, "/tmp/installer config.yaml", "echo 'a log line' >&2; echo '"+device+"'", false)

			require.NoError(t, got.err, got.output)
			assert.Equal(t, disk, got.disk)
			assert.Equal(t, "install configured-disk --config /tmp/installer config.yaml", got.args)
			assert.NotContains(t, got.output, diskScanLog)
		})
	}
}

// A configured disk that is not there ends the install: the installer wipes
// the disk it is given.
func TestDiskSelection_ConfiguredDiskNotABlockDeviceStops(t *testing.T) {
	for _, device := range []string{"/dev/null", "/nonexistent/sdb"} {
		got := runDiskSelection(t, "/tmp/installer.yaml", "echo "+device, true)

		require.Error(t, got.err)
		assert.Contains(t, got.output, "ERROR Configured installation disk "+device+" is not a block device")
		assert.NotContains(t, got.output, diskScanLog)
		assert.Empty(t, got.disk)
	}
}

func TestDiskSelection_FailedQueryStopsWithoutAScan(t *testing.T) {
	for name, query := range map[string]string{
		"no output":            "exit 1",
		"a disk, then failure": "echo /dev/sdb; exit 1",
		"killed":               "kill -9 $$",
	} {
		t.Run(name, func(t *testing.T) {
			got := runDiskSelection(t, "/tmp/installer.yaml", query, true)

			require.Error(t, got.err)
			assert.Contains(t, got.output, "ERROR Cannot read the installation disk from /tmp/installer.yaml")
			assert.NotContains(t, got.output, diskScanLog)
			assert.Empty(t, got.disk)
		})
	}
}

func TestDiskSelection_NoConfiguredDiskScans(t *testing.T) {
	for name, tt := range map[string]struct{ config, wantArgs string }{
		"the configuration names none": {"/tmp/installer.yaml", "install configured-disk --config /tmp/installer.yaml"},
		"no configuration file":        {"", ""},
	} {
		t.Run(name, func(t *testing.T) {
			got := runDiskSelection(t, tt.config, "exit 0", true)

			require.Error(t, got.err, "the scan has no disk to find")
			assert.Contains(t, got.output, diskScanLog)
			assert.Contains(t, got.output, "ERROR No suitable installation disk found")
			assert.Equal(t, tt.wantArgs, got.args)
		})
	}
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

	bin := strings.LastIndex(script, `PLATFORM_BIN="$TMPFS_BIN_DIR/platformctl"`)
	config := strings.LastIndex(script, `INSTALLER_CONFIG="/media/cdrom/configs/installer.yaml"`)
	nbd := strings.Index(script, "if INSTALL_DISK=$(nbd_install_target /proc/cmdline); then")
	pick := strings.Index(script, `if ! INSTALL_DISK=$("$PLATFORM_BIN" install configured-disk --config "$INSTALLER_CONFIG"); then`)
	scan := strings.Index(script, "for disk in /dev/sda")
	require.GreaterOrEqual(t, pick, 0, "the autoinstall never asks for the configured disk")
	assert.Contains(t, script, installDiskSelection)
	require.GreaterOrEqual(t, bin, 0)
	require.GreaterOrEqual(t, config, 0)
	assert.Less(t, bin, nbd, "platformctl is not located before the disk is chosen")
	assert.Less(t, config, nbd, "the configuration is not resolved before the disk is chosen")
	assert.Less(t, nbd, pick)
	require.Less(t, pick, scan)

	branch, _, found := strings.Cut(script[pick:scan], "\n    else\n")
	require.True(t, found, "the local-disk scan is not the configured disk's else branch")
	missing := strings.Index(branch, `if [ ! -b "$INSTALL_DISK" ]; then`)
	require.GreaterOrEqual(t, missing, 0, "a missing configured disk is not detected")
	assert.Contains(t, branch[missing:], `error "Configured installation disk $INSTALL_DISK is not a block device"`)
}
