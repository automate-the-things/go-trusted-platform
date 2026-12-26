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
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	"github.com/jeremyhahn/go-trusted-platform/pkg/cli/commands/install"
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
// directory, never at the host's, so it finds none. A test host may have no
// block device: when devDir is not empty it stands for /dev, devDir/sys for
// /sys/class/block, and a regular file, whose device numbers are 0:0, for a
// block device.
func runDiskSelection(t *testing.T, config, query, devDir string) diskSelection {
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
	if devDir != "" {
		const devPrefix, sysfs = "${_node#/dev/}", "/sys/class/block/"
		require.Contains(t, selection, devPrefix)
		require.Contains(t, selection, sysfs)
		selection = strings.NewReplacer(isBlock, `[ ! -f "$INSTALL_DISK" ]`,
			devPrefix, "${_node#"+devDir+"/}", sysfs, devDir+"/sys/").Replace(selection)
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

// addKernelDisk adds the disk name to devDir, the stand-in for /dev, and to
// its sysfs with the device numbers. It returns the path of the disk's node.
func addKernelDisk(t *testing.T, devDir, name, numbers string) string {
	t.Helper()
	sys := filepath.Join(devDir, "sys", name)
	require.NoError(t, os.MkdirAll(sys, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(sys, "dev"), []byte(numbers+"\n"), 0o600))
	node := filepath.Join(devDir, name)
	require.NoError(t, os.WriteFile(node, nil, 0o600))
	return node
}

func TestDiskSelection_UsesTheConfiguredDisk(t *testing.T) {
	dir := t.TempDir()
	disk := addKernelDisk(t, dir, "sdb", "0:0")
	link := filepath.Join(dir, "ata-disk-1")
	require.NoError(t, os.Symlink(disk, link))

	for name, device := range map[string]string{"kernel name": disk, "by-id link": link} {
		t.Run(name, func(t *testing.T) {
			got := runDiskSelection(t, "/tmp/installer config.yaml", "echo 'a log line' >&2; echo '"+device+"'", dir)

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
		got := runDiskSelection(t, "/tmp/installer.yaml", "echo "+device, "")

		require.Error(t, got.err)
		assert.Contains(t, got.output, "ERROR Configured installation disk "+device+" is not a block device")
		assert.NotContains(t, got.output, diskScanLog)
		assert.Empty(t, got.disk)
	}
}

// A node can have any name and any device numbers: only the kernel's own
// device of that name is a disk to install onto.
func TestDiskSelection_NodeThatIsNotTheKernelDeviceStops(t *testing.T) {
	dir := t.TempDir()
	unknown := filepath.Join(dir, "sdx")
	require.NoError(t, os.WriteFile(unknown, nil, 0o600))
	outside := filepath.Join(t.TempDir(), "sdb")
	require.NoError(t, os.WriteFile(outside, nil, 0o600))
	link := filepath.Join(dir, "by-id-link")
	addKernelDisk(t, dir, "sdb", "0:0")
	require.NoError(t, os.Symlink(outside, link))

	for name, device := range map[string]string{
		"shell substitution in the name": addKernelDisk(t, dir, "sd$(touch pwned)", "0:0"),
		"space in the name":              addKernelDisk(t, dir, "sd b", "0:0"),
		"name the kernel does not know":  unknown,
		"other device numbers":           addKernelDisk(t, dir, "sdc", "8:32"),
		"link out of /dev":               link,
	} {
		t.Run(name, func(t *testing.T) {
			got := runDiskSelection(t, "/tmp/installer.yaml", "echo '"+device+"'", dir)

			require.Error(t, got.err)
			assert.Contains(t, got.output, "ERROR Configured installation disk "+device+" is not a kernel block device")
			assert.NotContains(t, got.output, diskScanLog)
			assert.Empty(t, got.disk)
		})
	}
}

// The shell drops the newlines a query ends with, so a device of newlines
// would read as no device and the scan would choose a disk to wipe. The query
// here is the real command's output and exit status.
func TestDiskSelection_ControlCharacterInTheDeviceStopsWithoutAScan(t *testing.T) {
	for name, device := range map[string]string{
		"newline only": `"\n"`, "NUL only": `"\0"`, "trailing newline": `"/dev/sdb\n"`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			config := filepath.Join(dir, "installer.yaml")
			require.NoError(t, os.WriteFile(config, []byte("disk: {device: "+device+"}\n"), 0o600))
			var stdout bytes.Buffer
			cmd := install.NewCommand(func() *cli.CommonFlags { return &cli.CommonFlags{} })
			cmd.SilenceUsage, cmd.SilenceErrors = true, true
			cmd.SetOut(&stdout)
			cmd.SetArgs([]string{"configured-disk", "--config", config})
			query := "cat '" + filepath.Join(dir, "stdout") + "'"
			if cmd.Execute() != nil {
				query += "; exit 1"
			}
			require.NoError(t, os.WriteFile(filepath.Join(dir, "stdout"), stdout.Bytes(), 0o600))

			got := runDiskSelection(t, config, query, "")

			require.Error(t, got.err)
			assert.Contains(t, got.output, "ERROR Cannot read the installation disk from "+config)
			assert.NotContains(t, got.output, diskScanLog)
			assert.Empty(t, got.disk)
		})
	}
}

// The script passes every value to the installer as one argument and
// evaluates none.
func TestAutoinstallScript_InstallArgumentsAreNotEvaluated(t *testing.T) {
	script := autoinstallScriptFor(t, "poweroff")
	start := strings.Index(script, "# Build installation command")
	end := strings.Index(script, "INSTALL_RESULT=$?")
	require.GreaterOrEqual(t, start, 0)
	require.Greater(t, end, start)
	section := script[start:end]
	require.Contains(t, section, "/tmp/install.log")

	for name, config := range map[string]string{"configuration file": "/tmp/$(touch pwned) installer.yaml", "no configuration file": ""} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			log := filepath.Join(dir, "install.log")
			platformctl := filepath.Join(dir, "platform ctl")
			require.NoError(t, os.WriteFile(platformctl, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\"\n"), 0o700))
			cmd := exec.Command("sh", "-c", "set -e\nlog() { :; }\nsleep() { :; }\n"+
				strings.ReplaceAll(section, "/tmp/install.log", "'"+log+"'"))
			cmd.Dir = dir
			disk, mirror := "/dev/sd`touch pwned`$(touch pwned)\"; touch pwned; \"", "http://mirror/$(touch pwned)"
			cmd.Env = append(os.Environ(), "PLATFORM_BIN="+platformctl, "INSTALLER_CONFIG="+config,
				"INSTALL_DISK="+disk, "APK_MIRROR="+mirror, "PLATFORM_HOSTNAME=node-1")

			out, err := cmd.CombinedOutput()

			require.NoError(t, err, string(out))
			args := strings.Split(readTrimmed(t, log), "\n")
			assert.Equal(t, []string{"install", "system"}, args[:2])
			for flag, want := range map[string]string{"--disk": disk, "--mirror": mirror, "--hostname": "node-1", "--os": "alpine"} {
				at := slices.Index(args, flag)
				require.GreaterOrEqual(t, at, 0, flag)
				assert.Equal(t, want, args[at+1], flag)
			}
			assert.Contains(t, args, "--automated")
			if at := slices.Index(args, "--config"); config == "" {
				assert.Negative(t, at)
			} else {
				require.GreaterOrEqual(t, at, 0)
				assert.Equal(t, config, args[at+1])
			}
			assert.NoFileExists(t, filepath.Join(dir, "pwned"))
		})
	}
}

func TestDiskSelection_FailedQueryStopsWithoutAScan(t *testing.T) {
	for name, query := range map[string]string{
		"no output":            "exit 1",
		"a disk, then failure": "echo /dev/sdb; exit 1",
		"killed":               "kill -9 $$",
	} {
		t.Run(name, func(t *testing.T) {
			got := runDiskSelection(t, "/tmp/installer.yaml", query, "")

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
			got := runDiskSelection(t, tt.config, "exit 0", "")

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
