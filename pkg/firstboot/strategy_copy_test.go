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

package firstboot

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The tests of this file check what the strategy copies from the installer to the
// new root, how it applies the recovery key, and the forensics it writes.

// copyFixture is an open installer with platform state and a direct root.
func copyFixture(t *testing.T, config string) (*[]string, *fakeCommands) {
	t.Helper()
	useHostRoot(t)
	swap(t, &hostSync, func() {})
	writeHostFile(t, strategyInstallerMountPoint+"/var/lib/trusted-platform/ca.pem", []byte("ca"))
	if config != "" {
		writeInstallerConfig(t, config)
	}
	return useMounts(t, nil, nil), useCommands(t)
}

func TestStrategyCopyInstallerToRoot(t *testing.T) {
	t.Run("sealed", func(t *testing.T) {
		mounts, _ := copyFixture(t, "disk:\n  root-filesystem: ext4\n")
		writeHostFile(t, strategyDevMapperDir+"/cryptroot", []byte("root"))

		if err := newStrategy(nil, nil).copyInstallerToRoot("cryptroot", "", ""); err != nil {
			t.Fatalf("copyInstallerToRoot() = %v", err)
		}
		if got := readHostFile(t, strategyRootMountPoint+"/var/lib/trusted-platform/ca.pem"); got != "ca" {
			t.Errorf("copied ca.pem = %q", got)
		}
		if got := readHostFile(t, strategyRootMountPoint+"/var/lib/tpm2/.tpm-sealed"); got != "sealed-by-initrd\n" {
			t.Errorf(".tpm-sealed = %q", got)
		}
		root := hostPath(strategyRootMountPoint)
		if want := []string{"mount " + root, "umount " + root}; strings.Join(*mounts, ",") != strings.Join(want, ",") {
			t.Errorf("mounts = %v, want %v", *mounts, want)
		}
	})
	t.Run("seal retry", func(t *testing.T) {
		copyFixture(t, "disk:\n  root-filesystem: ext4\n")
		writeHostFile(t, strategyDevMapperDir+"/cryptroot", []byte("root"))

		if err := newStrategy(nil, nil).copyInstallerToRoot("cryptroot", "", "sealKeyToTPM: failed"); err != nil {
			t.Fatalf("copyInstallerToRoot() = %v", err)
		}
		marker := readHostFile(t, strategyRootMountPoint+"/var/lib/trusted-platform/.seal-retry-needed")
		if !strings.Contains(marker, "reason=sealKeyToTPM: failed\n") || !strings.Contains(marker, "mapping=cryptroot\n") {
			t.Errorf("seal-retry marker = %q", marker)
		}
		if hostFileExists(strategyRootMountPoint + "/var/lib/tpm2/.tpm-sealed") {
			t.Error("a seal-retry boot wrote the .tpm-sealed marker")
		}
	})
}

// An LVM root is activated by volume group and logical volume name and found
// under /dev/mapper or /dev/<vg>/<lv>.
func TestStrategyCopyInstallerToRoot_LVM(t *testing.T) {
	tests := []struct {
		name   string
		config string
		node   string
		lv     string
	}{
		{"configured mapper node", "disk:\n  root-filesystem: lvm\n  lvm-volume-group: vgx\n  lvm-logical-volume: lvy\n", strategyDevMapperDir + "/vgx-lvy", "vgx/lvy"},
		{"configured vg path", "disk:\n  root-filesystem: lvm\n  lvm-volume-group: vgx\n  lvm-logical-volume: lvy\n", strategyDevDir + "/vgx/lvy", "vgx/lvy"},
		{"default without config", "", strategyDevMapperDir + "/vg0-root", "vg0/root"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mounts, commands := copyFixture(t, tt.config)
			commands.fail = []string{"/sbin/lvm pvscan"}
			writeHostFile(t, tt.node, []byte("root"))
			var source string
			swap(t, &hostMount, func(src, target, fstype string, flags uintptr, data string) error {
				source = src
				*mounts = append(*mounts, "mount "+target)
				return nil
			})

			if err := newStrategy(nil, nil).copyInstallerToRoot("cryptroot", "", ""); err != nil {
				t.Fatalf("copyInstallerToRoot() = %v", err)
			}
			if !commands.ran("/sbin/lvm lvchange -ay " + tt.lv) {
				t.Errorf("commands = %v, want lvchange of %s", commands.calls, tt.lv)
			}
			if source != hostPath(tt.node) {
				t.Errorf("mounted %q, want %q", source, hostPath(tt.node))
			}
		})
	}
}

func TestStrategyCopyInstallerToRoot_Failures(t *testing.T) {
	t.Run("root device missing", func(t *testing.T) {
		copyFixture(t, "disk:\n  root-filesystem: ext4\n")

		err := newStrategy(nil, nil).copyInstallerToRoot("cryptroot", "", "")
		requireWrapped(t, err, "root device not found at "+hostPath(strategyDevMapperDir+"/cryptroot"))
	})
	t.Run("mount point", func(t *testing.T) {
		copyFixture(t, "disk:\n  root-filesystem: ext4\n")
		writeHostFile(t, strategyDevMapperDir+"/cryptroot", []byte("root"))
		writeHostFile(t, strategyRootMountPoint, []byte("not a directory"))

		err := newStrategy(nil, nil).copyInstallerToRoot("cryptroot", "", "")
		requireWrapped(t, err, "failed to create root mount point")
	})
	t.Run("every filesystem refused", func(t *testing.T) {
		copyFixture(t, "disk:\n  root-filesystem: ext4\n")
		writeHostFile(t, strategyDevMapperDir+"/cryptroot", []byte("root"))
		var fstypes []string
		swap(t, &hostMount, func(src, target, fstype string, flags uintptr, data string) error {
			fstypes = append(fstypes, fstype)
			return errSeam
		})

		err := newStrategy(nil, nil).copyInstallerToRoot("cryptroot", "", "")
		requireWrapped(t, err, "failed to mount root filesystem")
		if strings.Join(fstypes, ",") != "ext4,xfs,btrfs" {
			t.Errorf("tried %v, want ext4,xfs,btrfs", fstypes)
		}
	})
}

// The installer config's recovery-key strategy decides what happens to the
// recovery passphrase in LUKS slot 2.
func TestStrategyApplyRecoveryKeyStrategy(t *testing.T) {
	t.Run("no key", func(t *testing.T) {
		useHostRoot(t)
		fl := useLUKS(t)

		got, err := newStrategy(nil, nil).applyRecoveryKeyStrategy("/dev/sda2", "")
		if err != nil || got != "escrow" {
			t.Fatalf("applyRecoveryKeyStrategy() = (%q, %v), want (escrow, nil)", got, err)
		}
		if len(fl.killed) != 0 || hostFileExists(firstbootHandoffRecoveryKey) {
			t.Error("an absent recovery key was acted on")
		}
	})
	t.Run("destroy", func(t *testing.T) {
		useHostRoot(t)
		writeInstallerConfig(t, "disk:\n  encryption:\n    tpm:\n      recovery-key-strategy: destroy\n")
		var slot int
		swap(t, &luksKillSlot, func(dev string, key []byte, s int) error {
			slot = s
			return nil
		})

		got, err := newStrategy(nil, nil).applyRecoveryKeyStrategy("/dev/sda2", "recovery")
		if err != nil || got != "destroy" {
			t.Fatalf("applyRecoveryKeyStrategy() = (%q, %v), want (destroy, nil)", got, err)
		}
		if slot != luksSlotRecovery {
			t.Errorf("killed slot %d, want %d", slot, luksSlotRecovery)
		}
	})
	t.Run("destroy failure", func(t *testing.T) {
		useHostRoot(t)
		writeInstallerConfig(t, "disk:\n  encryption:\n    tpm:\n      recovery-key-strategy: destroy\n")
		useLUKS(t, "killslot")

		_, err := newStrategy(nil, nil).applyRecoveryKeyStrategy("/dev/sda2", "recovery")
		requireWrapped(t, err, "luksKillSlot(slot=2)")
	})
	t.Run("escrow", func(t *testing.T) {
		useHostRoot(t)
		writeInstallerConfig(t, "disk:\n  encryption:\n    tpm:\n      recovery-key-strategy: escrow\n")

		got, err := newStrategy(nil, nil).applyRecoveryKeyStrategy("/dev/sda2", "recovery")
		if err != nil || got != "escrow" {
			t.Fatalf("applyRecoveryKeyStrategy() = (%q, %v), want (escrow, nil)", got, err)
		}
		if staged := readHostFile(t, firstbootHandoffRecoveryKey); staged != "recovery" {
			t.Errorf("staged recovery key = %q", staged)
		}
	})
	t.Run("escrow refuses a staged key", func(t *testing.T) {
		useHostRoot(t)
		writeHostFile(t, firstbootHandoffRecoveryKey, []byte("earlier"))

		_, err := newStrategy(nil, nil).applyRecoveryKeyStrategy("/dev/sda2", "recovery")
		if !errors.Is(err, os.ErrExist) {
			t.Fatalf("applyRecoveryKeyStrategy() = %v, want os.ErrExist", err)
		}
		if staged := readHostFile(t, firstbootHandoffRecoveryKey); staged != "earlier" {
			t.Errorf("staged recovery key = %q, want the earlier one kept", staged)
		}
	})
	t.Run("unknown", func(t *testing.T) {
		useHostRoot(t)
		writeInstallerConfig(t, "disk:\n  encryption:\n    tpm:\n      recovery-key-strategy: shred\n")

		got, err := newStrategy(nil, nil).applyRecoveryKeyStrategy("/dev/sda2", "recovery")
		requireMessage(t, err, `unknown recovery-key-strategy "shred"`)
		if got != "shred" {
			t.Errorf("strategy = %q, want shred", got)
		}
	})
}

// The install-time passphrase slot is killed; a slot already gone or a kill
// that fails does not stop the boot.
func TestKillInstallerKeyslot(t *testing.T) {
	for _, killErr := range []error{nil, errors.New("keyslot 0 does not exist"), errSeam} {
		var dev string
		slot := -1
		swap(t, &luksKillSlot, func(d string, key []byte, s int) error {
			dev, slot = d, s
			return killErr
		})

		killInstallerKeyslot("/dev/sda2", luksKey())
		if dev != "/dev/sda2" || slot != luksSlotInstaller {
			t.Errorf("killed %s slot %d, want /dev/sda2 slot %d", dev, slot, luksSlotInstaller)
		}
	}
}

func TestStrategyDumpFirstbootForensics(t *testing.T) {
	useHostRoot(t)
	swap(t, &hostSync, func() {})
	commands := useCommands(t, "dmesg")
	commands.output["dmesg"] = "kernel ring"
	writeInstallerConfig(t, "disk: {}\n")

	newStrategy(nil, nil).dumpFirstbootForensics()

	latest := hostPath(strategyInstallerMountPoint + "/firstboot-runs/latest")
	stamp, err := os.Readlink(latest)
	if err != nil {
		t.Fatalf("latest link: %v", err)
	}
	dump := strategyInstallerMountPoint + "/firstboot-runs/" + stamp
	if got := readHostFile(t, dump+"/dmesg.txt"); got != "kernel ring" {
		t.Errorf("dmesg.txt = %q, want the failed command's output kept", got)
	}
	if !hostFileExists(dump + "/date.txt") {
		t.Error("date.txt missing from the dump")
	}
}

func TestStrategyDumpFirstbootForensics_Skipped(t *testing.T) {
	t.Run("installer not mounted", func(t *testing.T) {
		useHostRoot(t)
		commands := useCommands(t)

		newStrategy(nil, nil).dumpFirstbootForensics()
		if len(commands.calls) != 0 || hostFileExists(strategyInstallerMountPoint+"/firstboot-runs") {
			t.Error("a dump was attempted without a mounted installer")
		}
	})
	t.Run("dump directory", func(t *testing.T) {
		useHostRoot(t)
		commands := useCommands(t)
		writeHostFile(t, strategyInstallerMountPoint+"/luks-key.bin", luksKey())
		writeHostFile(t, strategyInstallerMountPoint+"/firstboot-runs", []byte("not a directory"))

		newStrategy(nil, nil).dumpFirstbootForensics()
		if len(commands.calls) != 0 {
			t.Errorf("commands = %v, want none without a dump directory", commands.calls)
		}
	})
}

// After switch_root the marker moves the recovery key to /root, copies the
// installer state to the root filesystem and wipes the installer.
func TestProcessFirstbootMarkers(t *testing.T) {
	useHostRoot(t)
	efi := hostPath(strategyEFIMountPoint)
	writeHostFile(t, strategyEFIMountPoint+"/"+strategyCopyMarker, []byte("1"))
	writeHostFile(t, strategyEFIMountPoint+"/"+strategyInstallerContainerFile, []byte("container"))
	writeHostFile(t, strategyMarkerDir+"/luks-recovery.txt", []byte("recovery"))
	writeHostFile(t, strategyInstallerMountPoint+"/etc/trusted-platform/platform.yaml", []byte("platform"))
	writeHostFile(t, strategyInstallerMountPoint+"/var/lib/trusted-platform/ca.pem", []byte("ca"))
	if err := os.MkdirAll(hostPath("/root"), 0o700); err != nil {
		t.Fatal(err)
	}

	if err := ProcessFirstbootMarkers(efi); err != nil {
		t.Fatalf("ProcessFirstbootMarkers() = %v", err)
	}
	if got := readHostFile(t, RecoveryKeyPath); got != "recovery" {
		t.Errorf("recovery key = %q", got)
	}
	if got := readHostFile(t, "/etc/trusted-platform/platform.yaml"); got != "platform" {
		t.Errorf("platform.yaml = %q", got)
	}
	if got := readHostFile(t, "/var/lib/trusted-platform/ca.pem"); got != "ca" {
		t.Errorf("ca.pem = %q", got)
	}
	for _, gone := range []string{
		strategyEFIMountPoint + "/" + strategyCopyMarker,
		strategyEFIMountPoint + "/" + strategyInstallerContainerFile,
		strategyMarkerDir,
	} {
		if hostFileExists(gone) {
			t.Errorf("%s survived marker processing", gone)
		}
	}
}

func TestProcessFirstbootMarkers_NoMarker(t *testing.T) {
	useHostRoot(t)
	writeHostFile(t, strategyEFIMountPoint+"/"+strategyInstallerContainerFile, []byte("container"))

	if err := ProcessFirstbootMarkers(hostPath(strategyEFIMountPoint)); err != nil {
		t.Fatalf("ProcessFirstbootMarkers() = %v", err)
	}
	if !hostFileExists(strategyEFIMountPoint + "/" + strategyInstallerContainerFile) {
		t.Error("the installer was wiped without a copy marker")
	}
}

// An installer the wipe cannot open is still removed, and a copy that fails
// does not stop the markers from being cleared.
func TestProcessFirstbootMarkers_Fallbacks(t *testing.T) {
	useHostRoot(t)
	writeHostFile(t, strategyEFIMountPoint+"/"+strategyCopyMarker, []byte("1"))
	container := hostPath(strategyEFIMountPoint + "/" + strategyInstallerContainerFile)
	if err := os.Mkdir(container, 0o700); err != nil {
		t.Fatal(err)
	}
	writeHostFile(t, strategyInstallerMountPoint+"/etc/trusted-platform/platform.yaml", []byte("platform"))
	writeHostFile(t, "/etc", []byte("not a directory"))

	if err := ProcessFirstbootMarkers(hostPath(strategyEFIMountPoint)); err != nil {
		t.Fatalf("ProcessFirstbootMarkers() = %v", err)
	}
	if hostFileExists(strategyEFIMountPoint+"/"+strategyInstallerContainerFile) ||
		hostFileExists(strategyEFIMountPoint+"/"+strategyCopyMarker) {
		t.Error("the installer or the copy marker survived")
	}
}

// A recovery key /root cannot take stays in the marker directory.
func TestProcessRecoveryKey_WriteFailure(t *testing.T) {
	useHostRoot(t)
	writeHostFile(t, strategyMarkerDir+"/luks-recovery.txt", []byte("recovery"))

	processRecoveryKey()
	if !hostFileExists(strategyMarkerDir + "/luks-recovery.txt") {
		t.Error("the recovery key was removed although it was not written")
	}
	if hostFileExists(RecoveryKeyPath) {
		t.Error("the recovery key was written without a /root directory")
	}
}

func TestCopyInstallerToRootFS_NothingToCopy(t *testing.T) {
	useHostRoot(t)
	if err := copyInstallerToRootFS(); err != nil {
		t.Fatalf("copyInstallerToRootFS() = %v", err)
	}
	if hostFileExists("/var") || hostFileExists("/etc") {
		t.Error("directories were created without an installer to copy from")
	}
}

// TestCopyTmpfsToRoot_DelegatesToProcessFirstbootMarkers verifies alias.
func TestCopyTmpfsToRoot_DelegatesToProcessFirstbootMarkers(t *testing.T) {
	err := CopyTmpfsToRoot("/nonexistent/efi/path")
	if err != nil {
		t.Errorf("expected nil error (no markers), got %v", err)
	}
}

// TestCopyDirRecursive verifies recursive directory copy.
func TestCopyDirRecursive(t *testing.T) {
	srcDir := t.TempDir()
	destDir := t.TempDir()

	// Create source structure
	subDir := filepath.Join(srcDir, "subdir")
	if err := os.MkdirAll(subDir, 0755); err != nil {
		t.Fatalf("failed to create subdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "file1.txt"), []byte("hello"), 0644); err != nil {
		t.Fatalf("failed to write file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(subDir, "file2.txt"), []byte("world"), 0644); err != nil {
		t.Fatalf("failed to write file: %v", err)
	}

	if err := copyDirRecursive(srcDir, destDir); err != nil {
		t.Fatalf("copyDirRecursive failed: %v", err)
	}

	// Verify files were copied
	data, err := os.ReadFile(filepath.Join(destDir, "file1.txt"))
	if err != nil {
		t.Fatalf("failed to read copied file: %v", err)
	}
	if string(data) != "hello" {
		t.Errorf("expected 'hello', got %q", string(data))
	}

	data, err = os.ReadFile(filepath.Join(destDir, "subdir", "file2.txt"))
	if err != nil {
		t.Fatalf("failed to read copied subdir file: %v", err)
	}
	if string(data) != "world" {
		t.Errorf("expected 'world', got %q", string(data))
	}
}

// TestCopyDirRecursive_EmptyDir verifies copying an empty directory.
func TestCopyDirRecursive_EmptyDir(t *testing.T) {
	srcDir := t.TempDir()
	destDir := t.TempDir()

	if err := copyDirRecursive(srcDir, destDir); err != nil {
		t.Fatalf("copyDirRecursive failed: %v", err)
	}
}
