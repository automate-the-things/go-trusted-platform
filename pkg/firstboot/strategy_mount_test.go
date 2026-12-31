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
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// The tests of this file check how the strategy mounts and unmounts the ESP and
// opens and closes the installer container.

// mountEFI looks the ESP up from the executor's root device and mounts it
// read-only for CanUnlock and read-write for Unlock.
func TestStrategyMountEFI(t *testing.T) {
	useHostRoot(t)
	rootDevice := useESP(t, "/dev/sda1", nil)
	var flags []uintptr
	swap(t, &hostMount, func(source, target, fstype string, f uintptr, data string) error {
		if source != "/dev/sda1" || target != hostPath(strategyEFIMountPoint) || fstype != "vfat" {
			t.Errorf("mount(%s, %s, %s)", source, target, fstype)
		}
		flags = append(flags, f)
		return nil
	})
	s := newStrategy(nil, nil)

	for _, mount := range []func() (bool, error){s.ensureEFIMounted, s.ensureEFIMountedRW} {
		wasMounted, err := mount()
		if err != nil || wasMounted {
			t.Fatalf("mount = (%v, %v), want (false, nil)", wasMounted, err)
		}
	}
	if *rootDevice != "/dev/sda2" {
		t.Errorf("findESP(%q), want the executor's root device", *rootDevice)
	}
	if len(flags) != 2 || flags[0] != syscall.MS_RDONLY || flags[1] != 0 {
		t.Errorf("mount flags = %v, want [MS_RDONLY 0]", flags)
	}
}

func TestStrategyMountEFI_AlreadyMounted(t *testing.T) {
	useHostRoot(t)
	mountEFIDir(t)
	mounts := useMounts(t, nil, errSeam)

	wasMounted, err := newStrategy(nil, nil).mountEFI(0)
	if err != nil || !wasMounted {
		t.Fatalf("mountEFI() = (%v, %v), want (true, nil)", wasMounted, err)
	}
	if len(*mounts) != 0 {
		t.Errorf("mounts = %v, want none", *mounts)
	}
}

func TestStrategyMountEFI_Failures(t *testing.T) {
	t.Run("mount point", func(t *testing.T) {
		useHostRoot(t)
		useESP(t, "/dev/sda1", nil)
		writeHostFile(t, "/boot", []byte("not a directory"))

		_, err := newStrategy(nil, nil).mountEFI(0)
		requireWrapped(t, err, "failed to create mount point")
	})
	t.Run("mount", func(t *testing.T) {
		useHostRoot(t)
		useESP(t, "/dev/sda1", nil)
		useMounts(t, nil, errSeam)

		_, err := newStrategy(nil, nil).mountEFI(0)
		requireWrapped(t, err, "failed to mount /dev/sda1")
		if !errors.Is(err, errSeam) {
			t.Errorf("mountEFI() = %v, want the mount error wrapped", err)
		}
	})
}

func TestStrategyDetectEFIDevice(t *testing.T) {
	rootDevice := useESP(t, "/dev/sda1", nil)
	if got := newStrategy(nil, nil).detectEFIDevice(); got != "/dev/sda1" || *rootDevice != "/dev/sda2" {
		t.Errorf("detectEFIDevice() = %q from %q", got, *rootDevice)
	}
	useESP(t, "/dev/sda1", errSeam)
	if got := newStrategy(nil, nil).detectEFIDevice(); got != "" {
		t.Errorf("detectEFIDevice() = %q, want \"\" on a lookup failure", got)
	}
}

func TestStrategyUnmountEFI(t *testing.T) {
	useHostRoot(t)
	mounts := useMounts(t, nil, nil)

	newStrategy(nil, nil).unmountEFI()
	if want := "umount " + hostPath(strategyEFIMountPoint); len(*mounts) != 1 || (*mounts)[0] != want {
		t.Errorf("mounts = %v, want [%s]", *mounts, want)
	}
}

// A failed ESP unmount is best-effort cleanup: it is logged as a warning that
// names the mount point, and nothing else happens.
func TestStrategyUnmountEFI_LogsFailure(t *testing.T) {
	useHostRoot(t)
	swap(t, &hostUnmount, func(string, int) error { return errSeam })
	var out strings.Builder
	s := NewFirstbootSealStrategy(nil, nil, logging.NewLogger(slog.LevelDebug, &out))

	s.unmountEFI()

	logged := out.String()
	for _, want := range []string{`"level":"WARN"`, "Failed to unmount", hostPath(strategyEFIMountPoint), errSeam.Error()} {
		if !strings.Contains(logged, want) {
			t.Errorf("log = %q, want it to contain %q", logged, want)
		}
	}
}

func TestStrategyRunCommand(t *testing.T) {
	commands := useCommands(t, "lvm vgscan")
	commands.output["lvm vgscan"] = "no volume groups"
	s := newStrategy(nil, nil)

	if err := s.runCommand("lvm", "pvscan"); err != nil {
		t.Fatalf("runCommand() = %v", err)
	}
	err := s.runCommand("lvm", "vgscan")
	var cmdErr *CommandOutputError
	if !errors.As(err, &cmdErr) {
		t.Fatalf("runCommand() = %v, want *CommandOutputError", err)
	}
	if !errors.Is(err, errSeam) || !strings.Contains(cmdErr.Detail, "no volume groups") {
		t.Errorf("runCommand() = %v, want the command error and its output", err)
	}
}

func TestStrategyOpenInstaller(t *testing.T) {
	useHostRoot(t)
	fl := useLUKS(t)
	var source string
	swap(t, &hostMount, func(src, target, fstype string, flags uintptr, data string) error {
		source = src
		return nil
	})

	loop, err := newStrategy(nil, nil).openInstaller("/boot/efi/tpm2/installer.luks")
	if err != nil || loop != "/dev/loop7" {
		t.Fatalf("openInstaller() = (%q, %v), want (/dev/loop7, nil)", loop, err)
	}
	if source != "/dev/mapper/installer" || !contains(fl.unlocked, "installer") {
		t.Errorf("mounted %q, unlocked %v", source, fl.unlocked)
	}
	if !hostFileExists(strategyInstallerMountPoint) {
		t.Error("the installer mount point was not created")
	}
}

// An installer the initrd hook already mounted is used as it is.
func TestStrategyOpenInstaller_AlreadyMounted(t *testing.T) {
	useHostRoot(t)
	fl := useLUKS(t)
	writeHostFile(t, strategyInstallerMountPoint+"/luks-key.bin", luksKey())

	loop, err := newStrategy(nil, nil).openInstaller("/boot/efi/tpm2/installer.luks")
	if err != nil || loop != "" {
		t.Fatalf("openInstaller() = (%q, %v), want (\"\", nil)", loop, err)
	}
	if len(fl.unlocked) != 0 {
		t.Errorf("unlocked = %v, want nothing opened", fl.unlocked)
	}
}

func TestStrategyOpenInstaller_Failures(t *testing.T) {
	tests := []struct {
		name         string
		fail         []string
		blockMount   bool
		mountErr     error
		wantMsg      string
		wantLocked   bool
		wantDetached bool
	}{
		{name: "loop device", fail: []string{"setuploop"}, wantMsg: "failed to setup loop device"},
		{name: "unlock", fail: []string{"unlock"}, wantMsg: "failed to unlock installer", wantDetached: true},
		{name: "mount point", blockMount: true, wantMsg: "failed to create mount point", wantLocked: true, wantDetached: true},
		{name: "mount", mountErr: errSeam, wantMsg: "failed to mount installer", wantLocked: true, wantDetached: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			useHostRoot(t)
			fl := useLUKS(t, tt.fail...)
			useMounts(t, nil, tt.mountErr)
			if tt.blockMount {
				writeHostFile(t, "/mnt", []byte("not a directory"))
			}

			loop, err := newStrategy(nil, nil).openInstaller("/boot/efi/tpm2/installer.luks")
			if loop != "" {
				t.Errorf("loop = %q, want \"\" on failure", loop)
			}
			requireWrapped(t, err, tt.wantMsg)
			if got := contains(fl.locked, "installer"); got != tt.wantLocked {
				t.Errorf("locked = %v, want installer locked %v", fl.locked, tt.wantLocked)
			}
			if got := contains(fl.detached, "/dev/loop7"); got != tt.wantDetached {
				t.Errorf("detached = %v, want loop detached %v", fl.detached, tt.wantDetached)
			}
		})
	}
}

// closeInstaller unmounts, closes and detaches the installer; it wipes the
// container only when sealing succeeded.
func TestStrategyCloseInstaller(t *testing.T) {
	for _, sealed := range []bool{false, true} {
		name := "preserved"
		if sealed {
			name = "wiped"
		}
		t.Run(name, func(t *testing.T) {
			useHostRoot(t)
			swap(t, &hostSync, func() {})
			useCommands(t)
			fl := useLUKS(t)
			mounts := useMounts(t, nil, nil)
			container := hostPath(strategyEFIMountPoint + "/" + strategyInstallerContainerFile)
			writeHostFile(t, strategyEFIMountPoint+"/"+strategyInstallerContainerFile, []byte("container"))

			newStrategy(nil, nil).closeInstaller("/dev/loop7", container, 1, sealed)

			if !contains(*mounts, "umount "+hostPath(strategyInstallerMountPoint)) {
				t.Errorf("mounts = %v, want the installer unmounted", *mounts)
			}
			if !contains(fl.locked, "installer") || !contains(fl.detached, "/dev/loop7") {
				t.Errorf("locked %v, detached %v", fl.locked, fl.detached)
			}
			_, err := os.Stat(container)
			if exists := err == nil; exists == sealed {
				t.Errorf("container exists = %v after sealed=%v", exists, sealed)
			}
		})
	}
}

// A lazy unmount that fails falls back to a plain one, and a container the
// wipe cannot handle is still removed.
func TestStrategyCloseInstaller_Fallbacks(t *testing.T) {
	useHostRoot(t)
	swap(t, &hostSync, func() {})
	useCommands(t)
	useLUKS(t)
	var unmountFlags []int
	swap(t, &hostUnmount, func(target string, flags int) error {
		unmountFlags = append(unmountFlags, flags)
		if flags == syscall.MNT_DETACH {
			return errSeam
		}
		return nil
	})
	container := filepath.Join(t.TempDir(), "installer.luks")
	if err := os.Mkdir(container, 0o700); err != nil {
		t.Fatal(err)
	}

	newStrategy(nil, nil).closeInstaller("", container, 1, true)

	if len(unmountFlags) != 2 || unmountFlags[1] != 0 {
		t.Errorf("unmount flags = %v, want [MNT_DETACH 0]", unmountFlags)
	}
	if _, err := os.Stat(container); !os.IsNotExist(err) {
		t.Errorf("container stat = %v, want it removed", err)
	}
}

// An installer that will not unmount or detach is still closed and preserved.
func TestStrategyCloseInstaller_UnmountAndDetachFail(t *testing.T) {
	useHostRoot(t)
	swap(t, &hostSync, func() {})
	useCommands(t)
	fl := useLUKS(t, "detach")
	useMounts(t, nil, nil)
	attempts := 0
	swap(t, &hostUnmount, func(string, int) error {
		attempts++
		return errSeam
	})
	writeHostFile(t, strategyEFIMountPoint+"/"+strategyInstallerContainerFile, []byte("container"))

	newStrategy(nil, nil).closeInstaller("/dev/loop7", hostPath(strategyEFIMountPoint+"/"+strategyInstallerContainerFile), 1, false)

	if attempts != 2 {
		t.Errorf("unmount attempts = %d, want the lazy and the plain unmount", attempts)
	}
	if !contains(fl.locked, "installer") {
		t.Errorf("locked = %v, want the mapping closed", fl.locked)
	}
	if !hostFileExists(strategyEFIMountPoint + "/" + strategyInstallerContainerFile) {
		t.Error("the installer was not preserved")
	}
}

// The production closer force-removes a held mapping with dmsetup and
// reports the command's output when that fails.
func TestDefaultInstallerMappingCloser_ForceRemove(t *testing.T) {
	commands := useCommands(t)
	closer := defaultInstallerMappingCloser()

	if err := closer.forceRemove("installer"); err != nil {
		t.Fatalf("forceRemove() = %v", err)
	}
	if !commands.ran("dmsetup remove --force installer") {
		t.Errorf("commands = %v, want dmsetup remove --force installer", commands.calls)
	}

	commands.fail = []string{"dmsetup remove --force installer"}
	commands.output["dmsetup remove --force installer"] = "device busy"
	err := closer.forceRemove("installer")
	requireWrapped(t, err, "dmsetup remove --force installer: device busy")
	if !errors.Is(err, errSeam) {
		t.Errorf("forceRemove() = %v, want the command error wrapped", err)
	}
}
