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
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The tests of this file check how the executor takes the keys out of the
// installer container, wipes the container, writes the recovery key, removes the
// password keyslot, mounts the ESP and saves debug information.

func TestExtractKeysFromInstaller_CleansLeftoverMapper(t *testing.T) {
	useHostRoot(t)
	commands := useCommands(t, "losetup -d /dev/loop1")
	commands.output["losetup /dev/loop0"] = "/dev/loop0: (/boot/efi/tpm2/installer.luks)"
	commands.output["losetup /dev/loop1"] = "/dev/loop1: (/boot/efi/tpm2/installer.luks)"
	lk := useLUKS(t, "lock")
	useMounts(t, installerFiles{"luks-key.bin": luksKey(), "config.yaml": []byte("flat: true\n")}, nil)
	writeHostFile(t, "/dev/mapper/installer", nil)
	e := newFakeExecutor(nil, DefaultConfig())

	key, recovery, config, err := e.extractKeysFromInstaller(context.Background(), "/efi/installer.luks")
	if err != nil {
		t.Fatalf("extractKeysFromInstaller: %v", err)
	}
	if len(key) != 32 || recovery != "" || string(config) != "flat: true\n" {
		t.Errorf("got key %d bytes, recovery %q, config %q", len(key), recovery, config)
	}
	if !commands.ran("losetup -d /dev/loop0") {
		t.Errorf("leftover loop device not detached: %v", commands.calls)
	}
	if len(lk.detached) != 1 || lk.detached[0] != "/dev/loop7" {
		t.Errorf("detached %v, want the installer loop device", lk.detached)
	}
}

func TestExtractKeysFromInstaller_Failures(t *testing.T) {
	cases := []struct {
		name     string
		luksFail []string
		mountErr error
		files    installerFiles
		msg      string
	}{
		{"loop", []string{"setuploop"}, nil, nil, "failed to setup loop device"},
		{"unlock", []string{"unlock"}, nil, nil, "failed to unlock installer"},
		{"mount", []string{"mapped"}, errSeam, nil, "failed to mount installer"},
		{"no key", nil, nil, installerFiles{}, "failed to read luks-key.bin"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			useHostRoot(t)
			useCommands(t)
			lk := useLUKS(t, tc.luksFail...)
			useMounts(t, tc.files, tc.mountErr)
			e := newFakeExecutor(nil, DefaultConfig())

			_, _, _, err := e.extractKeysFromInstaller(context.Background(), "/efi/installer.luks")
			var wrapped *WrappedError
			if !errors.As(err, &wrapped) || wrapped.Msg != tc.msg {
				t.Fatalf("err = %v, want WrappedError %q", err, tc.msg)
			}
			if tc.name != "loop" && len(lk.detached) != 1 {
				t.Errorf("loop device not released after failure: %v", lk.detached)
			}
		})
	}
}

func TestExtractKeysFromInstaller_MountPointBlocked(t *testing.T) {
	useHostRoot(t)
	useCommands(t)
	lk := useLUKS(t)
	useMounts(t, nil, nil)
	writeHostFile(t, "/tmp", []byte("file"))
	e := newFakeExecutor(nil, DefaultConfig())

	_, _, _, err := e.extractKeysFromInstaller(context.Background(), "/efi/installer.luks")
	var wrapped *WrappedError
	if !errors.As(err, &wrapped) || wrapped.Msg != "failed to create mount point" {
		t.Fatalf("err = %v, want the mount point WrappedError", err)
	}
	if len(lk.locked) != 1 {
		t.Errorf("installer not relocked: %v", lk.locked)
	}
}

func TestSecureWipeInstaller(t *testing.T) {
	e := newFakeExecutor(nil, DefaultConfig())
	path := filepath.Join(t.TempDir(), "installer.luks")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	lk := useLUKS(t)
	if err := e.secureWipeInstaller(path); err != nil {
		t.Fatalf("secureWipeInstaller: %v", err)
	}
	if len(lk.wiped) != 1 || lk.wiped[0].Passes != 1 || !lk.wiped[0].Random {
		t.Errorf("wipe options = %+v", lk.wiped)
	}

	var wrapped *WrappedError
	if err := e.secureWipeInstaller(path); !errors.As(err, &wrapped) || wrapped.Msg != "failed to delete installer" {
		t.Fatalf("missing file: err = %v", err)
	}
	lk.fail["wipe"] = true
	if err := e.secureWipeInstaller(path); !errors.Is(err, errSeam) {
		t.Fatalf("wipe failure: err = %v", err)
	}
}

func TestWriteRecoveryKey(t *testing.T) {
	useHostRoot(t)
	e := newFakeExecutor(nil, DefaultConfig())
	if err := e.writeRecoveryKey(""); err != nil {
		t.Fatalf("empty key: %v", err)
	}
	if hostFileExists(RecoveryKeyPath) {
		t.Error("an empty recovery key was written")
	}
	if err := e.writeRecoveryKey("abcd"); err != nil {
		t.Fatalf("writeRecoveryKey: %v", err)
	}
	info, err := os.Stat(hostPath(RecoveryKeyPath))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("recovery key %v, %v; want mode 0600", info, err)
	}

	// A directory where the key file belongs makes the write fail.
	if err := os.Remove(hostPath(RecoveryKeyPath)); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(hostPath(RecoveryKeyPath), 0o700); err != nil {
		t.Fatal(err)
	}
	var wrapped *WrappedError
	if err := e.writeRecoveryKey("abcd"); !errors.As(err, &wrapped) || wrapped.Msg != "failed to write recovery key" {
		t.Fatalf("key path is a directory: err = %v", err)
	}

	// A file where the key directory belongs makes MkdirAll fail.
	useHostRoot(t)
	writeHostFile(t, filepath.Dir(RecoveryKeyPath), []byte("file"))
	if err := e.writeRecoveryKey("abcd"); !errors.As(err, &wrapped) || wrapped.Msg != "failed to create recovery key directory" {
		t.Fatalf("key directory blocked: err = %v", err)
	}
}

func TestRemoveLuksPasswordKeyslot(t *testing.T) {
	useHostRoot(t)
	lk := useLUKS(t)
	e := newFakeExecutor(nil, DefaultConfig())

	var msg *MessageError
	if err := e.removeLuksPasswordKeyslot("", luksKey()); !errors.As(err, &msg) {
		t.Fatalf("no device: err = %v, want MessageError", err)
	}

	writeHostFile(t, "/dev/sda3", nil)
	lk.isLUKS = true
	if err := e.removeLuksPasswordKeyslot("", luksKey()); err != nil {
		t.Fatalf("auto-detect: %v", err)
	}
	if strings.Join(lk.killed, ",") != "/dev/sda3" {
		t.Errorf("killed slot on %v, want /dev/sda3", lk.killed)
	}

	lk.fail["killslot"] = true
	if err := e.removeLuksPasswordKeyslot("/dev/vda3", luksKey()); !errors.Is(err, errSeam) {
		t.Fatalf("kill failure: err = %v", err)
	}
}

func TestEnsureEFIMounted(t *testing.T) {
	e := newFakeExecutor(nil, DefaultConfig())

	commands := useCommands(t)
	if err := e.ensureEFIMounted("/boot/efi"); err != nil || commands.ran("mount /boot/efi") {
		t.Fatalf("already mounted: err = %v, calls %v", err, commands.calls)
	}
	commands = useCommands(t, "mountpoint")
	if err := e.ensureEFIMounted("/boot/efi"); err != nil || !commands.ran("mount /boot/efi") {
		t.Fatalf("mount: err = %v, calls %v", err, commands.calls)
	}
	useCommands(t, "mountpoint", "mount ")
	if err := e.ensureEFIMounted("/boot/efi"); !errors.Is(err, errSeam) {
		t.Fatalf("mount failure: err = %v", err)
	}
}

func TestSaveDebugInfo(t *testing.T) {
	useHostRoot(t)
	e := newFakeExecutor(nil, DefaultConfig())
	if err := os.MkdirAll(hostPath(EFITPMDir), 0o755); err != nil {
		t.Fatal(err)
	}

	commands := useCommands(t)
	commands.output["efibootmgr -v"] = "BootOrder: 0001\n"
	writeHostFile(t, "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c", []byte{1})
	e.saveDebugInfo()
	data, err := os.ReadFile(hostPath(EFITPMDir + "/boot-env.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "BootOrder: 0001") || !strings.Contains(string(data), "SecureBoot: 01") {
		t.Errorf("debug info = %q", data)
	}

	useCommands(t, "efibootmgr")
	if err := os.Remove(hostPath("/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c")); err != nil {
		t.Fatal(err)
	}
	e.saveDebugInfo()
	data, err = os.ReadFile(hostPath(EFITPMDir + "/boot-env.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "efibootmgr not available") || !strings.Contains(string(data), "SecureBoot variable not available") {
		t.Errorf("debug info = %q", data)
	}
}
