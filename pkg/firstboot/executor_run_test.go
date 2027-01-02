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
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
)

// The tests of this file run a whole first boot with a hardware and with a
// software TPM, over fake host commands, mounts and LUKS operations.

// unsealTPM adds Unseal and populated PCR reads to fakeTPM.
type unsealTPM struct {
	*fakeTPM
	unsealKey []byte
	unsealErr error
}

func (u *unsealTPM) Unseal(_ context.Context, _ *xkmssdk.SealedData, _ *xkmssdk.UnsealOptions) ([]byte, error) {
	return u.unsealKey, u.unsealErr
}

// runFixture prepares a hardware-TPM firstboot run under a temporary host
// root: a TPM device, an installer container that unlocks to a 32-byte key,
// a recovery key and a platform config.
type runFixture struct {
	exec     *Executor
	tpm      *fakeTPM
	commands *fakeCommands
	luks     *fakeLUKS
	mounts   *[]string
	syncs    int
}

func newRunFixture(t *testing.T, key []byte) *runFixture {
	t.Helper()
	useHostRoot(t)
	swap(t, &hostIsSocket, func(string) bool { return false })
	swap(t, &hostIsDevice, func(p string) bool { return p == "/dev/tpmrm0" })
	swap(t, &hostLookPath, func(string) (string, error) { return "", errSeam })
	swap(t, &gatewaydConfigDir, hostPath("/etc/gatewayd"))
	swap(t, &gatewaydInitScript, hostPath("/etc/init.d/gatewayd"))

	writeHostFile(t, EFIInstallerFile, []byte("luks container"))
	tpm := &fakeTPM{cfg: fullTPMConfig()}
	f := &runFixture{
		tpm:      tpm,
		commands: useCommands(t),
		luks:     useLUKS(t),
		mounts: useMounts(t, installerFiles{
			"luks-key.bin":                     key,
			"recovery-key.txt":                 []byte("recovery-1234"),
			"etc/trusted-platform/config.yaml": []byte("node: {}\n"),
		}, nil),
	}
	// Record host syncs instead of flushing the runner's filesystems.
	swap(t, &hostSync, func() { f.syncs++ })
	f.exec = &Executor{
		tpm:    tpm,
		logger: testLogger(),
		config: &Config{
			PCRSelection:  []uint{0, 7},
			TPMAutoUnseal: true,
			LuksTPMOnly:   true,
			LuksDevice:    "/dev/vda3",
			SwtpmStateDir: hostPath("/var/lib/swtpm"),
			EFIMountPoint: hostPath("/boot/efi"),
			Debug:         true,
		},
	}
	return f
}

func TestRun_HardwareTPMSealsInstallerKey(t *testing.T) {
	f := newRunFixture(t, luksKey())

	if err := f.exec.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if f.syncs == 0 {
		t.Error("Run sealed the installer key without syncing the host filesystems")
	}

	for _, p := range []string{
		EFISealUpgradePub, EFISealUpgradePriv,
		EFISealPlatformPub, EFISealPlatformPriv,
		EFIPCRBanks, PlatformInitializedMarker,
		"/var/lib/trusted-platform/config.yaml", "/etc/trusted-platform/config.yaml",
		"/etc/trusted-platform/platformd.env", "/etc/systemd/system/platformd.service",
		EFITPMDir + "/boot-env.txt",
	} {
		if !hostFileExists(p) {
			t.Errorf("Run did not write %s", p)
		}
	}
	if hostFileExists(EFIInstallerFile) {
		t.Error("the installer container survived the run")
	}
	if len(f.luks.wiped) != 1 || f.luks.wiped[0].Device != hostPath(EFIInstallerFile) || !f.luks.wiped[0].Trim {
		t.Errorf("wipe = %+v, want one trimmed wipe of the installer", f.luks.wiped)
	}
	if got := strings.Join(f.luks.killed, ","); got != "/dev/vda3" {
		t.Errorf("killed keyslots on %q, want /dev/vda3", got)
	}
	recovery, err := os.ReadFile(hostPath(RecoveryKeyPath))
	if err != nil || string(recovery) != "recovery-1234" {
		t.Errorf("recovery key = %q, %v", recovery, err)
	}
	if !f.commands.ran("systemctl enable platformd.service") {
		t.Errorf("platformd was not enabled: %v", f.commands.calls)
	}
	if !strings.Contains(strings.Join(*f.mounts, ","), "mount "+hostPath("/tmp/installer-mount")) {
		t.Errorf("installer was not mounted: %v", *f.mounts)
	}
	for i, b := range f.tpm.sealedKey {
		if b != 0 {
			t.Fatalf("key byte %d not cleared after Run", i)
		}
	}
}

func TestRun_AlreadySealedSkips(t *testing.T) {
	f := newRunFixture(t, luksKey())
	writeHostFile(t, EFISealPlatformPub, []byte("pub"))
	writeHostFile(t, EFISealPlatformPriv, []byte("priv"))

	if err := f.exec.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(f.commands.calls) != 0 || f.tpm.sealedKey != nil {
		t.Errorf("an already-sealed system ran %v and sealed %v", f.commands.calls, f.tpm.sealedKey)
	}
}

func TestRun_AutoUnsealDisabledOnlyMarks(t *testing.T) {
	f := newRunFixture(t, luksKey())
	f.exec.config.TPMAutoUnseal = false

	if err := f.exec.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !hostFileExists(PlatformInitializedMarker) {
		t.Error("marker not written")
	}
	if f.tpm.sealedKey != nil {
		t.Error("sealed with auto-unseal disabled")
	}
}

func TestRun_AutoUnsealDisabledMarkerFailure(t *testing.T) {
	f := newRunFixture(t, luksKey())
	f.exec.config.TPMAutoUnseal = false
	// A file where the marker directory belongs makes MkdirAll fail.
	writeHostFile(t, filepath.Dir(PlatformInitializedMarker), []byte("file"))

	err := f.exec.Run(context.Background())
	var wrapped *WrappedError
	if !errors.As(err, &wrapped) || wrapped.Msg != "failed to create marker file" {
		t.Fatalf("Run error = %v, want the marker WrappedError", err)
	}
}

func TestRun_InitrdSealsOnConfiguredEFISkip(t *testing.T) {
	f := newRunFixture(t, luksKey())
	f.exec.config.EFIMountPoint = t.TempDir()
	tpmDir := filepath.Join(f.exec.config.EFIMountPoint, "tpm2")
	if err := os.MkdirAll(tpmDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"seal-platform.pub", "seal-platform.priv"} {
		if err := os.WriteFile(filepath.Join(tpmDir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if err := f.exec.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !hostFileExists(PlatformInitializedMarker) || f.tpm.sealedKey != nil {
		t.Error("initrd-sealed system was not skipped with a marker")
	}
}

func TestRun_NoInstallerIsErrNoLUKSKey(t *testing.T) {
	f := newRunFixture(t, luksKey())
	if err := os.Remove(hostPath(EFIInstallerFile)); err != nil {
		t.Fatal(err)
	}

	if err := f.exec.Run(context.Background()); !errors.Is(err, ErrNoLUKSKey) {
		t.Fatalf("Run error = %v, want ErrNoLUKSKey", err)
	}
}

func TestRun_ShortKeyIsErrInvalidKeySize(t *testing.T) {
	f := newRunFixture(t, []byte("short"))

	if err := f.exec.Run(context.Background()); !errors.Is(err, ErrInvalidKeySize) {
		t.Fatalf("Run error = %v, want ErrInvalidKeySize", err)
	}
}

func TestRun_StepFailures(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, f *runFixture)
		msg   string
	}{
		{"efi mount", func(t *testing.T, f *runFixture) {
			f.commands.fail = []string{"mountpoint", "mount "}
		}, "failed to mount EFI partition"},
		{"installer unlock", func(t *testing.T, f *runFixture) {
			f.luks.fail["unlock"] = true
		}, "failed to extract keys from installer"},
		{"upgrade seal", func(t *testing.T, f *runFixture) {
			f.tpm.sealErr = errFakeTPM
		}, "failed to create upgrade sealed objects"},
		{"pcr banks", func(t *testing.T, f *runFixture) {
			f.tpm.cfg.SSRK = nil
		}, "failed to write PCR banks file"},
		{"marker", func(t *testing.T, f *runFixture) {
			writeHostFile(t, filepath.Dir(PlatformInitializedMarker), []byte("file"))
		}, "failed to create marker file"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newRunFixture(t, luksKey())
			tc.setup(t, f)
			err := f.exec.Run(context.Background())
			var wrapped *WrappedError
			if !errors.As(err, &wrapped) || wrapped.Msg != tc.msg {
				t.Fatalf("Run error = %v, want WrappedError %q", err, tc.msg)
			}
		})
	}
}

func TestRun_WarningsDoNotFail(t *testing.T) {
	f := newRunFixture(t, luksKey())
	f.luks.fail["wipe"] = true
	f.luks.fail["killslot"] = true
	f.tpm.readPCRsErr = errFakeTPM
	f.commands.fail = []string{"systemctl enable"}
	f.exec.config.Debug = false

	if err := f.exec.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if hostFileExists(EFIInstallerFile) {
		t.Error("installer not deleted after the wipe failed")
	}
	if !hostFileExists(PlatformInitializedMarker) {
		t.Error("marker not written")
	}
}

func TestRun_ResealReadsUpgradeSeals(t *testing.T) {
	f := newRunFixture(t, luksKey())
	writeHostFile(t, EFISealUpgradePub, []byte("old-pub"))
	writeHostFile(t, EFISealUpgradePriv, []byte("old-priv"))
	f.exec.tpm = &unsealTPM{fakeTPM: f.tpm, unsealKey: luksKey()}
	f.exec.config.LuksTPMOnly = false

	if err := f.exec.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(f.luks.unlocked) != 0 {
		t.Error("a reseal opened the installer")
	}
	pub, err := os.ReadFile(hostPath(EFISealUpgradePub))
	if err != nil || string(pub) == "old-pub" {
		t.Errorf("upgrade seal not rewritten: %q, %v", pub, err)
	}
}

func TestRun_ResealUnsealFailure(t *testing.T) {
	f := newRunFixture(t, luksKey())
	writeHostFile(t, EFISealUpgradePub, []byte("old-pub"))
	writeHostFile(t, EFISealUpgradePriv, []byte("old-priv"))
	f.exec.tpm = &unsealTPM{fakeTPM: f.tpm, unsealErr: errFakeTPM}

	err := f.exec.Run(context.Background())
	if !errors.Is(err, errFakeTPM) {
		t.Fatalf("Run error = %v, want the unseal failure", err)
	}
}

// useSwtpm makes the TPM detector find no device and start swtpm as a
// short-lived copy of the test binary that runs no tests.
func useSwtpm(t *testing.T, socketUp bool) {
	t.Helper()
	swap(t, &hostIsDevice, func(string) bool { return false })
	swap(t, &hostIsSocket, func(p string) bool {
		return socketUp && strings.HasSuffix(p, "swtpm.sock") && !strings.HasPrefix(p, hostPath("/var/lib/swtpm"))
	})
	swap(t, &hostStartProcess, func(cmd *exec.Cmd) error {
		cmd.Path = os.Args[0]
		cmd.Args = []string{os.Args[0], "-test.run=^$"}
		cmd.Err = nil
		return cmd.Start()
	})
	writeHostFile(t, "/usr/bin/swtpm", []byte("#!/bin/sh\n"))
}

func TestRun_SoftwareTPMSealsWithoutPCRs(t *testing.T) {
	f := newRunFixture(t, luksKey())
	f.exec.config.SwtpmStateDir = t.TempDir()
	useSwtpm(t, true)
	if err := os.WriteFile(filepath.Join(f.exec.config.SwtpmStateDir, "tpm2-00.permall"), []byte("state"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := f.exec.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !f.commands.ran("swtpm_setup --tpm2") {
		t.Errorf("swtpm_setup not run: %v", f.commands.calls)
	}
	if hostFileExists(EFIPCRBanks) {
		t.Error("a software TPM wrote a pcr-banks file")
	}
	state, err := os.ReadFile(hostPath(EFISwtpmStateDir + "/tpm2-00.permall"))
	if err != nil || string(state) != "state" {
		t.Errorf("swtpm state not copied: %q, %v", state, err)
	}
}

func TestRun_SoftwareTPMFailures(t *testing.T) {
	t.Run("setup", func(t *testing.T) {
		f := newRunFixture(t, luksKey())
		f.exec.config.SwtpmStateDir = t.TempDir()
		useSwtpm(t, true)
		f.commands.fail = []string{"swtpm_setup"}
		err := f.exec.Run(context.Background())
		var wrapped *WrappedError
		if !errors.As(err, &wrapped) || wrapped.Msg != "failed to start swtpm" {
			t.Fatalf("Run error = %v, want failed to start swtpm", err)
		}
	})
	t.Run("not installed", func(t *testing.T) {
		f := newRunFixture(t, luksKey())
		swap(t, &hostIsDevice, func(string) bool { return false })
		err := f.exec.Run(context.Background())
		var wrapped *WrappedError
		if !errors.As(err, &wrapped) || wrapped.Msg != "TPM detection failed" {
			t.Fatalf("Run error = %v, want TPM detection failed", err)
		}
	})
}
