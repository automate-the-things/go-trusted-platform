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
	"slices"
	"strings"
	"testing"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/luks"
)

// The tests of this file check when the first-boot strategy can unlock the root
// disk and what Unlock does with the installer, the TPM and the new root.

// eventLogPath is where Unlock polls for the TPM event log.
const eventLogPath = "/sys/kernel/security/tpm0/binary_bios_measurements"

// unlockFixture is a first boot whose ESP is mounted and holds the installer
// container, and whose installer is already open: a 32-byte key, a recovery key, an installer config naming a
// direct (non-LVM) root and the destroy strategy, a populated event log and
// the root mapping's device node.
type unlockFixture struct {
	strategy *FirstbootSealStrategy
	handler  *fakeHandler
	luks     *fakeLUKS
	commands *fakeCommands
	mounts   *[]string
	volume   *luks.VolumeConfig
}

func newUnlockFixture(t *testing.T, tpm xkmssdk.TrustedPlatformModule) *unlockFixture {
	t.Helper()
	useHostRoot(t)
	swap(t, &hostSync, func() {})
	swap(t, &firmwareIsAvailable, func() bool { return false })
	mountEFIDir(t)
	writeHostFile(t, strategyEFIMountPoint+"/"+strategyInstallerContainerFile, []byte("container"))
	writeHostFile(t, strategyInstallerMountPoint+"/luks-key.bin", luksKey())
	writeHostFile(t, strategyInstallerMountPoint+"/recovery-key.txt", []byte("recovery-passphrase"))
	writeHostFile(t, strategyInstallerMountPoint+"/etc/trusted-platform/platform.yaml", []byte("platform: {}\n"))
	writeInstallerConfig(t, "disk:\n  root-filesystem: ext4\n  encryption:\n    tpm:\n      recovery-key-strategy: destroy\n")
	writeHostFile(t, eventLogPath, []byte("events"))
	writeHostFile(t, strategyDevMapperDir+"/cryptroot", []byte("root"))

	f := &unlockFixture{
		handler:  &fakeHandler{},
		luks:     useLUKS(t),
		commands: useCommands(t),
		mounts:   useMounts(t, nil, nil),
		volume:   &luks.VolumeConfig{DevicePath: "/dev/sda2", MappingName: "cryptroot"},
	}
	f.strategy = newStrategy(tpm, f.handler)
	return f
}

// Without a TPM, provisioning fails and Unlock falls back to the plain key:
// the root is opened, the installer is copied with a seal-retry marker, the
// recovery key is destroyed, and ErrSealingFallbackUsed reports the downgrade.
func TestStrategyUnlock_NoTPMFallsBackToPlainKey(t *testing.T) {
	f := newUnlockFixture(t, nil)

	err := f.strategy.Unlock(context.Background(), f.volume)
	if !errors.Is(err, ErrSealingFallbackUsed) {
		t.Fatalf("Unlock() = %v, want ErrSealingFallbackUsed", err)
	}
	if !contains(f.handler.opened, "/dev/sda2 cryptroot") {
		t.Errorf("opened = %v, want /dev/sda2 cryptroot", f.handler.opened)
	}
	marker := readHostFile(t, strategyRootMountPoint+"/var/lib/trusted-platform/.seal-retry-needed")
	if !strings.Contains(marker, "reason=provisionInsideInstaller: "+ErrTPMNotAvailable.Error()) {
		t.Errorf("seal-retry marker = %q, want the provisioning failure", marker)
	}
	if got := readHostFile(t, strategyRootMountPoint+"/etc/trusted-platform/platform.yaml"); got != "platform: {}\n" {
		t.Errorf("copied platform.yaml = %q", got)
	}
	if hostFileExists(strategyRootMountPoint + "/var/lib/tpm2/.tpm-sealed") {
		t.Error("a fallback boot must not write the .tpm-sealed marker")
	}
	if !contains(f.luks.killed, "/dev/sda2") {
		t.Errorf("killed = %v, want the recovery slot on /dev/sda2", f.luks.killed)
	}
	if !contains(*f.mounts, "umount "+hostPath(strategyInstallerMountPoint)) {
		t.Errorf("mounts = %v, want the installer unmounted", *f.mounts)
	}
	if !hostFileExists(strategyInstallerMountPoint + "/firstboot-runs/latest") {
		t.Error("the forensic dump was not written")
	}
}

// gatewayInstallerConfig is an installer config of a gateway-role node with a
// direct (non-LVM) root.
const gatewayInstallerConfig = "disk:\n  root-filesystem: ext4\n  encryption:\n    tpm:\n      recovery-key-strategy: destroy\n" +

	"gateway:\n  enabled: true\n  id: node-01-gateway\n"

// The strategy is what a first boot runs, so it is what installs gatewayd on a
// gateway-role node: config, init script and default runlevel, in the root.
func TestStrategyUnlock_GatewayRoleInstallsGatewayd(t *testing.T) {
	f := newUnlockFixture(t, nil)
	writeInstallerConfig(t, gatewayInstallerConfig)
	writeHostFile(t, strategyRootMountPoint+"/usr/bin/gatewayd", []byte("binary"))

	if err := f.strategy.Unlock(context.Background(), f.volume); !errors.Is(err, ErrSealingFallbackUsed) {
		t.Fatalf("Unlock() = %v, want ErrSealingFallbackUsed", err)
	}

	config := strategyRootMountPoint + "/etc/gatewayd/config.yaml"
	if got := readHostFile(t, config); !strings.Contains(got, "id: node-01-gateway") {
		t.Errorf("gatewayd config = %q, want the gateway section", got)
	}
	if got := readHostFile(t, strategyRootMountPoint+"/etc/init.d/gatewayd"); !strings.HasPrefix(got, "#!/sbin/openrc-run") {
		t.Errorf("init script = %q, want an OpenRC script", got)
	}
	link, err := os.Readlink(hostPath(strategyRootMountPoint + "/etc/runlevels/default/gatewayd"))
	if err != nil || link != "/etc/init.d/gatewayd" {
		t.Errorf("default runlevel entry = %q, %v, want /etc/init.d/gatewayd", link, err)
	}

	// A seal retry runs the strategy again; the operator's edit survives it,
	// also when the service has to be enabled again.
	writeHostFile(t, config, []byte("edited: true\n"))
	linkPath := hostPath(strategyRootMountPoint + "/etc/runlevels/default/gatewayd")
	for _, enabled := range []bool{true, false} {
		if !enabled {
			if err := os.Remove(linkPath); err != nil {
				t.Fatalf("remove the runlevel entry: %v", err)
			}
		}
		if err := installGatewaydInRoot(hostPath(strategyRootMountPoint), noLog); err != nil {
			t.Fatalf("second install (enabled=%v): %v", enabled, err)
		}
		if got := readHostFile(t, config); got != "edited: true\n" {
			t.Errorf("gatewayd config after a second install (enabled=%v) = %q, want the operator's", enabled, got)
		}
		if _, err := os.Lstat(linkPath); err != nil {
			t.Errorf("default runlevel entry after a second install (enabled=%v): %v", enabled, err)
		}
	}
}

// A gateway without its binary boots all the same, with nothing enabled.
func TestStrategyUnlock_GatewaydFailureDoesNotStopTheBoot(t *testing.T) {
	f := newUnlockFixture(t, nil)
	writeInstallerConfig(t, gatewayInstallerConfig)

	if err := f.strategy.Unlock(context.Background(), f.volume); !errors.Is(err, ErrSealingFallbackUsed) {
		t.Fatalf("Unlock() = %v, want ErrSealingFallbackUsed", err)
	}
	var absent *ErrGatewaydBinaryAbsent
	if err := installGatewaydInRoot(hostPath(strategyRootMountPoint), noLog); !errors.As(err, &absent) {
		t.Errorf("installGatewaydInRoot() = %v, want ErrGatewaydBinaryAbsent", err)
	}
	if hostFileExists(strategyRootMountPoint + "/etc/gatewayd") {
		t.Error("/etc/gatewayd exists without a gatewayd binary")
	}
}

func TestStrategyUnlock_OtherRolesGetNoGatewayd(t *testing.T) {
	f := newUnlockFixture(t, nil)

	if err := f.strategy.Unlock(context.Background(), f.volume); !errors.Is(err, ErrSealingFallbackUsed) {
		t.Fatalf("Unlock() = %v, want ErrSealingFallbackUsed", err)
	}
	for _, p := range []string{"/etc/gatewayd", "/etc/init.d/gatewayd", "/etc/runlevels/default/gatewayd"} {
		if hostFileExists(strategyRootMountPoint + p) {
			t.Errorf("%s exists on a node that is not a gateway", p)
		}
	}
}

// A seal from an earlier boot skips provisioning and records the idempotent
// skip as the retry reason; an open root mapping is not reopened.
func TestStrategyUnlock_PriorSealSkipsProvisioning(t *testing.T) {
	tpm := &strategyTPM{fakeTPM: &fakeTPM{}}
	f := newUnlockFixture(t, tpm)
	f.handler.open = true
	writeHostFile(t, strategyEFIMountPoint+"/"+strategySealPub, []byte("pub"))

	err := f.strategy.Unlock(context.Background(), f.volume)
	if !errors.Is(err, ErrSealingFallbackUsed) {
		t.Fatalf("Unlock() = %v, want ErrSealingFallbackUsed", err)
	}
	if len(f.handler.opened) != 0 {
		t.Errorf("opened = %v, want an open mapping left alone", f.handler.opened)
	}
	marker := readHostFile(t, strategyRootMountPoint+"/var/lib/trusted-platform/.seal-retry-needed")
	if !strings.Contains(marker, "idempotent skip") {
		t.Errorf("seal-retry marker = %q, want the idempotent skip", marker)
	}
	if tpm.resetCalls+tpm.resetClearCalls != 0 {
		t.Error("the TPM was touched on the idempotent path")
	}
}

func TestStrategyUnlock_OpenFailure(t *testing.T) {
	f := newUnlockFixture(t, nil)
	f.handler.openErr = errSeam

	err := f.strategy.Unlock(context.Background(), f.volume)
	requireWrapped(t, err, "luks unlock failed")
	if !errors.Is(err, errSeam) {
		t.Errorf("Unlock() = %v, want the Open error wrapped", err)
	}
}

func TestStrategyUnlock_InvalidKeySize(t *testing.T) {
	f := newUnlockFixture(t, nil)
	writeHostFile(t, strategyInstallerMountPoint+"/luks-key.bin", []byte("short"))

	err := f.strategy.Unlock(context.Background(), f.volume)
	requireMessage(t, err, "invalid LUKS key size: expected 32, got 5")
	if len(f.handler.opened) != 0 {
		t.Error("the root was opened with an invalid key")
	}
}

func TestStrategyUnlock_InstallerOpenFailure(t *testing.T) {
	f := newUnlockFixture(t, nil)
	if err := os.Remove(hostPath(strategyInstallerMountPoint + "/luks-key.bin")); err != nil {
		t.Fatal(err)
	}
	f.luks.fail["setuploop"] = true

	err := f.strategy.Unlock(context.Background(), f.volume)
	requireWrapped(t, err, "failed to open installer")
	requireWrapped(t, errors.Unwrap(err), "failed to setup loop device")
}

// traceForensics records the mount calls and the start of the dump, whose
// first command is dmesg, in one list.
func traceForensics(t *testing.T) *[]string {
	t.Helper()
	calls := useMounts(t, nil, nil)
	run := hostCommand
	swap(t, &hostCommand, func(name string, args ...string) ([]byte, error) {
		if name == "dmesg" {
			*calls = append(*calls, "dump")
		}
		return run(name, args...)
	})
	return calls
}

// The forensic dump goes into the installer container, so on a failing path it
// runs once and before the container is unmounted.
func TestStrategyUnlock_DumpPrecedesInstallerClose(t *testing.T) {
	tests := []struct {
		name  string
		setup func(f *unlockFixture)
	}{
		{"luks open fails", func(f *unlockFixture) { f.handler.openErr = errSeam }},
		{"invalid key size", func(*unlockFixture) {
			writeHostFile(t, strategyInstallerMountPoint+"/luks-key.bin", []byte("short"))
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newUnlockFixture(t, nil)
			calls := traceForensics(t)
			tt.setup(f)

			if err := f.strategy.Unlock(context.Background(), f.volume); err == nil {
				t.Fatal("Unlock() succeeded")
			}

			want := []string{"dump", "umount " + hostPath(strategyInstallerMountPoint)}
			var got []string
			for _, call := range *calls {
				if call == want[0] || call == want[1] {
					got = append(got, call)
				}
			}
			if !slices.Equal(got, want) {
				t.Errorf("dump and unmount ran as %v, want %v", got, want)
			}
		})
	}
}

// A dump that cannot write anything does not keep the container open.
func TestStrategyUnlock_FailingDumpStillClosesInstaller(t *testing.T) {
	f := newUnlockFixture(t, nil)
	f.handler.openErr = errSeam
	writeHostFile(t, strategyInstallerMountPoint+"/firstboot-runs", []byte("a file where the dump needs a directory"))

	if err := f.strategy.Unlock(context.Background(), f.volume); !errors.Is(err, errSeam) {
		t.Fatalf("Unlock() = %v, want the Open error", err)
	}
	if !contains(*f.mounts, "umount "+hostPath(strategyInstallerMountPoint)) {
		t.Errorf("mounts = %v, want the installer unmounted", *f.mounts)
	}
	if len(f.luks.locked) == 0 {
		t.Error("the installer mapping was not locked")
	}
}

func TestStrategyUnlock_EFIMountFailure(t *testing.T) {
	useHostRoot(t)
	useESP(t, "", errSeam)
	s := newStrategy(nil, &fakeHandler{})

	err := s.Unlock(context.Background(), &luks.VolumeConfig{DevicePath: "/dev/sda2", MappingName: "cryptroot"})
	requireWrapped(t, err, "failed to mount EFI partition")
	requireMessage(t, errors.Unwrap(err), "no EFI partition found")
}

func TestStrategyCanUnlock(t *testing.T) {
	tests := []struct {
		name  string
		files []string
		want  bool
	}{
		{"first boot", []string{strategyInstallerContainerFile}, true},
		{"no installer", nil, false},
		{"already sealed", []string{strategyInstallerContainerFile, strategySealPub}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			useHostRoot(t)
			mountEFIDir(t)
			for _, name := range tt.files {
				writeHostFile(t, strategyEFIMountPoint+"/"+name, []byte("x"))
			}
			mounts := useMounts(t, nil, nil)

			if got := newStrategy(nil, nil).CanUnlock(context.Background(), nil); got != tt.want {
				t.Errorf("CanUnlock() = %v, want %v", got, tt.want)
			}
			if len(*mounts) != 0 {
				t.Errorf("mounts = %v, want a mounted ESP left alone", *mounts)
			}
		})
	}
}

// An ESP CanUnlock had to mount itself is unmounted again.
func TestStrategyCanUnlock_MountsAndUnmountsESP(t *testing.T) {
	useHostRoot(t)
	useESP(t, "/dev/sda1", nil)
	mounts := useMounts(t, nil, nil)

	if newStrategy(nil, nil).CanUnlock(context.Background(), nil) {
		t.Error("CanUnlock() = true without an installer")
	}
	efi := hostPath(strategyEFIMountPoint)
	if want := []string{"mount " + efi, "umount " + efi}; strings.Join(*mounts, ",") != strings.Join(want, ",") {
		t.Errorf("mounts = %v, want %v", *mounts, want)
	}
}

func TestStrategyCanUnlock_ESPMountFailure(t *testing.T) {
	useHostRoot(t)
	useESP(t, "", errSeam)

	if newStrategy(nil, nil).CanUnlock(context.Background(), nil) {
		t.Error("CanUnlock() = true when the ESP cannot be mounted")
	}
}

// A first boot that provisions and seals unlocks the root with the sealed key
// in place, kills the install-time passphrase slot, marks the root sealed and
// sets the TRUSTED_PLATFORM variable.
func TestStrategyUnlock_SealsOnFirstProvision(t *testing.T) {
	tpm := newProvisionableTPM(t)
	f := newUnlockFixture(t, tpm)
	f.strategy = newProvisioningStrategy(t, tpm, f.handler)
	swap(t, &firmwareIsAvailable, func() bool { return true })
	trusted := 0
	swap(t, &firmwareSetTrustedPlatform, func() error {
		trusted++
		return errSeam
	})
	var slots []int
	swap(t, &luksKillSlot, func(_ string, _ []byte, slot int) error {
		slots = append(slots, slot)
		return nil
	})

	if err := f.strategy.Unlock(context.Background(), f.volume); err != nil {
		t.Fatalf("Unlock() = %v", err)
	}
	if got := readHostFile(t, strategyEFIMountPoint+"/"+strategySealPub); got != "pub" {
		t.Errorf("seal-platform.pub = %q", got)
	}
	// Seal received the installer's key buffer, which Unlock scrubs on return.
	if string(tpm.sealedKey) != string(make([]byte, len(luksKey()))) {
		t.Errorf("sealed key buffer = %x, want the 32-byte key scrubbed", tpm.sealedKey)
	}
	if got := readHostFile(t, strategyRootMountPoint+"/var/lib/tpm2/.tpm-sealed"); got != "sealed-by-initrd\n" {
		t.Errorf(".tpm-sealed = %q", got)
	}
	if want := []int{luksSlotInstaller, luksSlotRecovery}; len(slots) != 2 || slots[0] != want[0] || slots[1] != want[1] {
		t.Errorf("killed slots %v, want %v", slots, want)
	}
	if trusted != 1 {
		t.Errorf("TRUSTED_PLATFORM set %d times, want 1", trusted)
	}
	if !hostFileExists(strategyEFIMountPoint + "/" + strategyInstallerContainerFile) {
		t.Error("the installer was wiped before the next boot proved the seal")
	}
}

// A seal the TPM refuses leaves the plain-key boot with the seal failure as
// the retry reason.
func TestStrategyUnlock_SealFailure(t *testing.T) {
	tpm := newProvisionableTPM(t)
	tpm.sealErr = errSeam
	f := newUnlockFixture(t, tpm)
	f.strategy = newProvisioningStrategy(t, tpm, f.handler)

	if err := f.strategy.Unlock(context.Background(), f.volume); !errors.Is(err, ErrSealingFallbackUsed) {
		t.Fatalf("Unlock() = %v, want ErrSealingFallbackUsed", err)
	}
	marker := readHostFile(t, strategyRootMountPoint+"/var/lib/trusted-platform/.seal-retry-needed")
	if !strings.Contains(marker, "reason=sealKeyToTPM: failed to seal key") {
		t.Errorf("seal-retry marker = %q, want the seal failure", marker)
	}
	if hostFileExists(strategyEFIMountPoint + "/" + strategySealPub) {
		t.Error("seal-platform.pub written for a refused seal")
	}
}

// Without securityfs, Unlock mounts it to reach the event log. A root
// mapping that is a symlink to a readable LVM physical volume is probed, and
// a recovery-key strategy failure does not stop the boot.
func TestStrategyUnlock_MountsSecurityfs(t *testing.T) {
	f := newUnlockFixture(t, nil)
	if err := os.RemoveAll(hostPath("/sys")); err != nil {
		t.Fatal(err)
	}
	f.mounts = useMounts(t, installerFiles{"tpm0/binary_bios_measurements": []byte("events")}, nil)
	f.commands.fail = []string{"ls -la /dev/dm-*"}
	f.luks.fail["killslot"] = true
	pv := filepath.Join(t.TempDir(), "dm-0")
	if err := os.WriteFile(pv, append([]byte("LABELONE"), make([]byte, 504)...), 0o600); err != nil {
		t.Fatal(err)
	}
	mapping := hostPath(strategyDevMapperDir + "/cryptroot")
	if err := os.Remove(mapping); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(pv, mapping); err != nil {
		t.Fatal(err)
	}

	if err := f.strategy.Unlock(context.Background(), f.volume); !errors.Is(err, ErrSealingFallbackUsed) {
		t.Fatalf("Unlock() = %v, want ErrSealingFallbackUsed", err)
	}
	if !contains(*f.mounts, "mount "+hostPath("/sys/kernel/security")) {
		t.Errorf("mounts = %v, want securityfs mounted", *f.mounts)
	}
	if !f.commands.ran("sh -c ls -la /dev/dm-* 2>/dev/null || echo 'No dm-* devices'") {
		t.Errorf("commands = %v, want the shell fallback listing", f.commands.calls)
	}
	if !hostFileExists(strategyRootMountPoint + "/var/lib/trusted-platform/.seal-retry-needed") {
		t.Error("the root was not populated through the symlinked mapping")
	}
}

// A root mapping whose node is gone cannot be copied to; Unlock still
// returns the fallback so the boot is recorded as degraded.
func TestStrategyUnlock_RootCopyFailure(t *testing.T) {
	f := newUnlockFixture(t, nil)
	mapping := hostPath(strategyDevMapperDir + "/cryptroot")
	if err := os.Remove(mapping); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(t.TempDir(), "gone"), mapping); err != nil {
		t.Fatal(err)
	}

	if err := f.strategy.Unlock(context.Background(), f.volume); !errors.Is(err, ErrSealingFallbackUsed) {
		t.Fatalf("Unlock() = %v, want ErrSealingFallbackUsed", err)
	}
	if hostFileExists(strategyRootMountPoint + "/var/lib/trusted-platform") {
		t.Error("installer state was copied without a root device")
	}
}
