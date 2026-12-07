package firstboot

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/luks"
)

// captureSealConsole points the seal workflow's console at a buffer for the
// test's lifetime.
func captureSealConsole(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := sealConsole
	sealConsole = &buf
	t.Cleanup(func() { sealConsole = prev })
	return &buf
}

// #2720: a return before STEP 4 must say why on the console, or the serial
// log ends at the step banner and a failed first boot leaves no reason.
func TestStrategyUnlock_EarlyReturnReportsOnConsole(t *testing.T) {
	t.Run("installer open", func(t *testing.T) {
		console := captureSealConsole(t)
		f := newUnlockFixture(t, nil)
		if err := os.Remove(hostPath(strategyInstallerMountPoint + "/luks-key.bin")); err != nil {
			t.Fatal(err)
		}
		f.luks.fail["setuploop"] = true

		err := f.strategy.Unlock(context.Background(), f.volume)
		requireWrapped(t, err, "failed to open installer")
		if !strings.Contains(console.String(), "[FIRSTBOOT-SEAL] ERROR: "+err.Error()) {
			t.Errorf("console = %q, want the error %q", console.String(), err.Error())
		}
	})

	t.Run("efi mount", func(t *testing.T) {
		console := captureSealConsole(t)
		useHostRoot(t)
		useESP(t, "", errSeam)
		s := newStrategy(nil, &fakeHandler{})

		err := s.Unlock(context.Background(), &luks.VolumeConfig{DevicePath: "/dev/sda2", MappingName: "cryptroot"})
		requireWrapped(t, err, "failed to mount EFI partition")
		if !strings.Contains(console.String(), "[FIRSTBOOT-SEAL] ERROR: failed to mount EFI partition") {
			t.Errorf("console = %q, want the EFI mount error", console.String())
		}
	})
}

func TestSealStepFailed_ReturnsTheErrorItPrints(t *testing.T) {
	console := captureSealConsole(t)
	want := &MessageError{Msg: "invalid LUKS key size: expected 32, got 7"}

	if got := sealStepFailed(want); got != want {
		t.Fatalf("sealStepFailed returned %v, want the same error", got)
	}
	if !strings.Contains(console.String(), "[FIRSTBOOT-SEAL] ERROR: invalid LUKS key size: expected 32, got 7\n") {
		t.Errorf("console = %q", console.String())
	}
}
