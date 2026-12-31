package firstboot

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	"github.com/jeremyhahn/go-trusted-platform/pkg/installer"
)

// newSealEFIDir returns an EFI mount point with the tpm2 directory sealing
// writes into, holding stale upgrade seals that a successful seal deletes.
func newSealEFIDir(t *testing.T) string {
	t.Helper()
	efi := t.TempDir()
	if err := os.MkdirAll(filepath.Join(efi, "tpm2"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{strategyUpgradePub, strategyUpgradePriv} {
		if err := os.WriteFile(filepath.Join(efi, name), []byte("stale"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return efi
}

func TestFirstbootSealStrategy_SealKeyToTPM_Success(t *testing.T) {
	efi := newSealEFIDir(t)
	tpm := &fakeTPM{cfg: fullTPMConfig()}
	s := NewFirstbootSealStrategy(newFakeExecutor(tpm, &Config{PCRSelection: []uint{0, 7}}), nil, testLogger())

	if err := s.sealKeyToTPM(context.Background(), []byte("key"), efi); err != nil {
		t.Fatalf("sealKeyToTPM: %v", err)
	}

	for name, want := range map[string]string{strategySealPub: "pub", strategySealPriv: "priv"} {
		got, err := os.ReadFile(filepath.Join(efi, name))
		if err != nil || string(got) != want {
			t.Errorf("%s = %q (%v), want %q", name, got, err, want)
		}
	}
	banks, err := os.ReadFile(filepath.Join(efi, strategyPCRBanks))
	if err != nil {
		t.Fatalf("read pcr-banks: %v", err)
	}
	for _, line := range []string{
		"seal-pcrs=0,7", "platform-pcr=23", "platform-pcr-bank=sha256", "golden-pcrs=0,7",
		"keystore-srk-handle=0x81000010", "keystore-platform-policy=false", "ssrk-handle=0x81000011",
	} {
		if !strings.Contains(string(banks), line+"\n") {
			t.Errorf("pcr-banks missing %q:\n%s", line, banks)
		}
	}
	for _, name := range []string{strategyUpgradePub, strategyUpgradePriv} {
		if _, err := os.Stat(filepath.Join(efi, name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s should be deleted after sealing, stat err = %v", name, err)
		}
	}
	attrs := tpm.sealOpts.KeyAttributes
	if attrs.CN != "luks-root" || attrs.TPMPolicy != xkmssdk.TPMPolicyPlatform {
		t.Errorf("sealed object = %q policy=%v, want luks-root bound to the PCR policy", attrs.CN, (attrs.TPMPolicy == xkmssdk.TPMPolicyPlatform))
	}
	if attrs.Parent.TPMPolicy == xkmssdk.TPMPolicyPlatform {
		t.Error("parent policy should follow the configured platform-srk policy (false)")
	}
}

// sealedPCRs returns the seal-pcrs selection the root-key seal recorded in
// the EFI pcr-banks file, failing the test when the seal was not made under
// the platform policy or the file carries no seal-pcrs line. go-quicbaas
// v0.16.2-alpha has no per-seal PCR selection; pcr-banks is where the
// resolved selection is bound for the initrd.
func sealedPCRs(t *testing.T, opts *xkmssdk.SealOptions, efiDir string) []uint {
	t.Helper()
	if opts == nil || opts.KeyAttributes == nil {
		t.Fatal("the root key was not sealed")
	}
	if opts.KeyAttributes.TPMPolicy != xkmssdk.TPMPolicyPlatform {
		t.Errorf("seal TPMPolicy = %q, want the platform policy", opts.KeyAttributes.TPMPolicy)
	}
	data, err := os.ReadFile(filepath.Join(efiDir, strategyPCRBanks))
	if err != nil {
		t.Fatalf("read pcr-banks: %v", err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		v, ok := strings.CutPrefix(strings.TrimSpace(line), "seal-pcrs=")
		if !ok {
			continue
		}
		var pcrs []uint
		for _, f := range strings.Split(v, ",") {
			n, err := strconv.ParseUint(strings.TrimSpace(f), 10, 32)
			if err != nil {
				t.Fatalf("pcr-banks seal-pcrs %q: %v", v, err)
			}
			pcrs = append(pcrs, uint(n))
		}
		return pcrs
	}
	t.Fatal("pcr-banks carries no seal-pcrs line: the seal-pcrs selection is not bound")
	return nil
}

// The root-key seal binds the resolved seal-pcrs selection (Codex P1, #1897):
// the installer's seal-pcrs first, else the firstboot Config.PCRSelection.
func TestFirstbootSealStrategy_SealKeyToTPM_BindsSealPCRs(t *testing.T) {
	t.Run("installer seal-pcrs", func(t *testing.T) {
		useHostRoot(t)
		writeHostFile(t, strategyInstallerMountPoint+"/etc/trusted-platform/config.yaml",
			[]byte("disk:\n  encryption:\n    tpm:\n      seal-pcrs: [7, 11]\n"))
		tpm := &fakeTPM{cfg: fullTPMConfig()}
		s := NewFirstbootSealStrategy(newFakeExecutor(tpm, &Config{PCRSelection: []uint{0, 7}}), nil, testLogger())
		efi := newSealEFIDir(t)
		if err := s.sealKeyToTPM(context.Background(), []byte("key"), efi); err != nil {
			t.Fatalf("sealKeyToTPM: %v", err)
		}
		if got := fmt.Sprint(sealedPCRs(t, tpm.sealOpts, efi)); got != "[7 11]" {
			t.Errorf("sealed to PCRs %s, want [7 11]", got)
		}
	})
	t.Run("firstboot config fallback", func(t *testing.T) {
		useHostRoot(t)
		tpm := &fakeTPM{cfg: fullTPMConfig()}
		s := NewFirstbootSealStrategy(newFakeExecutor(tpm, &Config{PCRSelection: []uint{0, 7}}), nil, testLogger())
		efi := newSealEFIDir(t)
		if err := s.sealKeyToTPM(context.Background(), []byte("key"), efi); err != nil {
			t.Fatalf("sealKeyToTPM: %v", err)
		}
		if got := fmt.Sprint(sealedPCRs(t, tpm.sealOpts, efi)); got != "[0 7]" {
			t.Errorf("sealed to PCRs %s, want [0 7]", got)
		}
	})
}

func TestFirstbootSealStrategy_SealKeyToTPM_Errors(t *testing.T) {
	withPCRs := &Config{PCRSelection: []uint{7}}
	tests := []struct {
		name     string
		tpm      *fakeTPM
		cfg      *Config
		noTPMDir bool
		wantIs   error
		wantMsg  string
	}{
		{name: "no tpm", cfg: withPCRs, wantIs: ErrTPMNotAvailable},
		{name: "parent unavailable", tpm: &fakeTPM{cfg: fullTPMConfig(), keyAttrsErr: errFakeTPM}, cfg: withPCRs, wantIs: errFakeTPM, wantMsg: "seal parent key not available at 0x81000010"},
		{name: "no pcr selection", tpm: &fakeTPM{cfg: fullTPMConfig()}, cfg: &Config{}, wantMsg: "seal-pcrs not configured"},
		{name: "seal fails", tpm: &fakeTPM{cfg: fullTPMConfig(), sealErr: errFakeTPM}, cfg: withPCRs, wantIs: errFakeTPM, wantMsg: "failed to seal key"},
		{name: "efi not writable", tpm: &fakeTPM{cfg: fullTPMConfig()}, cfg: withPCRs, noTPMDir: true, wantMsg: "failed to write seal-platform.pub"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			efi := newSealEFIDir(t)
			if tt.noTPMDir {
				efi = filepath.Join(t.TempDir(), "missing")
			}
			s := NewFirstbootSealStrategy(newFakeExecutor(tt.tpm, tt.cfg), nil, testLogger())
			err := s.sealKeyToTPM(context.Background(), []byte("key"), efi)
			if err == nil {
				t.Fatal("expected an error")
			}
			if tt.wantIs != nil && !errors.Is(err, tt.wantIs) {
				t.Errorf("err = %v, want errors.Is %v", err, tt.wantIs)
			}
			if tt.wantMsg != "" && !strings.Contains(err.Error(), tt.wantMsg) {
				t.Errorf("err = %q, want it to contain %q", err, tt.wantMsg)
			}
			if !tt.noTPMDir {
				if _, statErr := os.Stat(filepath.Join(efi, strategySealPub)); !errors.Is(statErr, os.ErrNotExist) {
					t.Error("no seal blob may be written when sealing fails")
				}
			}
		})
	}
}

func TestFirstbootSealStrategy_EnsurePlatformSRK_Errors(t *testing.T) {
	s := NewFirstbootSealStrategy(newFakeExecutor(nil, DefaultConfig()), nil, testLogger())
	if err := s.ensurePlatformSRK(); !errors.Is(err, ErrTPMNotAvailable) {
		t.Errorf("no tpm: err = %v, want ErrTPMNotAvailable", err)
	}

	for _, cfg := range []*xkmssdk.TPMConfig{nil, {}} {
		s = NewFirstbootSealStrategy(newFakeExecutor(&fakeTPM{cfg: cfg}, DefaultConfig()), nil, testLogger())
		var msgErr *MessageError
		if err := s.ensurePlatformSRK(); !errors.As(err, &msgErr) {
			t.Errorf("config %v: err = %v, want a MessageError for the missing platform-srk", cfg, err)
		}
	}
}

func TestFirstbootSealStrategy_EvictStaleHandles(t *testing.T) {
	for _, resetErr := range []error{nil, errFakeTPM} {
		tpm := &fakeTPM{resetErr: resetErr}
		s := NewFirstbootSealStrategy(newFakeExecutor(tpm, DefaultConfig()), nil, testLogger())
		s.evictStaleHandles()
		if tpm.resetCalls != 1 || tpm.resetClearCalls != 0 {
			t.Errorf("resetErr=%v: FactoryReset=%d FactoryResetWithClear=%d, want 1 and 0 (never TPM2_Clear)",
				resetErr, tpm.resetCalls, tpm.resetClearCalls)
		}
	}
}

func TestFirstbootSealStrategy_ClearTPM_NonAuthFailureDoesNotEscalate(t *testing.T) {
	// A failure that is not an auth error never escalates to a PPI
	// ForceClear; the fake panics if ForceClear is called.
	tpm := &fakeTPM{resetErr: errFakeTPM}
	s := NewFirstbootSealStrategy(newFakeExecutor(tpm, DefaultConfig()), nil, testLogger())
	s.clearTPM()
	if tpm.resetClearCalls != 1 {
		t.Errorf("FactoryResetWithClear calls = %d, want 1", tpm.resetClearCalls)
	}
}

func TestIsTPMAuthError(t *testing.T) {
	tests := []struct {
		err  error
		want bool
	}{
		{nil, false},
		{errors.New("TPM_RC_BAD_AUTH: session 1"), true},
		{errors.New("wrapped: TPM_RC_AUTH_FAIL"), true},
		{errors.New("TPM_RC_LOCKOUT"), true},
		{errors.New("TPM_RC_HANDLE"), false},
	}
	for _, tt := range tests {
		if got := isTPMAuthError(tt.err); got != tt.want {
			t.Errorf("isTPMAuthError(%v) = %v, want %v", tt.err, got, tt.want)
		}
	}
}

func TestFormatPCRListAndClearString(t *testing.T) {
	s := NewFirstbootSealStrategy(newFakeExecutor(nil, DefaultConfig()), nil, testLogger())
	for _, tt := range []struct {
		pcrs []uint
		want string
	}{{nil, ""}, {[]uint{7}, "7"}, {[]uint{0, 7, 14}, "0,7,14"}} {
		if got := s.formatPCRList(tt.pcrs); got != tt.want {
			t.Errorf("formatPCRList(%v) = %q, want %q", tt.pcrs, got, tt.want)
		}
	}

	secret := "recovery-passphrase"
	clearString(&secret)
	if secret != "" {
		t.Errorf("clearString left %q", secret)
	}
	empty := ""
	clearString(&empty)
	clearString(nil)
}

func TestFirstbootSealStrategy_InstallerConfigDefaults(t *testing.T) {
	// Without an installer config the opt-in destructive behaviours stay off
	// and the recovery key is escrowed, never destroyed.
	s := NewFirstbootSealStrategy(newFakeExecutor(nil, DefaultConfig()), nil, testLogger())
	if s.shouldFactoryResetWithClear() {
		t.Error("factory reset with clear must default to off")
	}
	if s.shouldForceClearViaPPI() {
		t.Error("PPI force clear must default to off")
	}
	if got := s.recoveryKeyStrategy(); got != installer.RecoveryKeyStrategyEscrow {
		t.Errorf("recoveryKeyStrategy() = %q, want escrow", got)
	}
	strategy, err := s.applyRecoveryKeyStrategy("/dev/null", "")
	if err != nil || strategy != installer.RecoveryKeyStrategyEscrow {
		t.Errorf("empty recovery key: got (%q, %v), want (escrow, nil) as a no-op", strategy, err)
	}
}
