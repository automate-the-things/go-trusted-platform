package initrd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/google/go-tpm/tpm2/transport"
	xkms "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	xkmsluks "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/luks"
	"github.com/stretchr/testify/mock"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/luks"
)

// fakeTokenUnsealer stands in for the go-xkms TPM sealer: it returns a
// fixed passphrase for any systemd-tpm2 token, or a fixed error.
type fakeTokenUnsealer struct {
	passphrase []byte
	err        error
	calls      int
	lastToken  *luks.Token
}

func (f *fakeTokenUnsealer) Unseal(_ context.Context, token *luks.Token) ([]byte, error) {
	f.calls++
	cp := *token
	f.lastToken = &cp
	if f.err != nil {
		return nil, f.err
	}
	return append([]byte(nil), f.passphrase...), nil
}

// espPlatform is a test platform whose ESP is mounted and holds no seal.
func espPlatform(t *testing.T) *Platform {
	t.Helper()
	platform := createTestPlatform()
	platform.Config.BootDevice = t.TempDir()
	if err := os.Mkdir(filepath.Join(platform.Config.BootDevice, "EFI"), 0o700); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	return platform
}

// tpmTokenPlatform gives a test platform a mounted ESP and a token area
// holding tokens.
func tpmTokenPlatform(t *testing.T, tokens map[int]*luks.Token) (*Platform, *MockLUKSHandler) {
	t.Helper()
	platform := espPlatform(t)
	m := platform.LUKS.(*MockLUKSHandler)
	tl := newFIDO2TokenLUKS(m)
	for id, tok := range tokens {
		tl.tokens[id] = tok
	}
	platform.LUKS = tl
	return platform, m
}

func tpmTokenVolume() *luks.VolumeConfig {
	return &luks.VolumeConfig{DevicePath: "/dev/sda2", MappingName: "cryptroot"}
}

func TestTPMTokenStrategy_UnsealsTheTokenSlot(t *testing.T) {
	platform, m := tpmTokenPlatform(t, map[int]*luks.Token{
		0: {Type: "fido2-manual", Keyslots: []string{"1"}, FIDO2Credential: "x"},
		2: {Type: "systemd-tpm2", Keyslots: []string{"4"}, TPM2Blob: "c2VhbGVk", TPM2PCRs: []int{7}, TPM2PCRBank: "sha256"},
	})
	m.On("Open", mock.Anything, "/dev/sda2", "cryptroot", []byte("sealed-pass"),
		mock.MatchedBy(func(o *luks.OpenOptions) bool { return o != nil && o.KeySlot != nil && *o.KeySlot == 4 })).Return(nil)

	s := NewTPMTokenStrategy(platform, logging.DefaultLogger())
	fake := &fakeTokenUnsealer{passphrase: []byte("sealed-pass")}
	s.unsealer = fake

	if s.Name() != StrategyNameTPMToken {
		t.Errorf("Name() = %q, want %q", s.Name(), StrategyNameTPMToken)
	}
	if !s.CanUnlock(context.Background(), tpmTokenVolume()) {
		t.Fatal("CanUnlock = false with a systemd-tpm2 token in the header")
	}
	if err := s.Unlock(context.Background(), tpmTokenVolume()); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	if fake.calls != 1 || fake.lastToken.TPM2Blob != "c2VhbGVk" {
		t.Errorf("unsealer calls = %d, token = %+v; want one call with the systemd-tpm2 token", fake.calls, fake.lastToken)
	}
	m.AssertExpectations(t)
}

// blobTokenUnsealer returns the passphrase recorded for a token's blob, and an
// error for any other blob.
type blobTokenUnsealer map[string]string

func (b blobTokenUnsealer) Unseal(_ context.Context, token *luks.Token) ([]byte, error) {
	pass, ok := b[token.TPM2Blob]
	if !ok {
		return nil, errors.New("pcr policy mismatch")
	}
	return []byte(pass), nil
}

// A stale token must not hide a later token on the same keyslot.
func TestTPMTokenStrategy_TriesEveryTokenOfAKeyslot(t *testing.T) {
	tests := []struct {
		name     string
		unsealer blobTokenUnsealer
	}{
		{"stale token does not unseal", blobTokenUnsealer{"Y3VycmVudA==": "current-pass"}},
		{"stale passphrase does not open", blobTokenUnsealer{"c3RhbGU=": "stale-pass", "Y3VycmVudA==": "current-pass"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			platform, m := tpmTokenPlatform(t, map[int]*luks.Token{
				1: {Type: tpmTokenType, Keyslots: []string{"4", "4"}, TPM2Blob: "c3RhbGU="},
				2: {Type: tpmTokenType, Keyslots: []string{"4"}, TPM2Blob: "Y3VycmVudA=="},
			})
			slot4 := mock.MatchedBy(func(o *luks.OpenOptions) bool { return o != nil && o.KeySlot != nil && *o.KeySlot == 4 })
			m.On("Open", mock.Anything, "/dev/sda2", "cryptroot", []byte("stale-pass"), slot4).
				Return(errors.New("no key available with this passphrase")).Maybe()
			m.On("Open", mock.Anything, "/dev/sda2", "cryptroot", []byte("current-pass"), slot4).Return(nil).Once()

			s := NewTPMTokenStrategy(platform, logging.DefaultLogger())
			s.unsealer = tt.unsealer
			s.extendPCR = nil
			if got := len(s.tokenSlots(context.Background(), tpmTokenVolume())); got != 2 {
				t.Errorf("tokenSlots listed %d entries, want one for each token", got)
			}
			if err := s.Unlock(context.Background(), tpmTokenVolume()); err != nil {
				t.Fatalf("Unlock: %v", err)
			}
			m.AssertExpectations(t)
		})
	}
}

// The unsealer is a seam for this package's tests, not public API.
func TestTPMTokenStrategy_UnsealerIsNotPublic(t *testing.T) {
	typ := reflect.TypeOf(&TPMTokenStrategy{})
	if _, ok := typ.MethodByName("SetUnsealer"); ok {
		t.Error("TPMTokenStrategy exports SetUnsealer")
	}
	field, ok := typ.Elem().FieldByName("unsealer")
	if !ok {
		t.Fatal("TPMTokenStrategy has no unsealer field")
	}
	if got := field.Type.Name(); got != "tokenUnsealer" {
		t.Errorf("unsealer type = %s, want the unexported tokenUnsealer", got)
	}
}

// failingTokenListLUKS is a token area whose header cannot be read.
type failingTokenListLUKS struct{ *fido2TokenLUKS }

func (failingTokenListLUKS) TokenList(context.Context, string) (map[int]*luks.Token, error) {
	return nil, errors.New("header unreadable")
}

// Every state without a usable token declines the volume, and an Unlock
// called anyway returns an error and opens nothing: the mock LUKS handler
// has no Open expectation, so an Open would panic.
func TestTPMTokenStrategy_RefusesWithoutAUsableToken(t *testing.T) {
	usable := map[int]*luks.Token{0: {Type: tpmTokenType, Keyslots: []string{"4"}, TPM2Blob: "c2VhbGVk"}}
	tests := []struct {
		name  string
		setup func() *TPMTokenStrategy
		want  error
	}{
		{"no unsealer", func() *TPMTokenStrategy {
			p, _ := tpmTokenPlatform(t, usable)
			s := NewTPMTokenStrategy(p, logging.DefaultLogger())
			s.unsealer = nil
			return s
		}, ErrTPMTokenUnsealerUnavailable},
		{"handler without tokens", func() *TPMTokenStrategy {
			return NewTPMTokenStrategy(espPlatform(t), logging.DefaultLogger())
		}, nil},
		{"unreadable header", func() *TPMTokenStrategy {
			p, _ := tpmTokenPlatform(t, usable)
			p.LUKS = failingTokenListLUKS{p.LUKS.(*fido2TokenLUKS)}
			return NewTPMTokenStrategy(p, logging.DefaultLogger())
		}, nil},
		{"token without a blob", func() *TPMTokenStrategy {
			p, _ := tpmTokenPlatform(t, map[int]*luks.Token{0: {Type: tpmTokenType, Keyslots: []string{"4"}}})
			return NewTPMTokenStrategy(p, logging.DefaultLogger())
		}, nil},
		{"token naming no valid keyslot", func() *TPMTokenStrategy {
			p, _ := tpmTokenPlatform(t, map[int]*luks.Token{
				0: {Type: tpmTokenType, Keyslots: []string{"x", "-1"}, TPM2Blob: "c2VhbGVk"},
			})
			return NewTPMTokenStrategy(p, logging.DefaultLogger())
		}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := tt.setup()
			s.sealPending = func() bool { return false }
			s.upgradeSealsPending = func() bool { return false }
			s.extendPCR = nil
			fake := &fakeTokenUnsealer{passphrase: []byte("sealed-pass")}
			if s.unsealer != nil {
				s.unsealer = fake
			}
			if s.CanUnlock(context.Background(), tpmTokenVolume()) {
				t.Error("CanUnlock = true, want false")
			}
			err := s.Unlock(context.Background(), tpmTokenVolume())
			if err == nil {
				t.Fatal("Unlock = nil, want an error")
			}
			if tt.want != nil && !errors.Is(err, tt.want) {
				t.Errorf("Unlock error = %v, want %v", err, tt.want)
			}
			if fake.calls != 0 {
				t.Errorf("unsealer calls = %d, want 0", fake.calls)
			}
		})
	}
}

func TestTPMTokenStrategy_InstallIsRefused(t *testing.T) {
	platform, _ := tpmTokenPlatform(t, nil)
	s := NewTPMTokenStrategy(platform, logging.DefaultLogger())
	if err := s.Install(context.Background(), tpmTokenVolume(), []byte("key")); err == nil {
		t.Fatal("Install = nil, want a refusal: enrolment writes the token")
	}
}

// tokenRecordingTPM counts the commands sent over the platform transport.
type tokenRecordingTPM struct{ sends int }

func (r *tokenRecordingTPM) Send(input []byte) ([]byte, error) {
	r.sends++
	return input, nil
}

// tokenPlatformTPM is the platform's TPM module; only Transport is used.
type tokenPlatformTPM struct {
	xkms.TrustedPlatformModule
	tpm transport.TPM
}

func (m tokenPlatformTPM) Transport() transport.TPM { return m.tpm }

func TestNewTPMTokenStrategy_UnsealsOverThePlatformTPM(t *testing.T) {
	rec := &tokenRecordingTPM{}
	platform := &Platform{TPM: tokenPlatformTPM{tpm: rec}}

	s := NewTPMTokenStrategy(platform, logging.DefaultLogger())
	if s.unsealer == nil {
		t.Fatal("unsealer = nil, want the sealer over the platform TPM")
	}
	tpm, err := platformTPMOpener(platform).Open(context.Background())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := tpm.Send([]byte{1}); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if err := tpm.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := tpm.Send([]byte{2}); err != nil {
		t.Fatalf("Send after Close: %v", err)
	}
	if rec.sends != 2 {
		t.Fatalf("platform transport saw %d commands, want 2", rec.sends)
	}
}

func TestNewTPMTokenStrategy_NoPlatformTransportIsNoTransport(t *testing.T) {
	_, err := platformTPMOpener(&Platform{TPM: tokenPlatformTPM{}}).Open(context.Background())
	if !errors.Is(err, xkmsluks.ErrTPMNoTransport) {
		t.Fatalf("Open error = %v, want ErrTPMNoTransport", err)
	}
}

func TestTPMTokenStrategy_CannotUnlockWithoutAToken(t *testing.T) {
	platform, _ := tpmTokenPlatform(t, map[int]*luks.Token{
		0: {Type: "fido2-manual", Keyslots: []string{"1"}, FIDO2Credential: "x"},
	})
	s := NewTPMTokenStrategy(platform, logging.DefaultLogger())
	s.unsealer = &fakeTokenUnsealer{passphrase: []byte("p")}
	if s.CanUnlock(context.Background(), tpmTokenVolume()) {
		t.Error("CanUnlock = true without a systemd-tpm2 token")
	}

	// A handler that cannot list tokens cannot unlock either.
	plain := espPlatform(t)
	s = NewTPMTokenStrategy(plain, logging.DefaultLogger())
	s.unsealer = &fakeTokenUnsealer{passphrase: []byte("p")}
	if s.CanUnlock(context.Background(), tpmTokenVolume()) {
		t.Error("CanUnlock = true on a handler without a token area")
	}
}

func TestTPMTokenStrategy_UnsealFailureFallsThrough(t *testing.T) {
	platform, _ := tpmTokenPlatform(t, map[int]*luks.Token{
		1: {Type: "systemd-tpm2", Keyslots: []string{"3"}, TPM2Blob: "YQ=="},
	})
	errUnseal := errors.New("pcr policy mismatch")
	s := NewTPMTokenStrategy(platform, logging.DefaultLogger())
	s.unsealer = &fakeTokenUnsealer{err: errUnseal}

	if err := s.Unlock(context.Background(), tpmTokenVolume()); err == nil {
		t.Fatal("Unlock succeeded although the unseal failed")
	}

	next := &fallbackStrategy{}
	chain := NewStrategyChain(logging.DefaultLogger())
	chain.SetMarkerPath(t.TempDir() + "/unlock-strategy")
	chain.Add(s)
	chain.Add(next)
	if err := chain.Execute(context.Background(), tpmTokenVolume()); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if !next.unlocked {
		t.Error("the chain did not move on to the next strategy after the failed unseal")
	}
}

// fallbackStrategy always unlocks, after every other strategy.
type fallbackStrategy struct{ unlocked bool }

func (f *fallbackStrategy) Name() string                                       { return "Fallback" }
func (f *fallbackStrategy) Priority() int                                      { return 1000 }
func (f *fallbackStrategy) CanUnlock(context.Context, *luks.VolumeConfig) bool { return true }
func (f *fallbackStrategy) Unlock(context.Context, *luks.VolumeConfig) error {
	f.unlocked = true
	return nil
}
func (f *fallbackStrategy) Install(context.Context, *luks.VolumeConfig, []byte) error { return nil }

// tpmPCRStandIn answers to the TPM-PCR name, the only strategy whose win
// confirms the firstboot seal.
type tpmPCRStandIn struct{ fallbackStrategy }

func (f *tpmPCRStandIn) Name() string  { return StrategyNameTPMPCR }
func (f *tpmPCRStandIn) Priority() int { return 1 }

// Codex P1 (#1894): TPM enrolment before the reboot that confirms the
// firstboot seal must not let the token win that boot, or installer.luks
// (the plain key behind a documented password) is never wiped.
func TestTPMTokenStrategy_StandsAsideWhileFirstbootSealPending(t *testing.T) {
	platform, _ := tpmTokenPlatform(t, map[int]*luks.Token{
		2: {Type: "systemd-tpm2", Keyslots: []string{"4"}, TPM2Blob: "c2VhbGVk"},
	})
	s := NewTPMTokenStrategy(platform, logging.DefaultLogger())
	fake := &fakeTokenUnsealer{passphrase: []byte("sealed-pass")}
	s.unsealer = fake
	s.sealPending = func() bool { return true }

	if s.CanUnlock(context.Background(), tpmTokenVolume()) {
		t.Fatal("CanUnlock = true while the firstboot seal is unconfirmed")
	}

	pcr := &tpmPCRStandIn{}
	marker := t.TempDir() + "/unlock-strategy"
	chain := NewStrategyChain(logging.DefaultLogger())
	chain.SetMarkerPath(marker)
	chain.Add(s)
	chain.Add(pcr)
	if err := chain.Execute(context.Background(), tpmTokenVolume()); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if !pcr.unlocked || fake.calls != 0 {
		t.Fatalf("TPM-PCR unlocked = %v, token unseals = %d; want TPM-PCR to win and no token unseal", pcr.unlocked, fake.calls)
	}
	got, err := os.ReadFile(marker)
	if err != nil || strings.TrimSpace(string(got)) != StrategyNameTPMPCR {
		t.Fatalf("marker = %q (%v), want %q so the seal confirmation runs", got, err, StrategyNameTPMPCR)
	}

	// Once the seal is confirmed the token is used again.
	s.sealPending = func() bool { return false }
	if !s.CanUnlock(context.Background(), tpmTokenVolume()) {
		t.Fatal("CanUnlock = false after the seal is confirmed")
	}
}

// The upgrade seals on the ESP are deleted only by a TPM-PCR unlock, so the
// token stands aside while they exist and TPM-PCR's cleanup runs (#1692).
func TestTPMTokenStrategy_StandsAsideWhileUpgradeSealsPresent(t *testing.T) {
	platform, _ := tpmTokenPlatform(t, map[int]*luks.Token{
		2: {Type: "systemd-tpm2", Keyslots: []string{"4"}, TPM2Blob: "c2VhbGVk"},
	})
	s := NewTPMTokenStrategy(platform, logging.DefaultLogger())
	fake := &fakeTokenUnsealer{passphrase: []byte("sealed-pass")}
	s.unsealer = fake
	s.sealPending = func() bool { return false }
	s.upgradeSealsPending = func() bool { return true }

	if s.CanUnlock(context.Background(), tpmTokenVolume()) {
		t.Fatal("CanUnlock = true while upgrade seals are on the ESP")
	}

	pcr := &tpmPCRStandIn{}
	marker := t.TempDir() + "/unlock-strategy"
	chain := NewStrategyChain(logging.DefaultLogger())
	chain.SetMarkerPath(marker)
	chain.Add(s)
	chain.Add(pcr)
	if err := chain.Execute(context.Background(), tpmTokenVolume()); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if !pcr.unlocked || fake.calls != 0 {
		t.Fatalf("TPM-PCR unlocked = %v, token unseals = %d; want TPM-PCR to win and no token unseal", pcr.unlocked, fake.calls)
	}
	got, err := os.ReadFile(marker)
	if err != nil || strings.TrimSpace(string(got)) != StrategyNameTPMPCR {
		t.Fatalf("marker = %q (%v), want %q", got, err, StrategyNameTPMPCR)
	}

	// Once TPM-PCR has removed the upgrade seals the token is used again.
	s.upgradeSealsPending = func() bool { return false }
	if !s.CanUnlock(context.Background(), tpmTokenVolume()) {
		t.Fatal("CanUnlock = false after the upgrade seals are gone")
	}
}

// With the production checks the token strategy unlocks only when a mounted
// ESP shows that no seal is pending. An unmounted ESP reads as one without
// seals, so it leaves the unlock to TPM-PCR.
func TestTPMTokenStrategy_StandsAsideUnlessTheESPShowsNoSeal(t *testing.T) {
	tests := []struct {
		name string
		esp  func(t *testing.T, root string)
		want bool
	}{
		{"mounted without seals", func(*testing.T, string) {}, true},
		{"not mounted", func(t *testing.T, root string) {
			if err := os.Remove(filepath.Join(root, "EFI")); err != nil {
				t.Fatalf("Remove: %v", err)
			}
		}, false},
		{"installer container", func(t *testing.T, root string) {
			writeESPFile(t, root, "tpm2/installer.luks")
		}, false},
		{"upgrade seal", func(t *testing.T, root string) {
			writeESPFile(t, root, pcrUpgradePublicFile)
		}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			platform, m := tpmTokenPlatform(t, map[int]*luks.Token{
				2: {Type: tpmTokenType, Keyslots: []string{"4"}, TPM2Blob: "c2VhbGVk"},
			})
			m.On("Open", mock.Anything, "/dev/sda2", "cryptroot", mock.Anything, mock.Anything).Return(nil).Maybe()
			tt.esp(t, platform.Config.BootDevice)
			s := NewTPMTokenStrategy(platform, logging.DefaultLogger())
			fake := &fakeTokenUnsealer{passphrase: []byte("sealed-pass")}
			s.unsealer = fake

			pcr := &tpmPCRStandIn{}
			chain := NewStrategyChain(logging.DefaultLogger())
			chain.SetMarkerPath(filepath.Join(t.TempDir(), "unlock-strategy"))
			chain.Add(s)
			chain.Add(pcr)
			if err := chain.Execute(context.Background(), tpmTokenVolume()); err != nil {
				t.Fatalf("Execute: %v", err)
			}
			if got := fake.calls == 1; got != tt.want || pcr.unlocked == tt.want {
				t.Fatalf("token unseals = %d, TPM-PCR unlocked = %v; want the token to unlock: %v", fake.calls, pcr.unlocked, tt.want)
			}
		})
	}
}

// writeESPFile creates the file name under the ESP mounted at root.
func writeESPFile(t *testing.T, root, name string) {
	t.Helper()
	p := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(p, []byte("seal"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
}

func TestUpgradeSealsUnder(t *testing.T) {
	root := t.TempDir()
	if upgradeSealsUnder(root) {
		t.Fatal("upgradeSealsUnder = true on an empty ESP")
	}
	writeESPFile(t, root, pcrUpgradePublicFile)
	if !upgradeSealsUnder(root) {
		t.Fatal("upgradeSealsUnder = false with the upgrade .pub present")
	}

	privRoot := t.TempDir()
	writeESPFile(t, privRoot, pcrUpgradePrivateFile)
	if !upgradeSealsUnder(privRoot) {
		t.Fatal("upgradeSealsUnder = false with the upgrade .priv present")
	}
}

// A seal file whose state cannot be read counts as present, so the token
// strategy stands aside rather than skip TPM-PCR's cleanup.
func TestUpgradeSealsUnder_UnreadableCountsAsPresent(t *testing.T) {
	root := t.TempDir()
	// A symlink loop makes Stat fail with an error other than "not exist",
	// for root too.
	loop := filepath.Join(root, "tpm2")
	if err := os.Symlink(loop, loop); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if !upgradeSealsUnder(root) {
		t.Fatal("upgradeSealsUnder = false although the seal directory is unreadable")
	}
}

// pcrGatedUnsealer unseals only once the platform PCR carries the golden
// measurement, as a token sealed against the runtime PCR 23 does.
type pcrGatedUnsealer struct {
	tpm  *cov964bTPM
	pass []byte
}

func (u *pcrGatedUnsealer) Unseal(context.Context, *luks.Token) ([]byte, error) {
	if !u.tpm.extended {
		return nil, errors.New("TPM_RC_POLICY_FAIL: platform PCR not extended")
	}
	return append([]byte(nil), u.pass...), nil
}

// Codex P1 (#1894): on a cold boot the platform PCR is not yet extended
// when the token strategy runs ahead of TPM-PCR; it must extend it before
// unsealing a token bound to it.
func TestTPMTokenStrategy_ColdBootExtendsPlatformPCRBeforeUnseal(t *testing.T) {
	platform, m := tpmTokenPlatform(t, map[int]*luks.Token{
		2: {Type: "systemd-tpm2", Keyslots: []string{"4"}, TPM2Blob: "c2VhbGVk", TPM2PCRs: []int{7, 23}},
	})
	tpm := &cov964bTPM{}
	platform.TPM = tpm
	m.On("Open", mock.Anything, "/dev/sda2", "cryptroot", []byte("sealed-pass"),
		mock.MatchedBy(func(o *luks.OpenOptions) bool { return o != nil && o.KeySlot != nil && *o.KeySlot == 4 })).Return(nil)

	s := NewTPMTokenStrategy(platform, logging.DefaultLogger())
	s.unsealer = &pcrGatedUnsealer{tpm: tpm, pass: []byte("sealed-pass")}
	s.sealPending = func() bool { return false }

	if err := s.Unlock(context.Background(), tpmTokenVolume()); err != nil {
		t.Fatalf("Unlock on a cold boot: %v", err)
	}
	if tpm.policyCalls != 1 {
		t.Errorf("CreatePlatformPolicy calls = %d, want 1", tpm.policyCalls)
	}
	// Already extended: no second extension.
	if err := s.Unlock(context.Background(), tpmTokenVolume()); err != nil {
		t.Fatalf("second Unlock: %v", err)
	}
	if tpm.policyCalls != 1 {
		t.Errorf("CreatePlatformPolicy calls = %d after a warm unlock, want 1", tpm.policyCalls)
	}
	m.AssertExpectations(t)
}
