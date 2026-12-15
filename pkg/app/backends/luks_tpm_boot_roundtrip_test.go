package backends

import (
	"context"
	"crypto/fips140"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-tpm-tools/simulator"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	luks2 "github.com/jeremyhahn/go-luks2/pkg/luks2"
	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/daemon"
	"github.com/jeremyhahn/go-trusted-platform/pkg/initrd"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/luks"
)

// roundTripSRKHandle is the persistent storage SRK the SDK sealer seals under
// by default (TCG PC Client 0x81000001).
const roundTripSRKHandle = 0x81000001

// newRoundTripSimulator starts the TPM simulator, persists an ECC storage
// SRK at roundTripSRKHandle and returns the simulator transport.
func newRoundTripSimulator(t *testing.T) transport.TPM {
	t.Helper()
	sim, err := simulator.GetWithFixedSeedInsecure(1234567890)
	if err != nil {
		t.Fatalf("simulator: %v", err)
	}
	t.Cleanup(func() { _ = sim.Close() })
	tpm := transport.FromReadWriter(sim)

	srk, err := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHOwner,
		InPublic:      tpm2.New2B(tpm2.ECCSRKTemplate),
	}.Execute(tpm)
	if err != nil {
		t.Fatalf("create SRK: %v", err)
	}
	if _, err := (tpm2.EvictControl{
		Auth:             tpm2.TPMRHOwner,
		ObjectHandle:     &tpm2.NamedHandle{Handle: srk.ObjectHandle, Name: srk.Name},
		PersistentHandle: roundTripSRKHandle,
	}).Execute(tpm); err != nil {
		t.Fatalf("persist SRK: %v", err)
	}
	if _, err := (tpm2.FlushContext{FlushHandle: srk.ObjectHandle}).Execute(tpm); err != nil {
		t.Fatalf("flush SRK: %v", err)
	}
	return tpm
}

// simModule is the platform TPM module over the simulator: the daemon and
// the initrd both reach the TPM through its Transport. The platform PCR
// reads as extended so the strategy's cold-boot extension does not reach
// the nil embedded module.
type simModule struct {
	xkmssdk.TrustedPlatformModule
	tpm transport.TPM
}

// Device is empty: the simulator is an in-process TPM, so the opener lends
// its transport.
func (simModule) Device() string { return "" }

func (m simModule) Transport() transport.TPM { return m.tpm }

func (simModule) IsPlatformPCRExtended() (bool, error) { return true, nil }

// roundTripLUKS is the initrd's view of the volume: tokens come from the
// real LUKS2 header and Open checks the passphrase against its keyslot.
// Methods the boot unlock does not reach panic on the nil embedded Handler.
// roundTripLentTPM lends the simulator transport to the daemon's sealer;
// Close leaves it open for the boot unseal that follows.
type roundTripLentTPM struct{ transport.TPM }

// Close is a no-op: the test's cleanup closes the simulator.
func (roundTripLentTPM) Close() error { return nil }

type roundTripLUKS struct {
	luks.Handler
	device   string
	tokens   map[int]*luks.Token
	openSlot *int
	openErr  error
	opened   bool
}

func (l *roundTripLUKS) Open(_ context.Context, device, _ string, password []byte, opts *luks.OpenOptions) error {
	if opts != nil && opts.KeySlot != nil {
		slot := *opts.KeySlot
		l.openSlot = &slot
	}
	// The strategy wipes the buffer after Open, so test the key here, on the
	// keyslot the token names, as the production CryptsetupHandler.Open does.
	if opts == nil || opts.KeySlot == nil {
		l.openErr = errors.New("Open without a named keyslot")
	} else {
		l.openErr = luks.TestKeySlot(device, password, *opts.KeySlot)
	}
	l.opened = true
	return l.openErr
}

func (l *roundTripLUKS) IsOpen(context.Context, string) bool { return false }

func (l *roundTripLUKS) TokenCreate(context.Context, string, *luks.Token) (int, error) {
	return 0, errors.New("not used")
}

func (l *roundTripLUKS) TokenCreateAt(context.Context, string, int, *luks.Token) error {
	return errors.New("not used")
}

func (l *roundTripLUKS) TokenRead(_ context.Context, _ string, id int) (*luks.Token, error) {
	tok, ok := l.tokens[id]
	if !ok {
		return nil, errors.New("no token")
	}
	return tok, nil
}

func (l *roundTripLUKS) TokenDelete(context.Context, string, int) error {
	return errors.New("not used")
}

func (l *roundTripLUKS) TokenUpdate(context.Context, string, int, *luks.Token) error {
	return errors.New("not used")
}

func (l *roundTripLUKS) TokenList(context.Context, string) (map[int]*luks.Token, error) {
	return l.tokens, nil
}

func (l *roundTripLUKS) TokenExists(_ context.Context, _ string, id int) (bool, error) {
	_, ok := l.tokens[id]
	return ok, nil
}

func (l *roundTripLUKS) TokenCount(context.Context, string) (int, error) { return len(l.tokens), nil }

// TestLUKSTPMBootRoundTrip_InitrdUnsealsWhatEnrolmentSealed drives the TPM
// enrolment and the boot unlock on the TPM simulator through the real SDK
// sealer: the backend's EnrollTPM seals and writes the token into a LUKS2
// image, the token is re-read from the header, and the initrd TPM token
// strategy unseals it with the SDK sealer and opens the enrolled keyslot.
// roundTripEnrolment is a volume enrolled on the simulator with PCR 7 and
// the initrd strategy that unseals its header token.
type roundTripEnrolment struct {
	module   simModule
	device   string
	slot     int32
	raw      []byte
	header   *roundTripLUKS
	strategy *initrd.TPMTokenStrategy
	volume   *luks.VolumeConfig
}

// enrolRoundTrip enrols a fresh image with a PCR 7 TPM keyslot and builds
// the initrd strategy over its re-read header token.
func enrolRoundTrip(t *testing.T, ctx context.Context) *roundTripEnrolment {
	t.Helper()
	module := simModule{tpm: newRoundTripSimulator(t)}

	// The daemon seals over the same simulator the initrd unseals on; the
	// lent transport stays open across the sealer's per-batch Close.
	opener := TPMOpenerFunc(func(context.Context) (transport.TPMCloser, error) {
		return roundTripLentTPM{module.tpm}, nil
	})
	sealer, err := NewLUKSTPMHandler(nil, opener)
	if err != nil {
		t.Fatalf("NewLUKSTPMHandler: %v", err)
	}
	device := newLUKSImage(t)
	b := newTestLUKSBackend(t, WithLUKSTPMHandler(sealer))

	res, err := b.EnrollTPM(ctx, &daemon.LUKSEnrollTPMRequest{
		Device:             device,
		ExistingPassphrase: testLUKSPassphrase,
		PCRs:               []int32{7},
	})
	if err != nil {
		t.Fatalf("EnrollTPM: %v", err)
	}

	tokenID, err := strconv.Atoi(res.TokenID)
	if err != nil {
		t.Fatalf("token id %q: %v", res.TokenID, err)
	}
	raw, err := luks2.ExportToken(device, tokenID)
	if err != nil {
		t.Fatalf("re-read token %d from the header: %v", tokenID, err)
	}
	var token luks.Token
	if err := json.Unmarshal(raw, &token); err != nil {
		t.Fatalf("header token JSON: %v", err)
	}
	if len(token.Keyslots) != 1 || token.Keyslots[0] != strconv.Itoa(int(res.Slot)) {
		t.Fatalf("header token keyslots %v, want [%d]", token.Keyslots, res.Slot)
	}

	header := &roundTripLUKS{device: device, tokens: map[int]*luks.Token{tokenID: &token}}
	// The strategy unseals over the platform's own TPM with the SDK sealer.
	return &roundTripEnrolment{
		module:   module,
		device:   device,
		slot:     res.Slot,
		raw:      raw,
		header:   header,
		strategy: initrd.NewTPMTokenStrategy(&initrd.Platform{LUKS: header, TPM: module}, nil),
		volume:   &luks.VolumeConfig{DevicePath: device, MappingName: "cryptroot"},
	}
}

func TestLUKSTPMBootRoundTrip_InitrdUnsealsWhatEnrolmentSealed(t *testing.T) {
	skipIfFIPSOnlyXKMSUnsealSession(t)
	ctx := context.Background()
	e := enrolRoundTrip(t, ctx)
	strategy, volume, header, raw := e.strategy, e.volume, e.header, e.raw

	if !strategy.CanUnlock(ctx, volume) {
		t.Fatalf("CanUnlock is false for the enrolled header token %s", raw)
	}
	if err := strategy.Unlock(ctx, volume); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	if !header.opened {
		t.Fatal("Unlock never opened the volume")
	}
	if header.openSlot == nil || *header.openSlot != int(e.slot) {
		t.Fatalf("Open used keyslot %v, want %d", header.openSlot, e.slot)
	}
	if header.openErr != nil {
		t.Fatalf("the unsealed passphrase does not open the enrolled keyslot: %v", header.openErr)
	}
}

// skipIfFIPSOnlyXKMSUnsealSession skips the round-trip tests that unseal
// (InitrdUnsealsWhatEnrolmentSealed, ChangedPCRRefusesTheUnseal,
// StaleTokenSlotIsRefused) under GODEBUG=fips140=only. go-xkms TPMSealer.UnsealPassphrase authorizes Unseal
// with an unsalted, unbound PCR policy session, so the session HMAC key is
// zero bytes and crypto/hmac panics in FIPS-only mode (#1979, the cause
// pkg/api/daemon skips ActivateCredential for). The session is opened inside
// go-xkms; nothing in this repository can choose a salted one. The go-xkms
// fix drops this skip.
func skipIfFIPSOnlyXKMSUnsealSession(t *testing.T) {
	t.Helper()
	if fips140.Enforced() {
		t.Skip("#1979: go-xkms UnsealPassphrase uses an unsalted policy session (zero-length HMAC key), which panics under fips140=only")
	}
}

// TestLUKSTPMBootRoundTrip_ZeroKeyUnsealSessionPanicsUnderFIPSOnly pins the
// cause of the #1979 skip above: under GODEBUG=fips140=only the initrd's
// unseal of the token enrolment sealed panics in crypto/hmac. It runs only in
// FIPS-only mode. When go-xkms salts its unseal session the unseal stops
// panicking and this test fails, telling the reader to drop
// skipIfFIPSOnlyXKMSUnsealSession and this test.
func TestLUKSTPMBootRoundTrip_ZeroKeyUnsealSessionPanicsUnderFIPSOnly(t *testing.T) {
	if !fips140.Enforced() {
		t.Skip("#1979: the zero-length session HMAC key panics only under GODEBUG=fips140=only")
	}
	ctx := context.Background()
	e := enrolRoundTrip(t, ctx)

	recovered := func() (r any) {
		defer func() { r = recover() }()
		_ = e.strategy.Unlock(ctx, e.volume)
		return nil
	}()

	if recovered == nil {
		t.Fatal("#1979: the TPM token unseal no longer panics under fips140=only; go-xkms now salts its unseal session, " +
			"so drop skipIfFIPSOnlyXKMSUnsealSession and this test")
	}
	if msg := fmt.Sprint(recovered); !strings.Contains(msg, "shorter than 112 bits") {
		t.Fatalf("the panic is not crypto/hmac refusing the zero-length session key: %s", msg)
	}
}

// TestLUKSTPMBootRoundTrip_ChangedPCRRefusesTheUnseal: once a sealed PCR
// moves, the initrd cannot unseal the passphrase enrolment sealed.
func TestLUKSTPMBootRoundTrip_ChangedPCRRefusesTheUnseal(t *testing.T) {
	skipIfFIPSOnlyXKMSUnsealSession(t)
	ctx := context.Background()
	e := enrolRoundTrip(t, ctx)

	if _, err := (tpm2.PCRExtend{
		PCRHandle: tpm2.AuthHandle{Handle: tpm2.TPMHandle(7), Auth: tpm2.PasswordAuth(nil)},
		Digests: tpm2.TPMLDigestValues{Digests: []tpm2.TPMTHA{
			{HashAlg: tpm2.TPMAlgSHA256, Digest: make([]byte, 32)},
		}},
	}).Execute(e.module.tpm); err != nil {
		t.Fatalf("extend PCR 7: %v", err)
	}

	if !e.strategy.CanUnlock(ctx, e.volume) {
		t.Fatalf("CanUnlock is false for the enrolled header token %s", e.raw)
	}
	if err := e.strategy.Unlock(ctx, e.volume); err == nil {
		t.Fatal("Unlock succeeded after PCR 7 changed, want the unseal refused")
	}
	if e.header.opened {
		t.Fatal("Unlock opened the volume after PCR 7 changed")
	}
}

// TestLUKSTPMBootRoundTrip_StaleTokenSlotIsRefused: a token naming a keyslot
// other than the one enrolment sealed for is refused, although the unsealed
// passphrase opens the volume through its own keyslot.
func TestLUKSTPMBootRoundTrip_StaleTokenSlotIsRefused(t *testing.T) {
	skipIfFIPSOnlyXKMSUnsealSession(t)
	ctx := context.Background()
	e := enrolRoundTrip(t, ctx)
	if e.slot == 0 {
		t.Fatal("enrolment used keyslot 0, the passphrase keyslot this test points the token at")
	}
	for _, tok := range e.header.tokens {
		tok.Keyslots = []string{"0"}
	}

	if !e.strategy.CanUnlock(ctx, e.volume) {
		t.Fatalf("CanUnlock is false for the header token %s", e.raw)
	}
	if err := e.strategy.Unlock(ctx, e.volume); err == nil {
		t.Fatal("Unlock succeeded through a keyslot the token does not name")
	}
	if !e.header.opened {
		t.Fatal("Unlock never reached Open")
	}
	if !errors.Is(e.header.openErr, luks.ErrKeySlotRefused) {
		t.Fatalf("Open error = %v, want ErrKeySlotRefused", e.header.openErr)
	}
}
