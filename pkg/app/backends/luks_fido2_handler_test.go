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

package backends

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/fido2"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// stubXKMSFIDO2Handler fakes the go-xkms fido2.Handler interface by computing
// HMAC-SHA256(key=credentialID, data=salt) instead of invoking an actual
// authenticator. The output is deterministic so enroll→unlock round-trips
// can be asserted.
type stubXKMSFIDO2Handler struct {
	seed []byte
	// calls tracks how many UnlockWithKey calls were made. Useful to
	// confirm context cancellation interrupts a slow derivation.
	calls int
	// blockUntil, when non-nil, causes UnlockWithKey to block on the
	// channel before returning. Tests use it to exercise ctx cancellation.
	blockUntil chan struct{}
	// lastUV records RequireUserVerification from the last UnlockWithKey,
	// so tests can see what the derivation actually enforced.
	lastUV bool
	// unlockErr, when set, is what UnlockWithKey fails with.
	unlockErr error
	// devices and listErr are the ListDevices answer.
	devices []fido2.Device
	listErr error
	// listing, when non-nil, is closed when ListDevices is entered, which
	// then blocks on blockList.
	listing   chan struct{}
	blockList chan struct{}
}

// newStubXKMSFIDO2Handler returns a stub seeded with the supplied bytes.
// The seed is combined with the credential id so tests configured with
// different seeds produce different derived keys.
func newStubXKMSFIDO2Handler(seed []byte) *stubXKMSFIDO2Handler {
	if seed == nil {
		seed = []byte("stub-seed")
	}
	return &stubXKMSFIDO2Handler{seed: seed}
}

func (s *stubXKMSFIDO2Handler) EnrollKey(_ *fido2.EnrollmentConfig) (*fido2.EnrollmentResult, error) {
	return &fido2.EnrollmentResult{}, nil
}

func (s *stubXKMSFIDO2Handler) UnlockWithKey(cfg *fido2.AuthenticationConfig) ([]byte, error) {
	s.calls++
	s.lastUV = cfg.RequireUserVerification
	if s.blockUntil != nil {
		<-s.blockUntil
	}
	if s.unlockErr != nil {
		return nil, s.unlockErr
	}
	// HMAC(cred||seed, salt) — deterministic, 32 bytes.
	key := append([]byte{}, cfg.CredentialID...)
	key = append(key, s.seed...)
	mac := hmac.New(sha256.New, key)
	mac.Write(cfg.Salt)
	return mac.Sum(nil), nil
}

func (s *stubXKMSFIDO2Handler) ListDevices() ([]fido2.Device, error) {
	if s.listing != nil {
		close(s.listing)
		<-s.blockList
	}
	return s.devices, s.listErr
}
func (s *stubXKMSFIDO2Handler) WaitForDevice(ctx context.Context) (*fido2.Device, error) {
	return nil, errors.New("not implemented")
}
func (s *stubXKMSFIDO2Handler) Close() error { return nil }

// ---------------------------------------------------------------------------
// Constructor
// ---------------------------------------------------------------------------

func TestNewLUKSFIDO2Handler_NilXKMSHandler(t *testing.T) {
	_, err := NewLUKSFIDO2Handler(nil, nil, "")
	if !errors.Is(err, ErrLUKSFIDO2NoXKMSHandler) {
		t.Fatalf("expected ErrLUKSFIDO2NoXKMSHandler, got %v", err)
	}
}

func TestNewLUKSFIDO2Handler_DefaultRPID(t *testing.T) {
	stub := newStubXKMSFIDO2Handler(nil)
	h, err := NewLUKSFIDO2Handler(nil, stub, "")
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if h.rpID == "" {
		t.Fatal("expected default RP ID to be applied")
	}
}

// ---------------------------------------------------------------------------
// Enroll → unlock round-trip
// ---------------------------------------------------------------------------

func TestLUKSFIDO2Handler_EnrollUnlockRoundTrip(t *testing.T) {
	stub := newStubXKMSFIDO2Handler([]byte("trip-seed"))
	h, err := NewLUKSFIDO2Handler(logging.DefaultLogger(), stub, "example.com")
	if err != nil {
		t.Fatalf("construct handler: %v", err)
	}

	credID := hex.EncodeToString([]byte("credential-bytes"))

	res, err := h.DeriveEnroll(context.Background(), credID, false, true)
	if err != nil {
		t.Fatalf("DeriveEnroll: %v", err)
	}
	if len(res.DerivedKey) != 32 {
		t.Fatalf("derived key length = %d, want 32", len(res.DerivedKey))
	}
	if len(res.Salt) != 32 {
		t.Fatalf("salt length = %d, want 32", len(res.Salt))
	}

	// Round-trip the token JSON → unlock and compare derived keys.
	unlockKey, err := h.DeriveUnlock(context.Background(), res.TokenJSON)
	if err != nil {
		t.Fatalf("DeriveUnlock: %v", err)
	}
	if !bytes.Equal(res.DerivedKey, unlockKey) {
		t.Fatalf("enroll key %x != unlock key %x", res.DerivedKey, unlockKey)
	}

	// Sanity-check the emitted token schema.
	var tok fido2LUKSToken
	if err := json.Unmarshal(res.TokenJSON, &tok); err != nil {
		t.Fatalf("unmarshal token: %v", err)
	}
	if tok.Type != LUKSFIDO2TokenType {
		t.Fatalf("token type = %q, want %q", tok.Type, LUKSFIDO2TokenType)
	}
	if tok.CredentialID != credID {
		t.Fatalf("credential id mismatch")
	}
	if tok.Salt == "" {
		t.Fatal("salt empty in token")
	}
	if tok.RPID != "example.com" {
		t.Fatalf("rp id = %q, want example.com", tok.RPID)
	}
}

func TestLUKSFIDO2Handler_EnrollCredential_ReturnsKeyOnly(t *testing.T) {
	stub := newStubXKMSFIDO2Handler(nil)
	h, _ := NewLUKSFIDO2Handler(nil, stub, "example.com")

	credID := hex.EncodeToString([]byte("another-cred"))
	key, err := h.EnrollCredential(context.Background(), credID, false, false)
	if err != nil {
		t.Fatalf("EnrollCredential: %v", err)
	}
	if len(key) != 32 {
		t.Fatalf("key length = %d, want 32", len(key))
	}
}

// The token records only the verification the derivation enforced: UV when
// asked for it, nothing otherwise.
func TestLUKSFIDO2Handler_DeriveEnroll_RecordsEnforcedUV(t *testing.T) {
	credID := hex.EncodeToString([]byte("uv-credential"))
	for _, requireUV := range []bool{true, false} {
		stub := newStubXKMSFIDO2Handler(nil)
		h, _ := NewLUKSFIDO2Handler(nil, stub, "example.com")

		res, err := h.DeriveEnroll(context.Background(), credID, false, requireUV)
		if err != nil {
			t.Fatalf("DeriveEnroll(requireUV=%v): %v", requireUV, err)
		}
		if stub.lastUV != requireUV {
			t.Errorf("derive RequireUserVerification = %v, want %v", stub.lastUV, requireUV)
		}
		var tok fido2LUKSToken
		if err := json.Unmarshal(res.TokenJSON, &tok); err != nil {
			t.Fatalf("unmarshal token: %v", err)
		}
		if tok.UPRequired != requireUV {
			t.Errorf("token UPRequired = %v, want %v", tok.UPRequired, requireUV)
		}
	}
}

// A PIN-required enrolment is refused on both entry points before the
// authenticator is touched, whatever requireUV says.
func TestLUKSFIDO2Handler_RequirePINRefused(t *testing.T) {
	credID := hex.EncodeToString([]byte("pin-credential"))
	for _, requireUV := range []bool{true, false} {
		stub := newStubXKMSFIDO2Handler(nil)
		h, _ := NewLUKSFIDO2Handler(nil, stub, "example.com")

		res, err := h.DeriveEnroll(context.Background(), credID, true, requireUV)
		if !errors.Is(err, ErrLUKSFIDO2PINUnsupported) || res != nil {
			t.Fatalf("DeriveEnroll(requireUV=%v) = %v, %v; want ErrLUKSFIDO2PINUnsupported", requireUV, res, err)
		}
		key, err := h.EnrollCredential(context.Background(), credID, true, requireUV)
		if !errors.Is(err, ErrLUKSFIDO2PINUnsupported) || key != nil {
			t.Fatalf("EnrollCredential(requireUV=%v) = %x, %v; want ErrLUKSFIDO2PINUnsupported", requireUV, key, err)
		}
		if stub.calls != 0 {
			t.Errorf("authenticator called %d times, want 0", stub.calls)
		}
	}
}

// ---------------------------------------------------------------------------
// Error paths
// ---------------------------------------------------------------------------

func TestLUKSFIDO2Handler_InvalidCredentialID(t *testing.T) {
	stub := newStubXKMSFIDO2Handler(nil)
	h, _ := NewLUKSFIDO2Handler(nil, stub, "example.com")

	_, err := h.DeriveEnroll(context.Background(), "", false, false)
	if !errors.Is(err, ErrLUKSFIDO2InvalidCredential) {
		t.Fatalf("expected ErrLUKSFIDO2InvalidCredential, got %v", err)
	}
}

func TestLUKSFIDO2Handler_InvalidToken(t *testing.T) {
	stub := newStubXKMSFIDO2Handler(nil)
	h, _ := NewLUKSFIDO2Handler(nil, stub, "example.com")

	_, err := h.DeriveUnlock(context.Background(), []byte("not-json"))
	if !errors.Is(err, ErrLUKSFIDO2InvalidToken) {
		t.Fatalf("expected ErrLUKSFIDO2InvalidToken, got %v", err)
	}
}

func TestLUKSFIDO2Handler_ContextCancelledDuringDerive(t *testing.T) {
	stub := newStubXKMSFIDO2Handler(nil)
	stub.blockUntil = make(chan struct{})
	defer close(stub.blockUntil) // release the goroutine when test exits
	h, _ := NewLUKSFIDO2Handler(nil, stub, "example.com")

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()

	credID := hex.EncodeToString([]byte("slow-credential"))
	_, err := h.DeriveEnroll(ctx, credID, false, false)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}
}

// With no authenticator to answer, enrolment and unlock report unavailable
// hardware. They still match the derivation failure and keep its cause.
func TestLUKSFIDO2Handler_NoAuthenticatorIsHardwareUnavailable(t *testing.T) {
	errUnlock := errors.New("unlock failed")
	for name, stub := range map[string]*stubXKMSFIDO2Handler{
		"empty list": {unlockErr: errUnlock},
		"no hidraw class directory": {
			unlockErr: errUnlock,
			listErr:   sdkListError(t, &fs.PathError{Op: "open", Path: "/sys/class/hidraw", Err: syscall.ENOENT}),
		},
	} {
		t.Run(name, func(t *testing.T) {
			h, _ := NewLUKSFIDO2Handler(nil, stub, "example.com")
			for op, err := range luksFIDO2DeriveErrors(t, h) {
				for _, want := range []error{ErrLUKSHardwareUnavailable, ErrLUKSFIDO2DeriveFailed, errUnlock} {
					if !errors.Is(err, want) {
						t.Errorf("%s: err = %v, want it to match %q", op, err, want)
					}
				}
			}
		})
	}
}

// A derivation that fails with an authenticator present (a missed touch, a
// wrong credential) is not a hardware refusal, and neither is one whose device
// list cannot be read: that listing proves no absence.
func TestLUKSFIDO2Handler_FailedTouchStaysDeriveFailed(t *testing.T) {
	errUnlock := errors.New("user presence timed out")
	errList := errors.New("enumeration failed")
	for name, stub := range map[string]*stubXKMSFIDO2Handler{
		"device listed":           {unlockErr: errUnlock, devices: []fido2.Device{{}}},
		"list error":              {unlockErr: errUnlock, listErr: errList},
		"list error with devices": {unlockErr: errUnlock, listErr: errList, devices: []fido2.Device{{}}},
		"list permission denied": {
			unlockErr: errUnlock,
			listErr:   sdkListError(t, &fs.PathError{Op: "open", Path: "/sys/class/hidraw", Err: fs.ErrPermission}),
		},
	} {
		t.Run(name, func(t *testing.T) {
			h, _ := NewLUKSFIDO2Handler(nil, stub, "example.com")
			for op, err := range luksFIDO2DeriveErrors(t, h) {
				if !errors.Is(err, ErrLUKSFIDO2DeriveFailed) || !errors.Is(err, errUnlock) {
					t.Errorf("%s: err = %v, want ErrLUKSFIDO2DeriveFailed with its cause", op, err)
				}
				if errors.Is(err, ErrLUKSHardwareUnavailable) {
					t.Errorf("%s: err = %v, must not match ErrLUKSHardwareUnavailable", op, err)
				}
			}
		})
	}
}

// Cancelling the context returns at once even while the device list is read.
func TestLUKSFIDO2Handler_ContextCancelledDuringDeviceList(t *testing.T) {
	stub := &stubXKMSFIDO2Handler{
		unlockErr: errors.New("unlock failed"),
		listing:   make(chan struct{}),
		blockList: make(chan struct{}),
	}
	defer close(stub.blockList) // release the goroutine when test exits
	h, _ := NewLUKSFIDO2Handler(nil, stub, "example.com")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := h.DeriveEnroll(ctx, hex.EncodeToString([]byte("slow-list")), false, false)
		done <- err
	}()

	select {
	case <-stub.listing:
	case err := <-done:
		t.Fatalf("DeriveEnroll returned %v without listing the devices", err)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("DeriveEnroll did not return after the context was cancelled")
	}
}

// failingEnumerator is a HID enumerator that cannot read the hidraw class
// directory. Like the SDK's own, it wraps the error of the read.
type failingEnumerator struct {
	fido2.HIDDeviceEnumerator
	readErr error
}

func (e failingEnumerator) Enumerate(_, _ uint16) ([]fido2.HIDDevice, error) {
	return nil, &SentinelCauseError{Sentinel: errors.New("failed to read hidraw devices"), Cause: e.readErr}
}

// sdkListError returns the error the SDK's ListDevices gives when reading the
// hidraw class directory fails with readErr.
func sdkListError(t *testing.T, readErr error) error {
	t.Helper()
	cfg := fido2.DefaultConfig
	h, err := fido2.NewHandler(&cfg, failingEnumerator{readErr: readErr})
	if err != nil {
		t.Fatalf("construct SDK handler: %v", err)
	}
	_, err = h.ListDevices()
	if err == nil {
		t.Fatal("ListDevices succeeded with a failing enumerator")
	}
	return err
}

// luksFIDO2DeriveErrors runs both derivation entry points and returns the
// error of each.
// startDerivation runs one enrolment derivation and returns where its error
// arrives.
func startDerivation(ctx context.Context, h *luksFIDO2Handler) <-chan error {
	done := make(chan error, 1)
	go func() {
		_, err := h.DeriveEnroll(ctx, hex.EncodeToString([]byte("credential-bytes")), false, false)
		done <- err
	}()
	return done
}

// wantDerivations waits until every goroutine of the bubble is blocked, then
// checks how many derivations the authenticator has been asked for.
func wantDerivations(t *testing.T, stub *stubXKMSFIDO2Handler, want int, when string) {
	t.Helper()
	synctest.Wait()
	if stub.calls != want {
		t.Errorf("%s: authenticator called %d times, want %d", when, stub.calls, want)
	}
}

// An authenticator answers one touch at a time: a derivation starts only when
// the one before it has returned.
func TestLUKSFIDO2Handler_OneDerivationAtATime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stub := newStubXKMSFIDO2Handler(nil)
		stub.blockUntil = make(chan struct{})
		h, _ := NewLUKSFIDO2Handler(nil, stub, "example.com")

		first := startDerivation(t.Context(), h)
		wantDerivations(t, stub, 1, "first derivation started")
		second := startDerivation(t.Context(), h)
		wantDerivations(t, stub, 1, "second derivation waits")

		stub.blockUntil <- struct{}{}
		wantDerivations(t, stub, 2, "first derivation returned")
		close(stub.blockUntil)
		for name, done := range map[string]<-chan error{"first": first, "second": second} {
			if err := <-done; err != nil {
				t.Errorf("%s derivation: %v", name, err)
			}
		}
	})
}

// A caller that gives up leaves its derivation waiting for a touch, so the next
// derivation starts when that one returns and not before.
func TestLUKSFIDO2Handler_CancelledDerivationKeepsItsTurn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stub := newStubXKMSFIDO2Handler(nil)
		stub.blockUntil = make(chan struct{})
		h, _ := NewLUKSFIDO2Handler(nil, stub, "example.com")

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		abandoned := startDerivation(ctx, h)
		wantDerivations(t, stub, 1, "first derivation started")
		cancel()
		if err := <-abandoned; !errors.Is(err, context.Canceled) {
			t.Errorf("abandoned derivation: err = %v, want context.Canceled", err)
		}

		next := startDerivation(t.Context(), h)
		wantDerivations(t, stub, 1, "abandoned derivation still waits for its touch")
		stub.blockUntil <- struct{}{}
		wantDerivations(t, stub, 2, "abandoned derivation returned")
		close(stub.blockUntil)
		if err := <-next; err != nil {
			t.Errorf("next derivation: %v", err)
		}
	})
}

// A caller whose context ends before its turn comes gets the context's error,
// and the authenticator is never asked for its touch.
func TestLUKSFIDO2Handler_WaiterHonoursContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stub := newStubXKMSFIDO2Handler(nil)
		stub.blockUntil = make(chan struct{})
		h, _ := NewLUKSFIDO2Handler(nil, stub, "example.com")

		first := startDerivation(t.Context(), h)
		wantDerivations(t, stub, 1, "first derivation started")

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		waiter := startDerivation(ctx, h)
		synctest.Wait()
		cancel()
		if err := <-waiter; !errors.Is(err, context.Canceled) {
			t.Errorf("waiter: err = %v, want context.Canceled", err)
		}

		close(stub.blockUntil)
		if err := <-first; err != nil {
			t.Errorf("first derivation: %v", err)
		}
		wantDerivations(t, stub, 1, "waiter gave up")

		// With the turn free, an ended context still asks for no touch.
		if err := <-startDerivation(ctx, h); !errors.Is(err, context.Canceled) {
			t.Errorf("ended context: err = %v, want context.Canceled", err)
		}
		wantDerivations(t, stub, 1, "context ended before the start")
	})
}

func luksFIDO2DeriveErrors(t *testing.T, h *luksFIDO2Handler) map[string]error {
	t.Helper()
	credID := hex.EncodeToString([]byte("credential-bytes"))
	token, err := json.Marshal(&fido2LUKSToken{Type: LUKSFIDO2TokenType, CredentialID: credID, Salt: "c2FsdA=="})
	if err != nil {
		t.Fatalf("marshal token: %v", err)
	}
	_, enrollErr := h.DeriveEnroll(context.Background(), credID, false, false)
	_, unlockErr := h.DeriveUnlock(context.Background(), token)
	return map[string]error{"enroll": enrollErr, "unlock": unlockErr}
}

func TestDecodeCredentialID_AcceptsMultipleEncodings(t *testing.T) {
	raw := []byte("cred-bytes")
	for _, enc := range []struct {
		name string
		in   string
	}{
		{"hex", hex.EncodeToString(raw)},
		{"stdb64", "Y3JlZC1ieXRlcw=="},
		{"rawb64", "Y3JlZC1ieXRlcw"},
	} {
		got, err := decodeCredentialID(enc.in)
		if err != nil {
			t.Fatalf("decodeCredentialID(%s): %v", enc.name, err)
		}
		if !bytes.Equal(got, raw) {
			t.Fatalf("decodeCredentialID(%s) = %x, want %x", enc.name, got, raw)
		}
	}
}

func TestDecodeCredentialID_Empty(t *testing.T) {
	if _, err := decodeCredentialID(""); !errors.Is(err, ErrLUKSFIDO2InvalidCredential) {
		t.Fatalf("expected ErrLUKSFIDO2InvalidCredential, got %v", err)
	}
}
