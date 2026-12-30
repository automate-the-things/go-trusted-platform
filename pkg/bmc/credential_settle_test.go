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

package bmc_test

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc/rmcpsim"
)

const (
	settleController = "192.0.2.10:443"
	settleProfile    = uint64(7)
	settleCurrentPW  = "the_current_password"
	settlePendingPW  = "the_pending_password"
	settleOtherPW    = "a_password_of_nobody"
)

// settleBench is an IPMI controller over real UDP and the store that holds an
// unfinished rotation of its account. It records every sign-in, every written
// record and every event.
type settleBench struct {
	bmc.CredentialStore
	t   *testing.T
	sim *rmcpsim.Simulator
	cfg *bmc.Config

	mu      sync.Mutex
	signIns []string
	puts    int
	putErr  error
	events  []bmc.CredentialEvent
	errs    []error // the answer of the sign-in with this index, when set
}

// newSettleBench makes t a parallel test: the simulator leaves the first
// message of a sign-in unanswered, so each sign-in waits for its timeout. The
// record is named after the test, because one name is settled once at a time.
func newSettleBench(t *testing.T, controllerPassword string) *settleBench {
	t.Helper()
	t.Parallel()
	store := bmc.NewMemoryStore()
	t.Cleanup(store.DestroyAll)
	creds := bmc.NewCredentialsFromStrings("admin", settleCurrentPW)
	creds.Pending = bmc.NewSecretFromString(settlePendingPW)
	creds.Controller = settleController
	if err := store.Put(context.Background(), t.Name(), creds); err != nil {
		t.Fatal(err)
	}
	sim := startSim(t, "admin", controllerPassword)
	return &settleBench{CredentialStore: store, t: t, sim: sim, cfg: &bmc.Config{
		Address:  sim.LocalAddr().IP.String(),
		Port:     sim.LocalAddr().Port,
		Protocol: bmc.ProtocolIPMI,
	}}
}

func (b *settleBench) Put(ctx context.Context, name string, c *bmc.Credentials) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.puts++
	if b.putErr != nil {
		return b.putErr
	}
	return b.CredentialStore.Put(ctx, name, c)
}

// signIn opens a real session with creds, unless errs says what to answer.
func (b *settleBench) signIn(ctx context.Context, cfg *bmc.Config, creds *bmc.Credentials) (bmc.ManagedUserManager, error) {
	signIn := *cfg
	signIn.Username, signIn.Password = creds.Username, string(creds.Password.Bytes())
	b.mu.Lock()
	n := len(b.signIns)
	b.signIns = append(b.signIns, signIn.Password)
	b.mu.Unlock()
	if n < len(b.errs) && b.errs[n] != nil {
		return nil, b.errs[n]
	}
	return bmc.NewUserManager(ctx, &signIn, slog.Default())
}

// settler returns a new settler over the store, as a daemon start makes one.
func (b *settleBench) settler() *bmc.CredentialSettler {
	b.t.Helper()
	s, err := bmc.NewCredentialSettler(bmc.SettlerOptions{
		Store:   b,
		Factory: b.signIn,
		Notify: func(e bmc.CredentialEvent) {
			b.mu.Lock()
			defer b.mu.Unlock()
			b.events = append(b.events, e)
		},
	})
	if err != nil {
		b.t.Fatal(err)
	}
	return s
}

// settle runs one contact and returns the password it may use.
func (b *settleBench) settle(s *bmc.CredentialSettler) (string, error) {
	creds, err := s.Settle(context.Background(), settleProfile, b.t.Name(), b.cfg)
	if err != nil {
		if creds != nil {
			b.t.Error("Settle returned credentials with an error")
		}
		for _, pw := range []string{settleCurrentPW, settlePendingPW} {
			if strings.Contains(err.Error(), pw) {
				b.t.Errorf("error text holds a password: %q", err.Error())
			}
		}
		return "", err
	}
	defer creds.Destroy()
	if creds.Pending != nil || creds.Username != "admin" {
		b.t.Errorf("settled credentials of %q, pending %t", creds.Username, creds.Pending != nil)
	}
	return string(creds.Password.Bytes()), nil
}

func (b *settleBench) wantSignIns(want ...string) {
	b.t.Helper()
	if !slices.Equal(b.signIns, want) {
		b.t.Errorf("sign-ins = %q, want %q", b.signIns, want)
	}
}

func (b *settleBench) wantRecord(current, pending string) {
	b.t.Helper()
	c, err := b.Get(context.Background(), b.t.Name())
	if err != nil {
		b.t.Fatal(err)
	}
	defer c.Destroy()
	gotPending := ""
	if c.Pending != nil {
		gotPending = string(c.Pending.Bytes())
	}
	if got := string(c.Password.Bytes()); got != current || gotPending != pending {
		b.t.Errorf("record = %q/%q, want %q/%q", got, gotPending, current, pending)
	}
	if c.Username != "admin" || c.Controller != settleController {
		b.t.Errorf("record of %q on %q", c.Username, c.Controller)
	}
}

func (b *settleBench) wantEvents(states ...bmc.CredentialState) {
	b.t.Helper()
	var want []bmc.CredentialEvent
	for _, state := range states {
		want = append(want, bmc.CredentialEvent{Name: b.t.Name(), Address: b.cfg.Address, ProfileID: settleProfile, State: state})
	}
	if !slices.Equal(b.events, want) {
		b.t.Errorf("events = %+v, want %+v", b.events, want)
	}
}

func wantBothRefused(t *testing.T, err error) {
	t.Helper()
	var uncertain bmc.ErrCredentialUncertain
	if !errors.As(err, &uncertain) || uncertain.Name != t.Name() || !errors.As(err, new(bmc.ErrPasswordsRefused)) {
		t.Fatalf("Settle = %v, want ErrCredentialUncertain with ErrPasswordsRefused", err)
	}
	if !uncertain.BMCCallerPrecondition() {
		t.Error("the error is not a precondition of the caller")
	}
}

func TestSettle_CurrentWorks(t *testing.T) {
	b := newSettleBench(t, settleCurrentPW)
	s := b.settler()
	for range 2 {
		if got, err := b.settle(s); err != nil || got != settleCurrentPW {
			t.Fatalf("Settle = %q, %v, want the current password", got, err)
		}
	}
	b.wantSignIns(settleCurrentPW)
	b.wantRecord(settleCurrentPW, "")
	b.wantEvents(bmc.CredentialUncertain, bmc.CredentialSettled)
	if b.puts != 1 {
		t.Errorf("%d records written, want 1", b.puts)
	}
}

func TestSettle_PendingWorks(t *testing.T) {
	b := newSettleBench(t, settlePendingPW)
	if got, err := b.settle(b.settler()); err != nil || got != settlePendingPW {
		t.Fatalf("Settle = %q, %v, want the pending password", got, err)
	}
	b.wantSignIns(settleCurrentPW, settlePendingPW)
	b.wantRecord(settlePendingPW, "")
	b.wantEvents(bmc.CredentialUncertain, bmc.CredentialSettled)
	if b.puts != 1 {
		t.Errorf("%d records written, want 1", b.puts)
	}
}

// Without a factory the settler signs in with the protocol of the config.
func TestSettle_OwnSignIn(t *testing.T) {
	b := newSettleBench(t, settlePendingPW)
	s, err := bmc.NewCredentialSettler(bmc.SettlerOptions{Store: b})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := b.settle(s); err != nil || got != settlePendingPW {
		t.Fatalf("Settle = %q, %v, want the pending password", got, err)
	}
	b.wantRecord(settlePendingPW, "")
}

func TestSettle_NeitherIsTriedOnce(t *testing.T) {
	b := newSettleBench(t, settleOtherPW)
	s := b.settler()
	for range 3 {
		_, err := b.settle(s)
		wantBothRefused(t, err)
	}
	b.wantSignIns(settleCurrentPW, settlePendingPW)
	b.wantRecord(settleCurrentPW, settlePendingPW)
	b.wantEvents(bmc.CredentialUncertain, bmc.CredentialRefused)

	// A changed record holds passwords nobody has tried.
	creds := bmc.NewCredentialsFromStrings("admin", settleCurrentPW)
	creds.Pending = bmc.NewSecretFromString(settleOtherPW)
	creds.Controller = settleController
	if err := b.Put(context.Background(), b.t.Name(), creds); err != nil {
		t.Fatal(err)
	}
	if got, err := b.settle(s); err != nil || got != settleOtherPW {
		t.Fatalf("Settle of the changed record = %q, %v", got, err)
	}
}

func TestSettle_UnreachableUsesNoAttempt(t *testing.T) {
	undecided := map[string]error{
		"no answer":           bmc.ErrConnectionFailed{Address: settleController, Cause: bmc.ErrUDPRecv{Cause: errors.New("i/o timeout")}},
		"no session free":     bmc.ErrConnectionFailed{Address: settleController, Cause: bmc.ErrRAKPAuthFailed{Stage: "open session", Code: 0x01}},
		"other session":       bmc.ErrRAKPAuthFailed{Stage: "RAKP message 2", Reason: "client session ID mismatch"},
		"redfish not reached": bmc.ErrRedfishRequest{Method: http.MethodGet, Cause: errors.New("no route")},
		"redfish busy":        bmc.ErrRedfishRequest{Method: http.MethodGet, StatusCode: http.StatusServiceUnavailable},
		"unknown":             errors.New("sign-in refused"),
	}
	for name, answer := range undecided {
		t.Run(name, func(t *testing.T) {
			// The controller does not answer the current password, then refuses
			// it, then does not answer the pending one.
			b := newSettleBench(t, settlePendingPW)
			b.errs = []error{answer, nil, answer}
			s := b.settler()
			for range 2 {
				if _, err := b.settle(s); !errors.Is(err, answer) {
					t.Fatalf("Settle = %v, want %v", err, answer)
				}
				b.wantRecord(settleCurrentPW, settlePendingPW)
			}
			b.wantEvents(bmc.CredentialUncertain)
			if got, err := b.settle(s); err != nil || got != settlePendingPW {
				t.Fatalf("Settle = %q, %v, want the pending password", got, err)
			}
			// The refused current password is not sent again.
			b.wantSignIns(settleCurrentPW, settleCurrentPW, settlePendingPW, settlePendingPW)
		})
	}

	t.Run("port closed", func(t *testing.T) {
		b := newSettleBench(t, settleCurrentPW)
		b.sim.Stop()
		if _, err := b.settle(b.settler()); !errors.As(err, new(bmc.ErrConnectionFailed)) {
			t.Fatalf("Settle = %v, want ErrConnectionFailed", err)
		}
		b.wantSignIns(settleCurrentPW)
		b.wantRecord(settleCurrentPW, settlePendingPW)
	})
}

func TestSettle_RedfishRefusals(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			b := newSettleBench(t, settleCurrentPW)
			refusal := bmc.ErrRedfishRequest{Method: http.MethodGet, StatusCode: status, Message: "refused " + settleCurrentPW}
			b.errs = []error{refusal, refusal}
			_, err := b.settle(b.settler())
			wantBothRefused(t, err)
			b.wantSignIns(settleCurrentPW, settlePendingPW)
		})
	}
}

// A controller that repeats the password in an answer that decides nothing.
func TestSettle_ErrorCarriesNoPassword(t *testing.T) {
	b := newSettleBench(t, settleCurrentPW)
	b.errs = []error{errors.New("cannot check " + settleCurrentPW + " or " + settlePendingPW)}
	if _, err := b.settle(b.settler()); err == nil || !strings.Contains(err.Error(), "cannot check") {
		t.Fatalf("Settle = %v, want the redacted answer", err)
	}
}

// A new settler over the same store knows nothing of the one before: it
// settles what a stopped daemon left, and tries two refused passwords once
// more.
func TestSettle_AfterARestart(t *testing.T) {
	b := newSettleBench(t, settleOtherPW)
	for range 2 {
		s := b.settler()
		for range 2 {
			_, err := b.settle(s)
			wantBothRefused(t, err)
		}
	}
	b.wantSignIns(settleCurrentPW, settlePendingPW, settleCurrentPW, settlePendingPW)

	b.sim.SetCredentials("admin", settlePendingPW)
	if got, err := b.settle(b.settler()); err != nil || got != settlePendingPW {
		t.Fatalf("Settle after a restart = %q, %v, want the pending password", got, err)
	}
	b.wantRecord(settlePendingPW, "")
}

func TestSettle_ConcurrentContactsSettleOnce(t *testing.T) {
	for _, tc := range []struct {
		name, controller string
		works            bool
	}{
		{"pending works", settlePendingPW, true},
		{"neither works", settleOtherPW, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newSettleBench(t, tc.controller)
			s := b.settler()
			errs := make([]error, 16)
			var wg sync.WaitGroup
			for i := range errs {
				wg.Go(func() { _, errs[i] = b.settle(s) })
			}
			wg.Wait()
			for _, err := range errs {
				if tc.works && err != nil {
					t.Errorf("Settle = %v", err)
				}
				if !tc.works && !errors.As(err, new(bmc.ErrPasswordsRefused)) {
					t.Errorf("Settle = %v, want ErrPasswordsRefused", err)
				}
			}
			b.wantSignIns(settleCurrentPW, settlePendingPW)
			if len(b.events) != 2 {
				t.Errorf("events = %+v, want 2", b.events)
			}
		})
	}
}

// A contact that waits for another one ends with its own context.
func TestSettle_WaitingContactCanBeCancelled(t *testing.T) {
	b := newSettleBench(t, settleCurrentPW)
	entered, release := make(chan struct{}), make(chan struct{})
	s, err := bmc.NewCredentialSettler(bmc.SettlerOptions{Store: b, Factory: func(ctx context.Context, cfg *bmc.Config, creds *bmc.Credentials) (bmc.ManagedUserManager, error) {
		close(entered)
		<-release
		return b.signIn(ctx, cfg, creds)
	}})
	if err != nil {
		t.Fatal(err)
	}
	first := make(chan error, 1)
	go func() {
		_, err := b.settle(s)
		first <- err
	}()
	<-entered
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.Settle(ctx, settleProfile, b.t.Name(), b.cfg); !errors.Is(err, context.Canceled) {
		t.Errorf("waiting Settle = %v, want context.Canceled", err)
	}
	// A rotation does not start while the credential is being settled.
	engine, err := bmc.NewRotationEngine(bmc.RotationOptions{Store: b, Factory: b.signIn})
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.RotateOnce(context.Background(), b.t.Name(), b.cfg, 2); !errors.As(err, new(bmc.ErrRotationInProgress)) {
		t.Errorf("RotateOnce = %v, want ErrRotationInProgress", err)
	}
	close(release)
	if err := <-first; err != nil {
		t.Errorf("first Settle = %v", err)
	}
}

// The store fails after the sign-in: both passwords stay, the operation does
// not run, and the store's text does not reach the caller.
func TestSettle_StoreFailureKeepsBoth(t *testing.T) {
	b := newSettleBench(t, settlePendingPW)
	b.putErr = errors.New("disk full")
	s := b.settler()
	_, err := b.settle(s)
	if !errors.As(err, new(bmc.ErrCredentialSettleStore)) || !errors.Is(err, b.putErr) || strings.Contains(err.Error(), "disk full") {
		t.Fatalf("Settle = %v, want ErrCredentialSettleStore", err)
	}
	b.wantRecord(settleCurrentPW, settlePendingPW)
	b.putErr = nil
	if got, err := b.settle(s); err != nil || got != settlePendingPW {
		t.Fatalf("Settle = %q, %v, want the pending password", got, err)
	}
	b.wantSignIns(settleCurrentPW, settlePendingPW, settlePendingPW)
}

func TestSettle_RefusesBadArguments(t *testing.T) {
	if _, err := bmc.NewCredentialSettler(bmc.SettlerOptions{}); !errors.As(err, new(bmc.ErrInvalidRotationConfig)) {
		t.Errorf("NewCredentialSettler without a store = %v", err)
	}
	b := newSettleBench(t, settleCurrentPW)
	s := b.settler()
	if _, err := s.Settle(context.Background(), settleProfile, b.t.Name(), nil); !errors.As(err, new(bmc.ErrNilConfig)) {
		t.Errorf("Settle without a config = %v", err)
	}
	if _, err := s.Settle(context.Background(), settleProfile, "unknown", b.cfg); !errors.As(err, new(bmc.ErrCredentialsNotFound)) {
		t.Errorf("Settle of an unknown name = %v", err)
	}
}
