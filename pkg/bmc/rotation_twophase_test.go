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

package bmc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

const (
	simName       = "192.0.2.10"
	simUser       = "ADMIN"
	simCurrentPW  = "CURRENT_PW"
	simPendingPW  = "PENDING_PW"
	simController = "192.0.2.10:443"
)

// simBMC is a controller that knows one password. A sign-in with another one
// is refused. It is the factory of the engine under test and wraps its store,
// so that it can compare the record with the password it holds after each
// step of a rotation.
type simBMC struct {
	CredentialStore
	t        *testing.T
	password string

	takes      bool  // SetUserPassword changes the password
	setErr     error // what SetUserPassword answers
	connectErr error // every session after connectFrom fails with this
	connectAt  int
	failPut    int // the Put with this number fails, counted from 1

	signIns []string // the password of each session, in order
	puts    []string // "current/pending" of each written record
	open    int      // sessions not closed
}

func newSimBMC(t *testing.T) *simBMC {
	t.Helper()
	store := NewMemoryStore()
	t.Cleanup(store.DestroyAll)
	creds := NewCredentialsFromStrings(simUser, simCurrentPW)
	creds.Controller = simController
	if err := store.Put(context.Background(), simName, creds); err != nil {
		t.Fatal(err)
	}
	return &simBMC{CredentialStore: store, t: t, password: simCurrentPW, takes: true}
}

func (s *simBMC) Put(ctx context.Context, name string, c *Credentials) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.failPut == len(s.puts)+1 {
		s.puts = append(s.puts, "failed")
		return errors.New("disk full")
	}
	s.puts = append(s.puts, recordText(c))
	err := s.CredentialStore.Put(ctx, name, c)
	s.checkRecord("store write")
	return err
}

// recordText writes the passwords of c as "current/pending".
func recordText(c *Credentials) string {
	text := string(c.Password.Bytes()) + "/"
	if c.Pending != nil {
		text += string(c.Pending.Bytes())
	}
	return text
}

// record returns the stored record as recordText writes it.
func (s *simBMC) record() string {
	s.t.Helper()
	c, err := s.Get(context.Background(), simName)
	if err != nil {
		s.t.Fatal(err)
	}
	defer c.Destroy()
	if c.Username != simUser || c.Controller != simController {
		s.t.Errorf("record of %q on %q, want %q on %q", c.Username, c.Controller, simUser, simController)
	}
	return recordText(c)
}

// checkRecord fails the test when a daemon that stopped now would leave a
// record without the password the controller has.
func (s *simBMC) checkRecord(step string) {
	s.t.Helper()
	current, pending, _ := strings.Cut(s.record(), "/")
	if s.password != current && s.password != pending {
		s.t.Errorf("after the %s the record holds %q and %q, the controller %q", step, current, pending, s.password)
	}
}

func (s *simBMC) factory(_ context.Context, _ *Config, creds *Credentials) (ManagedUserManager, error) {
	s.signIns = append(s.signIns, string(creds.Password.Bytes()))
	if s.connectErr != nil && len(s.signIns) >= s.connectAt {
		return nil, s.connectErr
	}
	if string(creds.Password.Bytes()) != s.password {
		return nil, errors.New("sign-in refused")
	}
	s.open++
	return &simSession{bmc: s}, nil
}

func (s *simBMC) rotate(ctx context.Context) error {
	s.t.Helper()
	e := mustEngine(s.t, s, s.factory, func() (Secret, error) { return NewSecretFromString(simPendingPW), nil })
	err := e.RotateOnce(ctx, simName, &Config{Address: simName, Port: 623, Protocol: ProtocolIPMI}, 2)
	s.checkRecord("rotation")
	if s.open != 0 {
		s.t.Errorf("%d sessions left open", s.open)
	}
	return err
}

type simSession struct {
	fakeUM
	bmc *simBMC
}

func (u *simSession) SetUserPassword(_ context.Context, _ uint8, pw Secret) error {
	if got := u.bmc.record(); got != simCurrentPW+"/"+simPendingPW {
		u.bmc.t.Errorf("record while the password is set = %q, want both passwords", got)
	}
	if u.bmc.takes {
		u.bmc.password = string(pw.Bytes())
	}
	u.bmc.checkRecord("command")
	return u.bmc.setErr
}

func (u *simSession) Close() error {
	u.bmc.open--
	return nil
}

func wantRecord(t *testing.T, s *simBMC, want string) {
	t.Helper()
	if got := s.record(); got != want {
		t.Errorf("record = %q, want %q", got, want)
	}
}

func wantUncertain(t *testing.T, err error) {
	t.Helper()
	var uncertain ErrCredentialUncertain
	if !errors.As(err, &uncertain) || uncertain.Name != simName {
		t.Fatalf("RotateOnce = %v, want ErrCredentialUncertain of %s", err, simName)
	}
	if errors.As(err, new(ErrRotationReverted)) {
		t.Errorf("RotateOnce = %v, claims that nothing changed", err)
	}
}

func TestRotateOnce_CurrentAfterProof(t *testing.T) {
	s := newSimBMC(t)
	if err := s.rotate(context.Background()); err != nil {
		t.Fatal(err)
	}
	wantRecord(t, s, simPendingPW+"/")
	if got, want := fmt.Sprint(s.signIns), fmt.Sprint([]string{simCurrentPW, simPendingPW}); got != want {
		t.Errorf("sign-ins = %s, want %s", got, want)
	}
	if got, want := fmt.Sprint(s.puts), fmt.Sprint([]string{simCurrentPW + "/" + simPendingPW, simPendingPW + "/"}); got != want {
		t.Errorf("records written = %s, want %s", got, want)
	}
}

// refusals are answers of SetUserPassword that prove that the controller did
// not take the password.
func refusals() map[string]error {
	return map[string]error{
		"completion code":  ErrCompletionCode{Code: 0xCC, Command: cmdSetUserPassword, NetFn: netFnApp},
		"redfish 400":      ErrRedfishRequest{Method: http.MethodPatch, StatusCode: http.StatusBadRequest, Message: "weak"},
		"redfish 401":      ErrRedfishRequest{Method: http.MethodPatch, StatusCode: http.StatusUnauthorized, Message: "no"},
		"refused locally":  ErrInvalidConfig{Field: "slot", Reason: "out of range"},
		"redfish not sent": ErrRedfishRequest{Method: http.MethodPatch, Cause: errors.New("no route")},
		"session closed":   ErrSessionClosed{},
		"session lost":     errSessionLost{},
	}
}

func TestRotateOnce_RefusedCommandChangesNothing(t *testing.T) {
	for name, refusal := range refusals() {
		t.Run(name, func(t *testing.T) {
			s := newSimBMC(t)
			s.takes, s.setErr = false, refusal
			err := s.rotate(context.Background())
			if !errors.As(err, new(ErrRotationReverted)) || !errors.Is(err, refusal) {
				t.Fatalf("RotateOnce = %v, want ErrRotationReverted for %v", err, refusal)
			}
			wantRecord(t, s, simCurrentPW+"/")
			if len(s.signIns) != 1 {
				t.Errorf("%d sessions opened, want 1", len(s.signIns))
			}
			// Nothing is uncertain: the next rotation runs.
			s.takes, s.setErr = true, nil
			if err := s.rotate(context.Background()); err != nil {
				t.Errorf("rotation after a refusal: %v", err)
			}
		})
	}
}

func TestRotateOnce_NoSessionChangesNothing(t *testing.T) {
	s := newSimBMC(t)
	s.connectErr, s.connectAt = errors.New("no answer"), 1
	if err := s.rotate(context.Background()); !errors.As(err, new(ErrRotationReverted)) || !errors.Is(err, s.connectErr) {
		t.Fatalf("RotateOnce = %v, want ErrRotationReverted", err)
	}
	wantRecord(t, s, simCurrentPW+"/")
	if s.password != simCurrentPW {
		t.Errorf("controller password = %q", s.password)
	}
}

// A caller that goes away while the session opens stops the rotation before
// the command, and the pending password is still dropped.
func TestRotateOnce_CancelledBeforeTheCommandChangesNothing(t *testing.T) {
	s := newSimBMC(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e := mustEngine(t, s, func(ctx context.Context, cfg *Config, creds *Credentials) (ManagedUserManager, error) {
		cancel()
		return s.factory(ctx, cfg, creds)
	}, func() (Secret, error) { return NewSecretFromString(simPendingPW), nil })
	err := e.RotateOnce(ctx, simName, &Config{Address: simName, Port: 623, Protocol: ProtocolIPMI}, 2)
	if !errors.As(err, new(ErrRotationReverted)) || !errors.Is(err, context.Canceled) {
		t.Fatalf("RotateOnce = %v, want ErrRotationReverted for a cancelled context", err)
	}
	wantRecord(t, s, simCurrentPW+"/")
	if s.password != simCurrentPW {
		t.Errorf("controller password = %q, want it untouched", s.password)
	}
}

func TestRotateOnce_LostAnswerKeepsBoth(t *testing.T) {
	lost := map[string]error{
		"no answer":            ErrUDPRecv{Cause: errors.New("i/o timeout")},
		"closed while waiting": ErrUDPRecv{Cause: ErrSessionClosed{}},
		"closed while sending": ErrUDPSend{Cause: ErrSessionClosed{}},
		"answer not available": ErrCompletionCode{Code: 0xCE, Command: cmdSetUserPassword, NetFn: netFnApp},
		"timeout in the BMC":   ErrCompletionCode{Code: 0xC3, Command: cmdSetUserPassword, NetFn: netFnApp},
		"unspecified error":    ErrCompletionCode{Code: 0xFF, Command: cmdSetUserPassword, NetFn: netFnApp},
		"redfish server error": ErrRedfishRequest{Method: http.MethodPatch, StatusCode: http.StatusInternalServerError},
		"redfish timeout":      ErrRedfishRequest{Method: http.MethodPatch, StatusCode: http.StatusRequestTimeout},
		"unknown error":        errors.New("something else"),
	}
	for name, answer := range lost {
		for _, takes := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, taken %t", name, takes), func(t *testing.T) {
				s := newSimBMC(t)
				s.takes, s.setErr = takes, answer
				err := s.rotate(context.Background())
				wantUncertain(t, err)
				if !errors.Is(err, answer) {
					t.Errorf("RotateOnce = %v, want it to wrap %v", err, answer)
				}
				wantRecord(t, s, simCurrentPW+"/"+simPendingPW)
			})
		}
	}
}

// The controller acknowledged the command, but no sign-in proves that it
// took the password.
func TestRotateOnce_NoProofKeepsBoth(t *testing.T) {
	t.Run("password not taken", func(t *testing.T) {
		s := newSimBMC(t)
		s.takes = false
		err := s.rotate(context.Background())
		wantUncertain(t, err)
		wantRecord(t, s, simCurrentPW+"/"+simPendingPW)
	})
	t.Run("no second session", func(t *testing.T) {
		s := newSimBMC(t)
		s.connectErr, s.connectAt = errors.New("no answer"), 2
		err := s.rotate(context.Background())
		wantUncertain(t, err)
		wantRecord(t, s, simCurrentPW+"/"+simPendingPW)
	})
}

func TestRotateOnce_RefusedWhileUncertain(t *testing.T) {
	s := newSimBMC(t)
	s.setErr = errors.New("no answer")
	wantUncertain(t, s.rotate(context.Background()))

	s.setErr = nil
	signIns, puts := len(s.signIns), len(s.puts)
	wantUncertain(t, s.rotate(context.Background()))
	if len(s.signIns) != signIns || len(s.puts) != puts {
		t.Errorf("a refused rotation opened %d sessions and wrote %d records", len(s.signIns)-signIns, len(s.puts)-puts)
	}
	wantRecord(t, s, simCurrentPW+"/"+simPendingPW)
}

func TestRotateOnce_StoreFailureAfterProofKeepsBoth(t *testing.T) {
	s := newSimBMC(t)
	s.failPut = 2
	err := s.rotate(context.Background())
	wantUncertain(t, err)
	if !errors.As(err, new(ErrRotationStoreCurrent)) {
		t.Errorf("RotateOnce = %v, want it to wrap ErrRotationStoreCurrent", err)
	}
	wantRecord(t, s, simCurrentPW+"/"+simPendingPW)
}

// When the pending password cannot be dropped after a refusal, the record
// still holds it and the rotation says so.
func TestRotateOnce_StoreFailureAfterRefusalIsUncertain(t *testing.T) {
	s := newSimBMC(t)
	refusal := refusals()["completion code"]
	s.takes, s.setErr, s.failPut = false, refusal, 2
	err := s.rotate(context.Background())
	wantUncertain(t, err)
	if !errors.Is(err, refusal) || !errors.As(err, new(ErrRotationStoreCurrent)) {
		t.Errorf("RotateOnce = %v, want the refusal and the store failure", err)
	}
	wantRecord(t, s, simCurrentPW+"/"+simPendingPW)
}

// The caller going away after the command does not keep a proven password
// from becoming the current one.
func TestRotateOnce_CancelledAfterProofIsStored(t *testing.T) {
	s := newSimBMC(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e := mustEngine(t, s, func(ctx context.Context, cfg *Config, creds *Credentials) (ManagedUserManager, error) {
		m, err := s.factory(ctx, cfg, creds)
		if len(s.signIns) == 2 {
			cancel()
		}
		return m, err
	}, func() (Secret, error) { return NewSecretFromString(simPendingPW), nil })
	if err := e.RotateOnce(ctx, simName, &Config{Address: simName, Port: 623, Protocol: ProtocolIPMI}, 2); err != nil {
		t.Fatal(err)
	}
	wantRecord(t, s, simPendingPW+"/")
}

// A second rotation of a controller does not start while one runs, and does
// not take its pending password for an unfinished rotation.
func TestRotateOnce_OneAtATime(t *testing.T) {
	s := newSimBMC(t)
	cfg := &Config{Address: simName, Port: 623, Protocol: ProtocolIPMI}
	gen := func() (Secret, error) { return NewSecretFromString(simPendingPW), nil }
	second := mustEngine(t, s, s.factory, gen)
	var secondErr error
	first := mustEngine(t, s, func(ctx context.Context, c *Config, creds *Credentials) (ManagedUserManager, error) {
		if secondErr == nil {
			secondErr = second.RotateOnce(ctx, simName, cfg, 2)
		}
		return s.factory(ctx, c, creds)
	}, gen)
	if err := first.RotateOnce(context.Background(), simName, cfg, 2); err != nil {
		t.Fatal(err)
	}
	if want := (ErrRotationInProgress{Name: simName}); !errors.Is(secondErr, want) {
		t.Errorf("second rotation = %v, want %v", secondErr, want)
	}
	wantRecord(t, s, simPendingPW+"/")
}

func TestRotateOnce_DeadPasswordIsNotStored(t *testing.T) {
	s := newSimBMC(t)
	e := mustEngine(t, s, s.factory, func() (Secret, error) {
		dead := NewSecretFromString(simPendingPW)
		dead.Destroy()
		return dead, nil
	})
	err := e.RotateOnce(context.Background(), simName, &Config{Address: simName, Port: 623, Protocol: ProtocolIPMI}, 2)
	if !errors.As(err, new(ErrRotationGenerate)) {
		t.Errorf("RotateOnce = %v, want ErrRotationGenerate", err)
	}
	if len(s.puts) != 0 || len(s.signIns) != 0 {
		t.Errorf("%d records written and %d sessions opened, want none", len(s.puts), len(s.signIns))
	}
}

// redfishAccountServer is a Redfish AccountService that checks the password
// of each request against the one it holds.
type redfishAccountServer struct {
	mu       sync.Mutex
	password string
	refuse   bool // refuse the PATCH, repeating the value in the answer
	hangUp   bool // take the password and close the connection unanswered
}

func (s *redfishAccountServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, pw, _ := r.BasicAuth(); pw != s.password {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if r.Method == http.MethodGet {
		_, _ = io.WriteString(w, `{"Members":[]}`)
		return
	}
	var patch redfishAccountPatch
	if err := json.NewDecoder(r.Body).Decode(&patch); err != nil || patch.Password == nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if s.refuse {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{
			"message": "the value " + *patch.Password + " is refused",
		}})
		return
	}
	s.password = *patch.Password
	if s.hangUp {
		panic(http.ErrAbortHandler)
	}
	w.WriteHeader(http.StatusNoContent)
}

// The same outcomes through the Redfish user manager, which connects on its
// first request.
func TestRotateOnce_Redfish(t *testing.T) {
	const pending = `PEN"DING<PW`
	cases := map[string]struct {
		server *redfishAccountServer
		down   bool
		want   string
		err    error // the type of the error
	}{
		"taken":       {server: &redfishAccountServer{}, want: pending + "/"},
		"refused":     {server: &redfishAccountServer{refuse: true}, want: simCurrentPW + "/", err: ErrRotationReverted{}},
		"unreachable": {server: &redfishAccountServer{}, down: true, want: simCurrentPW + "/", err: ErrRotationReverted{}},
		"hung up":     {server: &redfishAccountServer{hangUp: true}, want: simCurrentPW + "/" + pending, err: ErrCredentialUncertain{}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			tc.server.password = simCurrentPW
			srv := httptest.NewUnstartedServer(tc.server)
			srv.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)
			srv.StartTLS()
			t.Cleanup(srv.Close)
			cfg := (&fakeBMC{server: srv}).cfg()
			if tc.down {
				srv.Close()
			}
			store := NewMemoryStore()
			t.Cleanup(store.DestroyAll)
			if err := store.Put(context.Background(), simName, NewCredentialsFromStrings(simUser, simCurrentPW)); err != nil {
				t.Fatal(err)
			}
			var logged bytes.Buffer
			e, err := NewRotationEngine(RotationOptions{
				Store: store,
				Factory: func(_ context.Context, cfg *Config, creds *Credentials) (ManagedUserManager, error) {
					bound := *cfg
					bound.Username, bound.Password = creds.Username, string(creds.Password.Bytes())
					return NewRedfishUserManager(&bound, nil)
				},
				Generate: func() (Secret, error) { return NewSecretFromString(pending), nil },
				Logger:   slog.New(slog.NewTextHandler(&logged, nil)),
			})
			if err != nil {
				t.Fatal(err)
			}
			err = e.RotateOnce(context.Background(), simName, cfg, 2)
			if fmt.Sprintf("%T", err) != fmt.Sprintf("%T", tc.err) {
				t.Errorf("RotateOnce = %T %v, want %T", err, err, tc.err)
			}
			got, getErr := store.Get(context.Background(), simName)
			if getErr != nil {
				t.Fatal(getErr)
			}
			defer got.Destroy()
			if recordText(got) != tc.want {
				t.Errorf("record = %q, want %q", recordText(got), tc.want)
			}
			for chain := err; chain != nil; chain = errors.Unwrap(chain) {
				wantNoPassword(t, chain.Error(), pending, simCurrentPW)
			}
			wantNoPassword(t, logged.String(), pending, simCurrentPW)
		})
	}
}

// wantNoPassword fails the test when text holds one of the passwords, as it
// is or as a quoted form writes it.
func wantNoPassword(t *testing.T, text string, passwords ...string) {
	t.Helper()
	text = strings.ReplaceAll(text, `\`, "")
	for _, pw := range passwords {
		if strings.Contains(text, pw) {
			t.Errorf("%q holds a password", text)
		}
	}
}

func TestWithoutPasswords(t *testing.T) {
	next := NewCredentialsFromStrings("u", `a"b`)
	defer next.Destroy()
	current := NewCredentialsFromStrings("u", "E")
	defer current.Destroy()
	empty := NewCredentialsFromStrings("u", "")
	defer empty.Destroy()

	clean := errors.New("no route")
	if got := withoutPasswords(clean, next, current, empty); got != clean {
		t.Errorf("an error without a password = %v, want it unchanged", got)
	}
	got := withoutPasswords(errors.New(`raw a"b, quoted a\"b, current E`), next, current, empty)
	if want := "raw [REDACTED], quoted [REDACTED], current [REDACTED]"; got.Error() != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestCredentialRecord_PendingRoundTrip(t *testing.T) {
	creds := NewCredentialsFromStrings(simUser, simCurrentPW)
	creds.Controller = simController
	creds.Pending = NewSecretFromString(simPendingPW)
	defer creds.Destroy()
	blob, err := MarshalCredentials(creds)
	if err != nil {
		t.Fatal(err)
	}
	got, err := UnmarshalCredentials(blob)
	if err != nil {
		t.Fatal(err)
	}
	defer got.Destroy()
	if want := simCurrentPW + "/" + simPendingPW; recordText(got) != want || got.Username != simUser || got.Controller != simController {
		t.Errorf("read %q of %q on %q, want %q", recordText(got), got.Username, got.Controller, want)
	}

	clone := got.Clone()
	if clone.Pending == nil || string(clone.Pending.Bytes()) != simPendingPW {
		t.Fatal("the clone lost the pending password")
	}
	clone.Destroy()
	if clone.Pending.IsAlive() {
		t.Error("Destroy left the pending password in memory")
	}
	if !got.Pending.IsAlive() {
		t.Error("destroying the clone destroyed the source's pending password")
	}

	t.Run("a record without a pending field", func(t *testing.T) {
		const stored = `{"username":"ADMIN","password":"CURRENT_PW","controller":"192.0.2.10:443"}`
		old, err := UnmarshalCredentials([]byte(stored))
		if err != nil {
			t.Fatal(err)
		}
		defer old.Destroy()
		if old.Pending != nil || string(old.Password.Bytes()) != simCurrentPW {
			t.Errorf("read %q, want only the current password", recordText(old))
		}
		blob, err := MarshalCredentials(old)
		if err != nil {
			t.Fatal(err)
		}
		if string(blob) != stored {
			t.Errorf("written back as %s, want %s", blob, stored)
		}
	})

	t.Run("an unusable pending password is not written", func(t *testing.T) {
		for name, pending := range map[string]Secret{"empty": NewSecret(nil), "destroyed": clone.Pending} {
			bad := NewCredentialsFromStrings(simUser, simCurrentPW)
			bad.Pending = pending
			if _, err := MarshalCredentials(bad); err == nil {
				t.Errorf("%s: the record was written without its pending password", name)
			}
			bad.Destroy()
		}
	})
}
