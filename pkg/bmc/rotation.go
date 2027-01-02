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
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DefaultRotationInterval is the default cadence for scheduled BMC
// password rotation. Matches the ACME 90-day cert rotation cadence so
// credential and certificate lifetimes are correlated and predictable.
const DefaultRotationInterval = 90 * 24 * time.Hour

// DefaultPasswordLength is the default generated password length in
// bytes. 20 bytes is the IPMI 2.0 maximum for the long-form Set User
// Password command; using the full width maximizes entropy.
const DefaultPasswordLength = 20

// passwordAlphabet is the character set used by GenerateRandomPassword.
// Restricted to URL-safe alphanumerics because several BMC firmware
// revisions reject non-alphanumeric characters in passwords (undocumented).
const passwordAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// PasswordGenerator produces fresh password material for rotation. It
// is called once per rotation attempt. Implementations must return
// cryptographically random bytes held in locked memory.
type PasswordGenerator func() (Secret, error)

// UserManagerFactory opens a UserManager session bound to a specific
// set of credentials. A rotation needs two independent sessions, one with
// the current password and one with the new password, so the engine injects
// each set of credentials without mutating the caller's Config.
//
// Every call must open a new session that signs in with creds. A pooled
// client that is already signed in must not be returned: the second session
// is the proof that the controller took the new password. For the same reason
// a factory must fail when it cannot sign in, or return a manager whose
// MaxUsers does.
type UserManagerFactory func(ctx context.Context, cfg *Config, creds *Credentials) (ManagedUserManager, error)

// RotationEngine replaces the password of a BMC account in two phases: the
// new password is stored as pending, set on the controller, proven by a
// sign-in and only then made the current one. The engine is stateless beyond
// its dependencies: what a rotation has not finished is in the stored record.
//
// Safe for concurrent use. Within one process, one rotation of a name runs
// at a time.
type RotationEngine struct {
	store    CredentialStore
	factory  UserManagerFactory
	generate PasswordGenerator
	logger   *slog.Logger
}

// RotationOptions configures a RotationEngine.
type RotationOptions struct {
	// Store is the credential store that will hold the rotated
	// credentials. Required.
	Store CredentialStore

	// Factory opens UserManager sessions bound to explicit
	// credentials. Required.
	Factory UserManagerFactory

	// Generate produces the new password on each rotation. Defaults
	// to GenerateRandomPassword with DefaultPasswordLength bytes.
	Generate PasswordGenerator

	// Logger receives structured rotation events. May be nil.
	Logger *slog.Logger
}

// NewRotationEngine constructs a RotationEngine from opts. Returns
// ErrInvalidRotationConfig if Store or Factory is nil.
func NewRotationEngine(opts RotationOptions) (*RotationEngine, error) {
	if opts.Store == nil {
		return nil, ErrInvalidRotationConfig{Field: "Store", Reason: "required"}
	}
	if opts.Factory == nil {
		return nil, ErrInvalidRotationConfig{Field: "Factory", Reason: "required"}
	}
	gen := opts.Generate
	if gen == nil {
		gen = func() (Secret, error) {
			return GenerateRandomPassword(DefaultPasswordLength)
		}
	}
	return &RotationEngine{
		store:    opts.Store,
		factory:  opts.Factory,
		generate: gen,
		logger:   opts.Logger,
	}, nil
}

// RotateOnce performs a single password rotation for the BMC
// identified by name. cfg is the connection config for the BMC; slot
// is the IPMI user slot (or Redfish account ID) whose password should
// be rotated.
//
// The stored record holds, at every step, the password the controller has:
//
//  1. Read the record. One that holds a pending password is uncertain:
//     answer ErrCredentialUncertain and touch nothing.
//  2. Generate a new password and store it as pending beside the current
//     one, in one write.
//  3. Open a session with the current password, set the new one, and close
//     the session.
//  4. Open a second session with the new password and read from the
//     controller. That sign-in is the only proof that it took the password.
//  5. Store the new password as the current one, with nothing pending.
//
// When no session was opened, or the controller refused the command, the
// pending password is dropped and RotateOnce answers ErrRotationReverted.
// When the command may have reached the controller and there is no proof,
// both passwords stay stored and it answers ErrCredentialUncertain. The same
// holds when the write of step 5, or the one that drops the pending password,
// fails.
//
// A second rotation of the same name in this process answers
// ErrRotationInProgress. Two processes that share one store are not kept
// apart: the store has no conditional write.
func (e *RotationEngine) RotateOnce(ctx context.Context, name string, cfg *Config, slot uint8) error {
	if name == "" {
		return ErrInvalidCredentials{Reason: "empty name"}
	}
	if cfg == nil {
		return ErrNilConfig{}
	}
	if _, busy := rotating.LoadOrStore(name, struct{}{}); busy {
		return ErrRotationInProgress{Name: name}
	}
	defer rotating.Delete(name)

	current, err := e.store.Get(ctx, name)
	if err != nil {
		return err
	}
	defer current.Destroy()
	if current.Pending != nil {
		return ErrCredentialUncertain{Name: name}
	}

	password, err := e.generate()
	if err != nil {
		return ErrRotationGenerate{Cause: err}
	}
	next := &Credentials{Username: current.Username, Password: password, Controller: current.Controller}
	defer next.Destroy()
	if err := next.checkHeld(); err != nil {
		return ErrRotationGenerate{Cause: err}
	}

	both := current.Clone()
	both.Pending = cloneSecret(next.Password)
	if err := e.put(ctx, name, both); err != nil {
		return ErrRotationStoreAhead{Cause: err}
	}
	e.log("rotation: new password stored as pending, applying to BMC", "name", name, "slot", slot)

	mayHold, err := e.applyPassword(ctx, cfg, current, slot, next)
	if err != nil && !mayHold {
		if putErr := e.finish(ctx, name, current); putErr != nil {
			return e.uncertain(name, slot, errors.Join(err, putErr))
		}
		e.log("rotation: nothing changed, pending password dropped",
			"name", name, "slot", slot, "cause", err.Error())
		return ErrRotationReverted{Cause: err}
	}
	if err != nil {
		return e.uncertain(name, slot, err)
	}
	if err := e.verifyPassword(ctx, cfg, current, next); err != nil {
		return e.uncertain(name, slot, err)
	}
	if err := e.finish(ctx, name, next); err != nil {
		return e.uncertain(name, slot, err)
	}
	e.log("rotation: verified", "name", name, "slot", slot)
	return nil
}

// rotating holds the names whose rotation runs in this process, across every
// engine, so that a rotation in progress is not read as an unfinished one.
var rotating sync.Map

// rotationStoreTimeout bounds the store write that ends a rotation, which
// runs on after the caller's context has ended.
const rotationStoreTimeout = 30 * time.Second

// put stores creds, which it owns from here on: the store takes them over
// when the write succeeds, and put destroys them when it does not.
func (e *RotationEngine) put(ctx context.Context, name string, creds *Credentials) error {
	err := creds.checkHeld()
	if err == nil {
		err = e.store.Put(ctx, name, creds)
	}
	if err != nil {
		creds.Destroy()
	}
	return err
}

// finish stores a copy of creds as the record of name, with nothing pending.
// The controller's answer is known by now, so a caller that has gone away
// does not keep the store from learning it.
func (e *RotationEngine) finish(ctx context.Context, name string, creds *Credentials) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rotationStoreTimeout)
	defer cancel()
	if err := e.put(ctx, name, creds.Clone()); err != nil {
		return ErrRotationStoreCurrent{Cause: err}
	}
	return nil
}

// uncertain logs that the rotation of name ended without proof and returns
// the error that says so.
func (e *RotationEngine) uncertain(name string, slot uint8, cause error) error {
	e.log("rotation: not finished, current and pending password kept",
		"name", name, "slot", slot, "cause", cause.Error())
	return ErrCredentialUncertain{Name: name, Cause: cause}
}

// applyPassword sets the password of next on the BMC, in a session
// authenticated with current. On an error, mayHold reports whether the
// controller can have taken the password all the same.
func (e *RotationEngine) applyPassword(ctx context.Context, cfg *Config, current *Credentials, slot uint8, next *Credentials) (mayHold bool, err error) {
	mgr, err := e.factory(ctx, cfg, current)
	if err != nil {
		return false, ErrRotationConnect{Phase: "apply", Cause: withoutPasswords(err, next, current)}
	}
	defer mgr.Close()
	if err := ctx.Err(); err != nil {
		return false, ErrRotationApply{Cause: err}
	}
	// A Redfish manager connects on its first request, so whether a session
	// was opened shows only here.
	var connected atomic.Bool
	traced := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) { connected.Store(true) },
	})
	if err := mgr.SetUserPassword(traced, slot, next.Password); err != nil {
		return !passwordNotTaken(err, connected.Load()), ErrRotationApply{Cause: withoutPasswords(err, next, current)}
	}
	return true, nil
}

// refusedCompletionCodes lists the IPMI completion codes (IPMI 2.0 §5.2,
// Table 5-2) with which a controller says that it did not carry out the
// command. The codes left out say that the answer is missing (0xC3, 0xCE,
// 0xD0 to 0xD2), that the command is a repeat (0xCF), or nothing definite
// (0xFF, and the codes a vendor defines).
var refusedCompletionCodes = map[uint8]struct{}{
	0xC0: {}, // node busy
	0xC1: {}, // invalid command
	0xC2: {}, // command invalid for the LUN
	0xC4: {}, // out of space
	0xC5: {}, // reservation canceled
	0xC6: {}, // request data truncated
	0xC7: {}, // request data length invalid
	0xC8: {}, // request data field length limit exceeded
	0xC9: {}, // parameter out of range
	0xCB: {}, // requested data not present
	0xCC: {}, // invalid data field in request
	0xCD: {}, // command illegal for the sensor or record type
	0xD4: {}, // insufficient privilege level
	0xD5: {}, // not supported in the present state
	0xD6: {}, // sub-function disabled
}

// passwordNotTaken reports whether err, returned by SetUserPassword, proves
// that the controller did not take the password: the command was never sent,
// or the controller refused it. connected says whether an HTTP connection to
// the controller was open. Any error it does not know proves nothing.
func passwordNotTaken(err error, connected bool) bool {
	// A session closed under a running exchange is wrapped in one of these
	// two: the command may have been sent.
	if errors.As(err, new(ErrUDPSend)) || errors.As(err, new(ErrUDPRecv)) {
		return false
	}
	if errors.As(err, new(ErrInvalidConfig)) || errors.As(err, new(ErrSessionClosed)) || errors.As(err, new(errSessionLost)) {
		return true
	}
	var completion ErrCompletionCode
	if errors.As(err, &completion) {
		_, refused := refusedCompletionCodes[completion.Code]
		return refused
	}
	var request ErrRedfishRequest
	if errors.As(err, &request) {
		if request.StatusCode == 0 {
			return !connected
		}
		return request.StatusCode/100 == 4 && request.StatusCode != http.StatusRequestTimeout
	}
	return false
}

// verifyPassword signs in to the BMC with next in a session of its own and
// issues a cheap read to confirm it is accepted.
func (e *RotationEngine) verifyPassword(ctx context.Context, cfg *Config, current, next *Credentials) error {
	mgr, err := e.factory(ctx, cfg, next)
	if err != nil {
		return ErrRotationConnect{Phase: "verify", Cause: withoutPasswords(err, next, current)}
	}
	defer mgr.Close()
	if _, err := mgr.MaxUsers(ctx); err != nil {
		return ErrRotationVerify{Cause: withoutPasswords(err, next, current)}
	}
	return nil
}

// withoutPasswords returns err when its text holds none of the passwords of
// creds, and otherwise an error with that text and each password replaced. A
// controller can repeat the value it refused in the text of its answer. The
// replacement does not wrap err, which would still hand the text out.
func withoutPasswords(err error, creds ...*Credentials) error {
	var pairs []string
	for _, c := range creds {
		// Open fails only on a destroyed secret, which has nothing to hide.
		_ = c.Password.Open(func(pw []byte) error {
			if len(pw) == 0 {
				return nil
			}
			pairs = append(pairs, string(pw), redactedSecret)
			if quoted, err := json.Marshal(string(pw)); err == nil {
				pairs = append(pairs, string(quoted[1:len(quoted)-1]), redactedSecret)
			}
			return nil
		})
	}
	// One pass over the text, so that a short password is not looked for in
	// what replaced another one.
	text := strings.NewReplacer(pairs...).Replace(err.Error())
	if text == err.Error() {
		return err
	}
	return errors.New(text)
}

// log emits a structured log entry if a logger is configured.
func (e *RotationEngine) log(msg string, args ...any) {
	if e.logger != nil {
		e.logger.Info("bmc: "+msg, args...)
	}
}

// GenerateRandomPassword returns n cryptographically random bytes
// drawn from an alphanumeric alphabet, held in a locked memguard
// buffer.
//
// The alphabet restriction guards against firmware that rejects
// special characters in passwords (observed on several X10 ATEN
// revisions). Length is capped at 20 bytes to match the IPMI 2.0
// long-form Set User Password limit.
func GenerateRandomPassword(n int) (Secret, error) {
	if n <= 0 {
		return nil, ErrInvalidRotationConfig{Field: "length", Reason: "must be positive"}
	}
	if n > 20 {
		n = 20
	}
	// Read 2x the required entropy; reject-sample to uniform alphabet.
	out := make([]byte, n)
	alphaLen := byte(len(passwordAlphabet))
	// 256 mod alphaLen → rejection threshold for unbiased sampling.
	// len(passwordAlphabet) = 62, floor(256/62)*62 = 4*62 = 248.
	const ceiling = byte(248)
	buf := make([]byte, 0, n*2)
	written := 0
	for written < n {
		if len(buf) == 0 {
			buf = make([]byte, n*2)
			if _, err := rand.Read(buf); err != nil {
				zero(out)
				zero(buf)
				return nil, ErrRotationGenerate{Cause: err}
			}
		}
		b := buf[0]
		buf = buf[1:]
		if b >= ceiling {
			continue
		}
		out[written] = passwordAlphabet[b%alphaLen]
		written++
	}
	// NewSecret copies out into the locked buffer and wipes out, on a lock
	// failure too.
	return NewSecret(out), nil
}
