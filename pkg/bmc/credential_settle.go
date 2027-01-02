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
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"log/slog"
	"net/http"
	"sync"
)

// CredentialState is what a CredentialEvent reports about a credential.
type CredentialState string

const (
	// CredentialUncertain means that the record holds the current and the
	// pending password of a rotation that did not finish.
	CredentialUncertain CredentialState = "uncertain"

	// CredentialRefused means that the controller refused both passwords.
	// Nothing signs in to it again until the record changes.
	CredentialRefused CredentialState = "refused"

	// CredentialSettled means that one of the two passwords signed in and is
	// the only one the record holds.
	CredentialSettled CredentialState = "settled"
)

// CredentialEvent names the machine whose credential changed its state. It
// carries no password and no text of the controller.
type CredentialEvent struct {
	// Name is the name the credential is stored under.
	Name string
	// Address is the controller's address.
	Address string
	// ProfileID is the device profile whose operation met the credential.
	ProfileID uint64
	// State is the state the credential has now.
	State CredentialState
}

// SettlerOptions configures a CredentialSettler.
type SettlerOptions struct {
	// Store holds the credentials. Required.
	Store CredentialStore

	// Factory opens the session of a sign-in. Defaults to a session of the
	// config's protocol.
	Factory UserManagerFactory

	// Notify receives every change of state. It runs while the credential is
	// being settled, so it must not block. May be nil.
	Notify func(CredentialEvent)

	// Logger receives the same changes. May be nil.
	Logger *slog.Logger
}

// CredentialSettler is a CredentialStore that also settles an uncertain
// credential: it finds out which of the two passwords of an unfinished
// rotation the controller has.
//
// What it learned from a refusal is kept in memory, bound to the two passwords
// it was learned with, so a refused password is not sent again while the
// record stays as it is and the process runs.
//
// Safe for concurrent use. Settling one name excludes a rotation of it and
// another settling of it in this process.
type CredentialSettler struct {
	CredentialStore

	engine *RotationEngine
	notify func(CredentialEvent)
	key    []byte
	locks  sync.Map // name -> chan struct{} with one slot
	states sync.Map // name -> settleState, used under the name's lock
}

// settleState is what is known about one pair of passwords.
type settleState struct {
	fingerprint    [sha256.Size]byte
	currentRefused bool
	bothRefused    bool
}

// NewCredentialSettler constructs a CredentialSettler from opts. Returns
// ErrInvalidRotationConfig if Store is nil.
func NewCredentialSettler(opts SettlerOptions) (*CredentialSettler, error) {
	factory := opts.Factory
	if factory == nil {
		factory = signInFactory(opts.Logger)
	}
	engine, err := NewRotationEngine(RotationOptions{Store: opts.Store, Factory: factory, Logger: opts.Logger})
	if err != nil {
		return nil, err
	}
	notify := opts.Notify
	if notify == nil {
		notify = func(CredentialEvent) {}
	}
	return &CredentialSettler{
		CredentialStore: opts.Store,
		engine:          engine,
		notify:          notify,
		key:             []byte(rand.Text()),
	}, nil
}

// signInFactory returns the factory that opens a session of the config's
// protocol with the given credentials.
func signInFactory(logger *slog.Logger) UserManagerFactory {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return func(ctx context.Context, cfg *Config, creds *Credentials) (ManagedUserManager, error) {
		signIn := *cfg
		signIn.Username = creds.Username
		if err := creds.Password.Open(func(pw []byte) error {
			signIn.Password = string(pw)
			return nil
		}); err != nil {
			return nil, err
		}
		if signIn.Protocol == ProtocolRedfish {
			return NewRedfishUserManager(&signIn, logger)
		}
		return NewUserManager(ctx, &signIn, logger)
	}
}

// Settle returns the credentials stored under name with nothing pending. cfg
// is the connection config of the controller and profileID the device profile
// the caller works for.
//
// A record with a pending password is settled first: one sign-in with the
// current password and, when that is refused, one with the pending password.
// The one that signs in becomes the current password and the other leaves the
// record, in one write.
//
//   - Both refused: ErrCredentialUncertain with the cause ErrPasswordsRefused,
//     now and on every later call, without another sign-in.
//   - No decision, because the controller cannot be reached or answers
//     something else than a refusal: the error of that sign-in. The record is
//     unchanged and the next call tries that password again.
//   - A rotation of name is running: ErrRotationInProgress.
//   - The store failed: ErrCredentialSettleStore, or ErrCredentialsNotFound
//     when it has no record.
//
// The caller owns the returned credentials and must destroy them.
func (s *CredentialSettler) Settle(ctx context.Context, profileID uint64, name string, cfg *Config) (*Credentials, error) {
	if cfg == nil {
		return nil, ErrNilConfig{}
	}
	unlock, err := s.lock(ctx, name)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if _, busy := rotating.LoadOrStore(name, struct{}{}); busy {
		return nil, ErrRotationInProgress{Name: name}
	}
	defer rotating.Delete(name)

	creds, err := s.Get(ctx, name)
	if errors.As(err, new(ErrCredentialsNotFound)) {
		return nil, err
	}
	if err != nil {
		return nil, s.storeFailed(name, err)
	}
	if creds == nil || creds.Pending == nil {
		return creds, nil
	}
	defer creds.Destroy()

	report := func(state CredentialState) {
		s.engine.log("credential: state changed", "name", name, "profile_id", profileID, "state", string(state))
		s.notify(CredentialEvent{Name: name, Address: cfg.Address, ProfileID: profileID, State: state})
	}
	fingerprint, err := s.fingerprint(creds)
	if err != nil {
		return nil, err
	}
	known, _ := s.states.Load(name)
	state, _ := known.(settleState)
	if state.fingerprint != fingerprint {
		state = settleState{fingerprint: fingerprint}
		s.states.Store(name, state)
		report(CredentialUncertain)
	}
	if state.bothRefused {
		return nil, ErrCredentialUncertain{Name: name, Cause: ErrPasswordsRefused{}}
	}

	// Both share the passwords of creds, which destroys them.
	current := &Credentials{Username: creds.Username, Password: creds.Password, Controller: creds.Controller}
	pending := &Credentials{Username: creds.Username, Password: creds.Pending, Controller: creds.Controller}
	proven := current
	if !state.currentRefused {
		refused, err := s.signIn(ctx, cfg, current, pending)
		if err != nil && !refused {
			return nil, err
		}
		state.currentRefused = refused
		s.states.Store(name, state)
	}
	if state.currentRefused {
		proven = pending
		refused, err := s.signIn(ctx, cfg, pending, current)
		if refused {
			state.bothRefused = true
			s.states.Store(name, state)
			report(CredentialRefused)
			return nil, ErrCredentialUncertain{Name: name, Cause: ErrPasswordsRefused{}}
		}
		if err != nil {
			return nil, err
		}
	}

	settled := proven.Clone()
	if err := settled.checkHeld(); err != nil {
		settled.Destroy()
		return nil, err
	}
	if err := s.engine.finish(ctx, name, proven); err != nil {
		settled.Destroy()
		return nil, s.storeFailed(name, err)
	}
	s.states.Delete(name)
	report(CredentialSettled)
	return settled, nil
}

// lock waits until no other call settles name and returns the function that
// lets the next one in.
func (s *CredentialSettler) lock(ctx context.Context, name string) (func(), error) {
	held, _ := s.locks.LoadOrStore(name, make(chan struct{}, 1))
	slot := held.(chan struct{})
	select {
	case slot <- struct{}{}:
		return func() { <-slot }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// signIn opens one session with creds and reads from the controller. refused
// reports whether the controller refused the password; it is false with an
// error that decides nothing. other is the other password of the record, which
// the error's text must not hold either.
func (s *CredentialSettler) signIn(ctx context.Context, cfg *Config, creds, other *Credentials) (refused bool, err error) {
	mgr, err := s.engine.factory(ctx, cfg, creds)
	if err == nil {
		defer mgr.Close()
		_, err = mgr.MaxUsers(ctx)
	}
	if err == nil {
		return false, nil
	}
	return signInRefused(err), withoutPasswords(err, creds, other)
}

// The RMCP+ status codes (IPMI 2.0, Table 13-15) with which a controller
// refuses the account of a sign-in.
const (
	rakpUnauthorizedName      = 0x0D
	rakpInvalidIntegrityCheck = 0x0F
)

// signInRefused reports whether err says that the controller refused the
// account. Any error it does not know, such as a timeout or a busy
// controller, says nothing about the password.
func signInRefused(err error) bool {
	var handshake ErrRAKPAuthFailed
	if errors.As(err, &handshake) {
		return handshake.wrongPassword ||
			handshake.Code == rakpUnauthorizedName ||
			handshake.Code == rakpInvalidIntegrityCheck
	}
	var request ErrRedfishRequest
	if errors.As(err, &request) {
		return request.StatusCode == http.StatusUnauthorized || request.StatusCode == http.StatusForbidden
	}
	return false
}

// fingerprint returns a digest of the account and its two passwords, keyed
// with a random value of this process.
func (s *CredentialSettler) fingerprint(creds *Credentials) (sum [sha256.Size]byte, err error) {
	mac := hmac.New(sha256.New, s.key)
	write := func(field []byte) error {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(field)))
		mac.Write(size[:])
		mac.Write(field)
		return nil
	}
	_ = write([]byte(creds.Username))
	if err := creds.Password.Open(write); err != nil {
		return sum, err
	}
	if err := creds.Pending.Open(write); err != nil {
		return sum, err
	}
	copy(sum[:], mac.Sum(nil))
	return sum, nil
}

// storeFailed logs the store's error and returns the one for the caller, whose
// text does not repeat it.
func (s *CredentialSettler) storeFailed(name string, cause error) error {
	s.engine.log("credential: store failed while settling", "name", name, "error", cause.Error())
	return ErrCredentialSettleStore{Name: name, Cause: cause}
}
