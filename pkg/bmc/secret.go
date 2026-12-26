package bmc

import (
	"errors"
	"sync"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/secure"
)

// Secret is the locked-memory secret pkg/bmc carries for passwords, keys
// and tokens. It names only the methods pkg/bmc calls, so the core's
// *memguard.MemoryEnclave satisfies it and core callers pass enclaves in
// unchanged, while pkg/bmc itself imports no core package.
type Secret interface {
	// Bytes returns the plaintext (nil once destroyed). The caller must
	// not retain or modify it. The view is borrowed: nothing keeps a
	// concurrent Destroy from wiping it after Bytes returns, so a caller
	// that may race a Destroy uses Open.
	Bytes() []byte
	// Open invokes fn with a borrowed view of the plaintext.
	Open(fn func([]byte) error) error
	// Size is the plaintext length, 0 once destroyed.
	Size() int
	// IsAlive reports whether the plaintext is still held.
	IsAlive() bool
	// Destroy wipes and frees the plaintext; safe to call more than once.
	Destroy()
}

// ErrSecretDestroyed is returned by Open on a destroyed secret.
var ErrSecretDestroyed = errors.New("bmc: secret is destroyed")

// redactedSecret is what String prints, so logging a secret never leaks it.
const redactedSecret = "[REDACTED]"

// lockedSecret is pkg/bmc's Secret on a secure.Buffer, with the same
// semantics as the core's memguard enclave: an empty value is alive with no
// buffer, and a value whose buffer could not be locked is born dead.
//
// mu guards every field but lockErr, which is set at construction and never
// changes. No method holds mu while it runs caller code: Open counts itself
// in opens and releases mu before it calls its function, and Destroy sets
// destroying and waits on idle until opens is zero before it wipes the
// buffer. So a function passed to Open may call IsAlive, Size and Bytes even
// while a Destroy waits for it, and they describe the plaintext as still
// held until it is wiped. An Open that starts after a Destroy has started
// returns ErrSecretDestroyed. A function passed to Open must not call
// Destroy on the same secret: Destroy would wait for the function itself.
type lockedSecret struct {
	mu         sync.Mutex
	idle       *sync.Cond // on mu; signalled when opens falls to zero
	opens      int        // Opens whose function is running
	buf        *secure.Buffer
	alive      bool
	destroying bool // a Destroy has started: no new Open
	destroyed  bool // the plaintext is wiped
	lockErr    error
}

// newLockedSecret returns a live secret on buf (nil for an empty value).
func newLockedSecret(buf *secure.Buffer) *lockedSecret {
	s := &lockedSecret{buf: buf, alive: true}
	s.idle = sync.NewCond(&s.mu)
	return s
}

// newLockedBuffer copies b into a locked buffer and wipes b; tests replace
// it to simulate a lock failure.
var newLockedBuffer = secure.NewBufferFromBytes

// NewSecret moves b into a locked buffer and wipes b. When the buffer
// cannot be locked, b is still wiped and the returned secret is dead: Open
// reports the lock error and IsAlive is false.
func NewSecret(b []byte) Secret {
	if len(b) == 0 {
		return newLockedSecret(nil)
	}
	buf, err := newLockedBuffer(b)
	if err != nil {
		clear(b)
		s := newLockedSecret(nil)
		s.alive = false
		s.lockErr = errors.Join(errors.New("bmc: lock secret"), err)
		return s
	}
	return newLockedSecret(buf)
}

// NewSecretFromString is NewSecret on the bytes of s.
func NewSecretFromString(s string) Secret {
	return NewSecret([]byte(s))
}

// isAlive is IsAlive for a caller that holds mu.
func (s *lockedSecret) isAlive() bool {
	return s.alive && !s.destroyed
}

func (s *lockedSecret) IsAlive() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.isAlive()
}

// Bytes returns a borrowed view of the plaintext. The lock is released when
// Bytes returns, so nothing keeps a concurrent Destroy from wiping the view
// while the caller still reads it: a caller that may race a Destroy uses
// Open instead.
func (s *lockedSecret) Bytes() []byte {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.isAlive() {
		return nil
	}
	if s.buf == nil {
		return []byte{}
	}
	return s.buf.Bytes()
}

// Open runs fn with a borrowed view of the plaintext. A concurrent Destroy
// waits for fn, so fn always sees intact bytes. No lock is held while fn
// runs: fn may call IsAlive, Size and Bytes, but not Destroy.
func (s *lockedSecret) Open(fn func([]byte) error) error {
	if s == nil {
		return ErrSecretDestroyed
	}
	view, err := s.beginOpen()
	if err != nil {
		return err
	}
	defer s.endOpen()
	return fn(view)
}

// beginOpen counts a running Open and returns its view of the plaintext, or
// the reason the secret cannot be opened.
func (s *lockedSecret) beginOpen() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lockErr != nil {
		return nil, s.lockErr
	}
	if s.destroying || !s.isAlive() {
		return nil, ErrSecretDestroyed
	}
	s.opens++
	if s.buf == nil {
		return []byte{}, nil
	}
	return s.buf.Bytes(), nil
}

// endOpen ends an Open that beginOpen counted, waking a waiting Destroy when
// it was the last one.
func (s *lockedSecret) endOpen() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.opens--
	if s.opens == 0 {
		s.idle.Broadcast()
	}
}

func (s *lockedSecret) Size() int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.isAlive() || s.buf == nil {
		return 0
	}
	return s.buf.Size()
}

// Destroy refuses every new Open, waits for the running ones to return, then
// wipes and frees the plaintext. When it returns the plaintext is gone, also
// when another Destroy did the wiping.
func (s *lockedSecret) Destroy() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.destroying = true
	for s.opens > 0 {
		s.idle.Wait()
	}
	if s.destroyed {
		return
	}
	s.destroyed = true
	s.alive = false
	if s.buf != nil {
		s.buf.Destroy()
	}
}

// String returns a redacted placeholder, never the plaintext.
func (s *lockedSecret) String() string {
	return redactedSecret
}
