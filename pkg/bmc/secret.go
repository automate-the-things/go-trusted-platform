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
// mu guards alive, destroyed and buf. Open holds the read lock while its
// function runs and Destroy takes the write lock, so a Destroy waits for
// every running Open and an Open after it returns ErrSecretDestroyed. A
// function passed to Open must not call Destroy or Open on the same secret:
// the first deadlocks, and the second can deadlock behind a waiting Destroy.
// lockErr is set at construction and never changes.
type lockedSecret struct {
	mu        sync.RWMutex
	buf       *secure.Buffer
	alive     bool
	destroyed bool
	lockErr   error
}

// newLockedBuffer copies b into a locked buffer and wipes b; tests replace
// it to simulate a lock failure.
var newLockedBuffer = secure.NewBufferFromBytes

// NewSecret moves b into a locked buffer and wipes b. When the buffer
// cannot be locked, b is still wiped and the returned secret is dead: Open
// reports the lock error and IsAlive is false.
func NewSecret(b []byte) Secret {
	if len(b) == 0 {
		return &lockedSecret{alive: true}
	}
	buf, err := newLockedBuffer(b)
	if err != nil {
		clear(b)
		return &lockedSecret{lockErr: errors.Join(errors.New("bmc: lock secret"), err)}
	}
	return &lockedSecret{buf: buf, alive: true}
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
	s.mu.RLock()
	defer s.mu.RUnlock()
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
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.isAlive() {
		return nil
	}
	if s.buf == nil {
		return []byte{}
	}
	return s.buf.Bytes()
}

// Open runs fn with a borrowed view of the plaintext, holding the read lock
// until fn returns, so a concurrent Destroy waits for fn and fn always sees
// intact bytes.
func (s *lockedSecret) Open(fn func([]byte) error) error {
	if s == nil {
		return ErrSecretDestroyed
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.isAlive() {
		if s.lockErr != nil {
			return s.lockErr
		}
		return ErrSecretDestroyed
	}
	if s.buf == nil {
		return fn([]byte{})
	}
	return fn(s.buf.Bytes())
}

func (s *lockedSecret) Size() int {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.isAlive() || s.buf == nil {
		return 0
	}
	return s.buf.Size()
}

// Destroy wipes and frees the plaintext. It takes the write lock, so it
// waits for every running Open to return.
func (s *lockedSecret) Destroy() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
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
