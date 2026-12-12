package bmc

import (
	"bytes"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/secure"
)

// lockFailedSecret builds a Secret from s through NewSecret with the locked
// buffer failing with lockErr, as an mlock limit would.
func lockFailedSecret(t *testing.T, lockErr error, s string) Secret {
	t.Helper()
	orig := newLockedBuffer
	newLockedBuffer = func([]byte) (*secure.Buffer, error) { return nil, lockErr }
	defer func() { newLockedBuffer = orig }()
	return NewSecret([]byte(s))
}

func TestNewSecret_WipesInput(t *testing.T) {
	b := []byte("hunter2")
	s := NewSecret(b)
	defer s.Destroy()
	if !bytes.Equal(b, make([]byte, len(b))) {
		t.Fatalf("input not wiped: %q", b)
	}
	if got := string(s.Bytes()); got != "hunter2" {
		t.Fatalf("Bytes = %q, want hunter2", got)
	}
}

// TestNewSecret_LockFailureWipesInputAndIsDead: when the buffer cannot be
// locked, the caller's plaintext is still wiped and the secret is dead,
// with Open reporting the lock error.
func TestNewSecret_LockFailureWipesInputAndIsDead(t *testing.T) {
	lockErr := errors.New("mlock limit")
	orig := newLockedBuffer
	newLockedBuffer = func([]byte) (*secure.Buffer, error) { return nil, lockErr }
	defer func() { newLockedBuffer = orig }()

	b := []byte("hunter2")
	s := NewSecret(b)
	if !bytes.Equal(b, make([]byte, len(b))) {
		t.Fatalf("input not wiped on lock failure: %q", b)
	}
	if s.IsAlive() {
		t.Fatal("IsAlive = true, want false on lock failure")
	}
	if s.Size() != 0 {
		t.Fatalf("Size = %d, want 0", s.Size())
	}
	err := s.Open(func([]byte) error { return nil })
	if !errors.Is(err, lockErr) {
		t.Fatalf("Open err = %v, want the lock error", err)
	}
}
