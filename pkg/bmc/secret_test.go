package bmc

import (
	"bytes"
	"context"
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

// TestCredentials_LockFailureIsAnErrorOnRead: a record whose password cannot
// be put back in locked memory is a failed read, not credentials without a
// password.
func TestCredentials_LockFailureIsAnErrorOnRead(t *testing.T) {
	lockErr := errors.New("mlock limit")
	store := NewMemoryStore()
	defer store.DestroyAll()
	if err := store.Put(context.Background(), "b1", NewCredentialsFromStrings("operator", "hunter2")); err != nil {
		t.Fatalf("Put: %v", err)
	}

	orig := newLockedBuffer
	newLockedBuffer = func([]byte) (*secure.Buffer, error) { return nil, lockErr }
	defer func() { newLockedBuffer = orig }()

	blob := []byte(`{"username":"operator","password":"hunter2"}`)
	creds, err := UnmarshalCredentials(blob)
	if !errors.Is(err, lockErr) || creds != nil {
		t.Errorf("UnmarshalCredentials = %v, %v; want nil and the lock error", creds, err)
	}
	if !bytes.Equal(blob, make([]byte, len(blob))) {
		t.Error("the stored bytes were not wiped on a lock failure")
	}

	creds, err = store.Get(context.Background(), "b1")
	if !errors.Is(err, lockErr) || creds != nil {
		t.Errorf("MemoryStore.Get = %v, %v; want nil and the lock error", creds, err)
	}

	// A record with an empty password needs no locked memory.
	creds, err = UnmarshalCredentials([]byte(`{"username":"operator","password":""}`))
	if err != nil || !creds.IsAlive() {
		t.Errorf("empty password: %v, %v; want live credentials", creds, err)
	}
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
