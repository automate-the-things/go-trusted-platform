package bmc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"runtime"
	"testing"
	"time"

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

// waitDestroying returns once a Destroy of s has started.
func waitDestroying(s *lockedSecret) {
	for {
		s.mu.Lock()
		started := s.destroying
		s.mu.Unlock()
		if started {
			return
		}
		runtime.Gosched()
	}
}

// TestSecret_InspectInOpenWhileDestroyWaits: a function running in Open can
// still call IsAlive, Size and Bytes while a Destroy waits for it, a new
// Open is refused instead of blocking, and both Open and Destroy complete.
func TestSecret_InspectInOpenWhileDestroyWaits(t *testing.T) {
	s := NewSecretFromString("hunter2").(*lockedSecret)
	entered := make(chan struct{})
	opened := make(chan error, 1)
	destroyed := make(chan struct{})

	go func() {
		opened <- s.Open(func([]byte) error {
			close(entered)
			waitDestroying(s)
			if !s.IsAlive() {
				return errors.New("IsAlive = false before the wipe")
			}
			if got := s.Size(); got != len("hunter2") {
				return fmt.Errorf("Size = %d, want %d", got, len("hunter2"))
			}
			if got := string(s.Bytes()); got != "hunter2" {
				return fmt.Errorf("Bytes = %q, want hunter2", got)
			}
			if err := s.Open(func([]byte) error { return nil }); !errors.Is(err, ErrSecretDestroyed) {
				return fmt.Errorf("Open behind a waiting Destroy = %v, want ErrSecretDestroyed", err)
			}
			return nil
		})
	}()
	<-entered
	go func() {
		s.Destroy()
		close(destroyed)
	}()

	timeout := time.After(10 * time.Second)
	select {
	case err := <-opened:
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
	case <-timeout:
		t.Fatal("Open blocked on an inspection while Destroy waited")
	}
	select {
	case <-destroyed:
	case <-timeout:
		t.Fatal("Destroy did not complete after Open returned")
	}
	if s.IsAlive() || s.Size() != 0 || s.Bytes() != nil {
		t.Fatal("the secret still exposes its plaintext after Destroy")
	}
}

// TestSecret_DestroyAfterOpenPanics: an Open whose function panics no longer
// counts as running, so Destroy does not wait for it.
func TestSecret_DestroyAfterOpenPanics(t *testing.T) {
	s := NewSecretFromString("hunter2")
	func() {
		defer func() { _ = recover() }()
		_ = s.Open(func([]byte) error { panic("boom") })
	}()
	destroyed := make(chan struct{})
	go func() {
		s.Destroy()
		close(destroyed)
	}()
	select {
	case <-destroyed:
	case <-time.After(10 * time.Second):
		t.Fatal("Destroy waits for an Open that panicked")
	}
}

// TestSecret_DestroyWaitsForOpen: a Destroy started while an Open runs
// returns only after the function has returned, and the function sees
// intact bytes until then.
func TestSecret_DestroyWaitsForOpen(t *testing.T) {
	s := NewSecretFromString("hunter2").(*lockedSecret)
	entered := make(chan struct{})
	release := make(chan struct{})
	destroyed := make(chan struct{})
	opened := make(chan error, 1)

	go func() {
		opened <- s.Open(func(pw []byte) error {
			close(entered)
			<-release
			if string(pw) != "hunter2" {
				return errors.New("Open saw wiped bytes: " + string(pw))
			}
			return nil
		})
	}()
	<-entered
	go func() {
		s.Destroy()
		close(destroyed)
	}()

	waitDestroying(s)
	select {
	case <-destroyed:
		close(release)
		t.Fatal("Destroy returned while Open was running")
	default:
	}
	close(release)
	if err := <-opened; err != nil {
		t.Fatalf("Open: %v", err)
	}
	<-destroyed
	if s.IsAlive() {
		t.Fatal("IsAlive = true after Destroy")
	}
}

func TestSecret_OpenAfterDestroy(t *testing.T) {
	s := NewSecretFromString("hunter2")
	s.Destroy()
	called := false
	err := s.Open(func([]byte) error { called = true; return nil })
	if !errors.Is(err, ErrSecretDestroyed) {
		t.Fatalf("Open after Destroy = %v, want ErrSecretDestroyed", err)
	}
	if called {
		t.Fatal("Open after Destroy ran its function")
	}
	if s.Bytes() != nil || s.Size() != 0 {
		t.Fatal("a destroyed secret still exposes its plaintext")
	}
	s.Destroy()
}

// TestRedfishClient_CloseDuringRequest runs a Redfish request and Close at
// the same time; under -race it shows Close does not race the request's
// read of the password.
func TestRedfishClient_CloseDuringRequest(t *testing.T) {
	bmc := newRedirectingRedfish(t)
	for range 5 {
		c := bmc.client(t)
		start := make(chan struct{})
		done := make(chan struct{}, 2)
		go func() {
			<-start
			_, _ = c.PowerStatus(context.Background())
			done <- struct{}{}
		}()
		go func() {
			<-start
			_ = c.Close()
			done <- struct{}{}
		}()
		close(start)
		<-done
		<-done
		if c.transport.password.IsAlive() {
			t.Fatal("password alive after Close")
		}
	}
}
