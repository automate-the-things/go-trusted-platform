package bmc

import (
	"bytes"
	"context"
	"errors"
	"runtime"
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

	// Wait until Destroy is pending on the lock: a pending writer makes
	// TryRLock fail. Without the lock Destroy returns at once instead.
	for {
		select {
		case <-destroyed:
			close(release)
			t.Fatal("Destroy returned while Open was running")
		default:
		}
		if !s.mu.TryRLock() {
			break
		}
		s.mu.RUnlock()
		runtime.Gosched()
	}
	select {
	case <-destroyed:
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
