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

package backends

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jeremyhahn/go-luks2/pkg/luks2"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/daemon"
)

// go-luks2 holds its header lock for one call only, so the backend's
// snapshot, AddKey and detectNewSlot sequence must be serialized per volume:
// concurrent enrolments on one volume each get their own keyslot.
func TestLUKSBackend_ConcurrentEnrollmentGetsDistinctSlots(t *testing.T) {
	const n = 4
	device := newLUKSImage(t)
	b := newTestLUKSBackend(t)

	passphrases := make([]string, n)
	slots := make([]int32, n)
	errs := make([]error, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		passphrases[i] = fmt.Sprintf("concurrent-pass-%d", i)
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			res, err := b.EnrollPassphrase(context.Background(), &daemon.LUKSEnrollPassphraseRequest{
				Device:             device,
				ExistingPassphrase: testLUKSPassphrase,
				NewPassphrase:      passphrases[i],
			})
			errs[i] = err
			if res != nil {
				slots[i] = res.Slot
			}
		}(i)
	}
	close(start)
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("EnrollPassphrase %d: %v", i, err)
		}
	}
	ids := keyslotIDs(t, device)
	seen := make(map[int32]int, n)
	for i, slot := range slots {
		if j, dup := seen[slot]; dup {
			t.Fatalf("enrolments %d and %d both reported slot %d (slots %v)", j, i, slot, slots)
		}
		seen[slot] = i
		if !ids[int(slot)] {
			t.Fatalf("enrolment %d reported slot %d, not on the volume (%v)", i, slot, ids)
		}
	}
	for i, p := range passphrases {
		if err := luks2.TestKey(device, []byte(p)); err != nil {
			t.Fatalf("passphrase %d does not open the volume: %v", i, err)
		}
	}
}

func TestLUKSVolumeKey_AliasesShareOneKey(t *testing.T) {
	device := newLUKSImage(t)
	alias := filepath.Join(t.TempDir(), "by-uuid-alias")
	if err := os.Symlink(device, alias); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if got, want := luksVolumeKey(alias), luksVolumeKey(device); got != want {
		t.Fatalf("luksVolumeKey(alias) = %q, luksVolumeKey(device) = %q, want equal", got, want)
	}
}

func TestLUKSBackend_LockDeviceCancelWhileHeld(t *testing.T) {
	device := newLUKSImage(t)
	b := newTestLUKSBackend(t)

	unlock, err := b.lockDevice(context.Background(), device)
	if err != nil {
		t.Fatalf("first lockDevice: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	timer := time.AfterFunc(50*time.Millisecond, cancel)
	defer timer.Stop()
	waiter, err := b.lockDevice(ctx, device)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("waiting lockDevice error = %v, want context.Canceled", err)
	}
	if waiter != nil {
		t.Fatal("waiting lockDevice returned a release after its context ended")
	}

	unlock()
	again, err := b.lockDevice(context.Background(), device)
	if err != nil {
		t.Fatalf("lockDevice after release: %v", err)
	}
	again()
}

// lockEntries returns how many per-volume lock entries the backend holds.
func lockEntries(b *LUKSBackend) int {
	b.locksMu.Lock()
	defer b.locksMu.Unlock()
	return len(b.locks)
}

// TestLUKSBackend_LockDevicePrunesEntries verifies a volume's lock entry
// lives only while a caller holds or waits on it: a release, and a waiter
// whose context ends, leave no entry behind once the last caller is gone.
func TestLUKSBackend_LockDevicePrunesEntries(t *testing.T) {
	device := newLUKSImage(t)
	b := newTestLUKSBackend(t)

	unlock, err := b.lockDevice(context.Background(), device)
	if err != nil {
		t.Fatalf("lockDevice: %v", err)
	}
	if n := lockEntries(b); n != 1 {
		t.Fatalf("entries while held = %d, want 1", n)
	}

	ctx, cancel := context.WithCancel(context.Background())
	timer := time.AfterFunc(50*time.Millisecond, cancel)
	defer timer.Stop()
	if _, err := b.lockDevice(ctx, device); !errors.Is(err, context.Canceled) {
		t.Fatalf("waiting lockDevice error = %v, want context.Canceled", err)
	}
	if n := lockEntries(b); n != 1 {
		t.Fatalf("entries after a cancelled waiter, still held = %d, want 1", n)
	}

	unlock()
	if n := lockEntries(b); n != 0 {
		t.Fatalf("entries after release = %d, want 0", n)
	}

	for i := 0; i < 3; i++ {
		again, err := b.lockDevice(context.Background(), device)
		if err != nil {
			t.Fatalf("lockDevice round %d: %v", i, err)
		}
		again()
	}
	if n := lockEntries(b); n != 0 {
		t.Errorf("entries after repeated lock/release = %d, want 0", n)
	}

	done, cancelDone := context.WithCancel(context.Background())
	cancelDone()
	if _, err := b.lockDevice(done, device); !errors.Is(err, context.Canceled) {
		t.Fatalf("lockDevice on an ended context = %v, want context.Canceled", err)
	}
	if n := lockEntries(b); n != 0 {
		t.Errorf("entries after an ended context = %d, want 0", n)
	}
}

// TestLUKSBackend_LockDeviceEntryKeptForWaiter verifies the entry outlives
// its holder's release while another caller waits, so the waiter and the
// next caller serialize on one lock.
func TestLUKSBackend_LockDeviceEntryKeptForWaiter(t *testing.T) {
	device := newLUKSImage(t)
	b := newTestLUKSBackend(t)

	synctest.Test(t, func(t *testing.T) {
		unlock, err := b.lockDevice(context.Background(), device)
		if err != nil {
			t.Fatalf("lockDevice: %v", err)
		}
		got := make(chan func(), 1)
		go func() {
			w, werr := b.lockDevice(context.Background(), device)
			if werr != nil {
				t.Errorf("waiter lockDevice: %v", werr)
				got <- nil
				return
			}
			got <- w
		}()
		synctest.Wait() // the waiter is blocked on the volume's lock
		b.locksMu.Lock()
		refs := 0
		for _, l := range b.locks {
			refs = l.refs
		}
		b.locksMu.Unlock()
		if refs != 2 {
			t.Fatalf("waiter never queued (refs = %d)", refs)
		}

		unlock()
		w := <-got
		if w == nil {
			t.FailNow()
		}
		if n := lockEntries(b); n != 1 {
			t.Fatalf("entries while the waiter holds = %d, want 1", n)
		}
		w()
		if n := lockEntries(b); n != 0 {
			t.Errorf("entries after the waiter's release = %d, want 0", n)
		}
	})
}

// TestLUKSBackend_LockDeviceAcrossBackends stands two backends sharing one
// lock directory in for two processes: the second backend must wait for the
// first one's per-volume lock file, not only for its own in-process lock.
func TestLUKSBackend_LockDeviceAcrossBackends(t *testing.T) {
	device := newLUKSImage(t)
	dir := t.TempDir()
	a := newTestLUKSBackend(t, WithLUKSLockDir(dir))
	b := newTestLUKSBackend(t, WithLUKSLockDir(dir))

	unlock, err := a.lockDevice(context.Background(), device)
	if err != nil {
		t.Fatalf("backend a lockDevice: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	timer := time.AfterFunc(50*time.Millisecond, cancel)
	defer timer.Stop()
	waiter, err := b.lockDevice(ctx, device)
	if !errors.Is(err, context.Canceled) {
		if waiter != nil {
			waiter()
		}
		unlock()
		t.Fatalf("backend b lockDevice while a holds it: error = %v, want context.Canceled", err)
	}
	if waiter != nil {
		t.Fatal("backend b lockDevice returned a release after its context ended")
	}

	unlock()
	again, err := b.lockDevice(context.Background(), device)
	if err != nil {
		t.Fatalf("backend b lockDevice after a released: %v", err)
	}
	again()
}

// TestLUKSBackend_LockFileIsNotTheDevice checks the lock file is separate
// from the device: go-luks2 flocks the device itself (LOCK_NB) on every call,
// so holding our lock must leave luks2 calls on the device working.
func TestLUKSBackend_LockFileIsNotTheDevice(t *testing.T) {
	device := newLUKSImage(t)
	a := newTestLUKSBackend(t, WithLUKSLockDir(t.TempDir()))

	unlock, err := a.lockDevice(context.Background(), device)
	if err != nil {
		t.Fatalf("lockDevice: %v", err)
	}
	defer unlock()

	if _, err := luks2.ListKeyslots(device); err != nil {
		t.Fatalf("luks2.ListKeyslots with the volume lock held: %v", err)
	}
}

func TestLUKSBackend_LockRefusesUnsafeLockPaths(t *testing.T) {
	const key = "/dev/unsafe-lock-test"

	t.Run("group-writable directory", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Chmod(dir, 0o770); err != nil {
			t.Fatal(err)
		}
		b := newTestLUKSBackend(t, WithLUKSLockDir(dir))
		if f, err := b.lockVolumeFile(context.Background(), key); err == nil {
			_ = f.Close()
			t.Fatal("lockVolumeFile accepted a group-writable lock directory")
		}
	})

	t.Run("symlinked directory", func(t *testing.T) {
		link := filepath.Join(t.TempDir(), "locks")
		if err := os.Symlink(t.TempDir(), link); err != nil {
			t.Fatal(err)
		}
		b := newTestLUKSBackend(t, WithLUKSLockDir(link))
		if f, err := b.lockVolumeFile(context.Background(), key); err == nil {
			_ = f.Close()
			t.Fatal("lockVolumeFile accepted a symlinked lock directory")
		}
	})

	t.Run("symlinked lock file", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(t.TempDir(), "target")
		sum := sha256.Sum256([]byte(key))
		if err := os.Symlink(target, filepath.Join(dir, hex.EncodeToString(sum[:])+".lock")); err != nil {
			t.Fatal(err)
		}
		b := newTestLUKSBackend(t, WithLUKSLockDir(dir))
		if f, err := b.lockVolumeFile(context.Background(), key); err == nil {
			_ = f.Close()
			t.Fatal("lockVolumeFile followed a symlinked lock file")
		}
		if _, err := os.Lstat(target); !os.IsNotExist(err) {
			t.Fatalf("symlink target was created: %v", err)
		}
	})

	t.Run("private directory", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		b := newTestLUKSBackend(t, WithLUKSLockDir(dir))
		f, err := b.lockVolumeFile(context.Background(), key)
		if err != nil {
			t.Fatalf("lockVolumeFile: %v", err)
		}
		_ = f.Close()
	})
}
