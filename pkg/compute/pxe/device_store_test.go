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

package pxe

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

// memDeviceKV is an in-process DeviceKV for the durable device store tests.
// It serialises every call on one mutex, the same atomicity a single-process
// qrdb AtomicKVStore gives, so the CAS tests exercise the store's logic and not
// a racy fake.
type memDeviceKV struct {
	mu   sync.Mutex
	data map[string][]byte
}

func newMemDeviceKV() *memDeviceKV {
	return &memDeviceKV{data: make(map[string][]byte)}
}

func (m *memDeviceKV) Get(_ context.Context, key string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.data[key]
	if !ok {
		return nil, nil
	}
	return append([]byte(nil), v...), nil
}

func (m *memDeviceKV) Delete(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.data, key)
	return nil
}

func (m *memDeviceKV) Scan(_ context.Context, prefix string, fn func(key string, value []byte) error) error {
	m.mu.Lock()
	snapshot := make(map[string][]byte)
	for k, v := range m.data {
		if strings.HasPrefix(k, prefix) {
			snapshot[k] = append([]byte(nil), v...)
		}
	}
	m.mu.Unlock()
	for k, v := range snapshot {
		if err := fn(k, v); err != nil {
			return err
		}
	}
	return nil
}

func (m *memDeviceKV) PutIfAbsent(_ context.Context, key string, value []byte) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.data[key]; ok {
		return false, nil
	}
	m.data[key] = append([]byte(nil), value...)
	return true, nil
}

func (m *memDeviceKV) CompareAndSwap(_ context.Context, key string, expected, next []byte) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.data[key]
	if !ok || !bytes.Equal(cur, expected) {
		return false, nil
	}
	m.data[key] = append([]byte(nil), next...)
	return true, nil
}

func (m *memDeviceKV) CompareAndDelete(_ context.Context, key string, expected []byte) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.data[key]
	if !ok || !bytes.Equal(cur, expected) {
		return false, nil
	}
	delete(m.data, key)
	return true, nil
}

func newTestDevice(id, mac string) *PXEDevice {
	return &PXEDevice{
		ID:       id,
		MAC:      mac,
		State:    StateDiscovered,
		TenantID: "system",
	}
}

// TestDeviceStore_SurvivesRestart rebuilds the store on the same KV (a
// simulated restart) and expects every device with the same state and version.
func TestDeviceStore_SurvivesRestart(t *testing.T) {
	ctx := context.Background()
	kv := newMemDeviceKV()

	s1, err := newDeviceStore(kv)
	if err != nil {
		t.Fatalf("newDeviceStore: %v", err)
	}
	dev := newTestDevice("dev-1", "aa:bb:cc:dd:ee:01")
	if err := s1.Create(ctx, dev); err != nil {
		t.Fatalf("Create: %v", err)
	}
	next := *dev
	next.State = StateBooting
	if err := s1.CompareAndSwap(ctx, &next, dev.Version); err != nil {
		t.Fatalf("CompareAndSwap: %v", err)
	}

	s2, err := newDeviceStore(kv)
	if err != nil {
		t.Fatalf("newDeviceStore (restart): %v", err)
	}
	got, err := s2.Get(ctx, "dev-1")
	if err != nil {
		t.Fatalf("Get after restart: %v", err)
	}
	if got.State != StateBooting || got.Version != next.Version || got.Version != 2 {
		t.Fatalf("after restart: state=%q version=%d, want %q version 2", got.State, got.Version, StateBooting)
	}
	byMAC, err := s2.GetByMAC(ctx, "AA:BB:CC:DD:EE:01")
	if err != nil {
		t.Fatalf("GetByMAC after restart: %v", err)
	}
	if byMAC.ID != "dev-1" {
		t.Fatalf("GetByMAC returned %q, want dev-1", byMAC.ID)
	}
	all, err := s2.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(all) != 1 {
		t.Fatalf("List returned %d devices, want 1", len(all))
	}
}

// TestDeviceStore_ConcurrentCASOneWins runs two transitions from one version:
// exactly one succeeds and the other gets a version conflict.
func TestDeviceStore_ConcurrentCASOneWins(t *testing.T) {
	ctx := context.Background()
	s, err := newDeviceStore(newMemDeviceKV())
	if err != nil {
		t.Fatalf("newDeviceStore: %v", err)
	}
	dev := newTestDevice("dev-2", "aa:bb:cc:dd:ee:02")
	if err := s.Create(ctx, dev); err != nil {
		t.Fatalf("Create: %v", err)
	}

	states := []ProvisioningState{StateBooting, StateFailed}
	errs := make([]error, len(states))
	var start, wg sync.WaitGroup
	start.Add(1)
	for i, st := range states {
		wg.Add(1)
		go func(i int, st ProvisioningState) {
			defer wg.Done()
			next := *dev
			next.State = st
			start.Wait()
			errs[i] = s.CompareAndSwap(ctx, &next, 1)
		}(i, st)
	}
	start.Done()
	wg.Wait()

	var ok, conflict int
	for _, e := range errs {
		var vc ErrVersionConflict
		switch {
		case e == nil:
			ok++
		case errors.As(e, &vc):
			conflict++
		default:
			t.Fatalf("unexpected error: %v", e)
		}
	}
	if ok != 1 || conflict != 1 {
		t.Fatalf("got %d successes and %d conflicts, want 1 and 1", ok, conflict)
	}
	got, err := s.Get(ctx, "dev-2")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.Version != 2 {
		t.Fatalf("version = %d, want 2", got.Version)
	}
}

// TestDeviceStore_DuplicateMACRefused expects a second device with the same
// MAC (in any spelling) to be refused and the first to stay intact.
func TestDeviceStore_DuplicateMACRefused(t *testing.T) {
	ctx := context.Background()
	s, err := newDeviceStore(newMemDeviceKV())
	if err != nil {
		t.Fatalf("newDeviceStore: %v", err)
	}
	if err := s.Create(ctx, newTestDevice("dev-3", "aa:bb:cc:dd:ee:03")); err != nil {
		t.Fatalf("Create: %v", err)
	}
	err = s.Create(ctx, newTestDevice("dev-4", "AA-BB-CC-DD-EE-03"))
	var exists ErrDeviceAlreadyExists
	if !errors.As(err, &exists) {
		t.Fatalf("duplicate MAC: got %v, want ErrDeviceAlreadyExists", err)
	}
	if _, err := s.Get(ctx, "dev-4"); err == nil {
		t.Fatal("dev-4 stored despite duplicate MAC")
	}
	// The same ID under a new MAC is refused too, and leaves no MAC claim.
	err = s.Create(ctx, newTestDevice("dev-3", "aa:bb:cc:dd:ee:04"))
	if !errors.As(err, &exists) {
		t.Fatalf("duplicate ID: got %v, want ErrDeviceAlreadyExists", err)
	}
	if err := s.Create(ctx, newTestDevice("dev-5", "aa:bb:cc:dd:ee:04")); err != nil {
		t.Fatalf("MAC claim leaked by refused create: %v", err)
	}
}

// TestDeviceStore_DeleteReleasesMAC expects Delete to free the MAC for reuse.
func TestDeviceStore_DeleteReleasesMAC(t *testing.T) {
	ctx := context.Background()
	s, err := newDeviceStore(newMemDeviceKV())
	if err != nil {
		t.Fatalf("newDeviceStore: %v", err)
	}
	if err := s.Create(ctx, newTestDevice("dev-6", "aa:bb:cc:dd:ee:06")); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := s.Delete(ctx, "dev-6"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	var nf ErrDeviceNotFound
	if _, err := s.GetByMAC(ctx, "aa:bb:cc:dd:ee:06"); !errors.As(err, &nf) {
		t.Fatalf("GetByMAC after delete: got %v, want ErrDeviceNotFound", err)
	}
	if err := s.Create(ctx, newTestDevice("dev-7", "aa:bb:cc:dd:ee:06")); err != nil {
		t.Fatalf("re-create on released MAC: %v", err)
	}
}

// TestDeviceStore_ReclaimsOrphanMACClaim seeds a MAC claim whose device record
// is missing (a writer stopped between claim and record) and checks that a
// Create for that MAC takes the claim over.
func TestDeviceStore_ReclaimsOrphanMACClaim(t *testing.T) {
	ctx := context.Background()
	kv := newMemDeviceKV()
	mac := "aa:bb:cc:dd:ee:08"
	kv.data[macKey(mac)] = claimValue("dev-crashed", time.Now().Add(-2*defaultMACClaimLease))
	s, err := newDeviceStore(kv)
	if err != nil {
		t.Fatalf("newDeviceStore: %v", err)
	}
	if err := s.Create(ctx, newTestDevice("dev-8", mac)); err != nil {
		t.Fatalf("Create on orphan MAC claim: %v", err)
	}
	got, err := s.GetByMAC(ctx, mac)
	if err != nil {
		t.Fatalf("GetByMAC: %v", err)
	}
	if got.ID != "dev-8" {
		t.Fatalf("GetByMAC: got ID %q, want dev-8", got.ID)
	}
	// A live claim is still refused.
	var exists ErrDeviceAlreadyExists
	if err := s.Create(ctx, newTestDevice("dev-9", mac)); !errors.As(err, &exists) {
		t.Fatalf("Create on live MAC claim: got %v, want ErrDeviceAlreadyExists", err)
	}
}

// failMACReleaseKV fails the first CompareAndDelete on a MAC claim key.
type failMACReleaseKV struct {
	*memDeviceKV
	failed bool
}

func (f *failMACReleaseKV) CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error) {
	if !f.failed && strings.HasPrefix(key, pxeMACKeyPrefix) {
		f.failed = true
		return false, errors.New("injected release failure")
	}
	return f.memDeviceKV.CompareAndDelete(ctx, key, expected)
}

// TestDeviceStore_FailedMACReleaseRecovers checks that a Delete whose MAC
// release fails does not leave the MAC unregisterable.
func TestDeviceStore_FailedMACReleaseRecovers(t *testing.T) {
	ctx := context.Background()
	kv := &failMACReleaseKV{memDeviceKV: newMemDeviceKV()}
	s, err := newDeviceStore(kv)
	if err != nil {
		t.Fatalf("newDeviceStore: %v", err)
	}
	mac := "aa:bb:cc:dd:ee:0a"
	if err := s.Create(ctx, newTestDevice("dev-10", mac)); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := s.Delete(ctx, "dev-10"); err == nil {
		t.Fatal("Delete: want the injected release error, got nil")
	}
	if !kv.failed {
		t.Fatal("the MAC release failure was not injected")
	}
	// The claim left behind is reclaimed once its lease has run out.
	s.now = func() time.Time { return time.Now().Add(2 * defaultMACClaimLease) }
	if err := s.Create(ctx, newTestDevice("dev-11", mac)); err != nil {
		t.Fatalf("Create after failed MAC release: %v", err)
	}
}

// pauseRecordKV pauses the first device-record PutIfAbsent: it signals
// reached once the writer's MAC claim is in, then waits for release.
type pauseRecordKV struct {
	*memDeviceKV
	once    sync.Once
	reached chan struct{}
	release chan struct{}
}

func newPauseRecordKV(kv *memDeviceKV) *pauseRecordKV {
	return &pauseRecordKV{memDeviceKV: kv, reached: make(chan struct{}), release: make(chan struct{})}
}

func (p *pauseRecordKV) PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error) {
	if strings.HasPrefix(key, pxeDeviceKeyPrefix) {
		p.once.Do(func() {
			close(p.reached)
			<-p.release
		})
	}
	return p.memDeviceKV.PutIfAbsent(ctx, key, value)
}

// recordsWithMAC counts the device records in kv that carry mac.
func recordsWithMAC(t *testing.T, kv *memDeviceKV, mac string) []string {
	t.Helper()
	kv.mu.Lock()
	defer kv.mu.Unlock()
	var ids []string
	for key, body := range kv.data {
		if !strings.HasPrefix(key, pxeDeviceKeyPrefix) {
			continue
		}
		var rec PXEDevice
		if err := json.Unmarshal(body, &rec); err != nil {
			t.Fatalf("decode %s: %v", key, err)
		}
		if rec.MAC == mac {
			ids = append(ids, rec.ID)
		}
	}
	return ids
}

// TestDeviceStore_InFlightClaimNotReclaimed is the review's race: store A
// has claimed the MAC but not yet written its record when store B, on the
// same KV, creates a device with the same MAC. B must not take A's claim.
func TestDeviceStore_InFlightClaimNotReclaimed(t *testing.T) {
	ctx := context.Background()
	mem := newMemDeviceKV()
	pause := newPauseRecordKV(mem)
	a, err := newDeviceStore(pause)
	if err != nil {
		t.Fatalf("newDeviceStore A: %v", err)
	}
	b, err := newDeviceStore(mem)
	if err != nil {
		t.Fatalf("newDeviceStore B: %v", err)
	}
	mac := "aa:bb:cc:dd:ee:0b"
	done := make(chan error, 1)
	go func() { done <- a.Create(ctx, newTestDevice("dev-a", mac)) }()
	<-pause.reached

	var exists ErrDeviceAlreadyExists
	if err := b.Create(ctx, newTestDevice("dev-b", mac)); !errors.As(err, &exists) {
		close(pause.release)
		<-done
		t.Fatalf("B Create during A's in-flight claim: got %v, want ErrDeviceAlreadyExists", err)
	}
	close(pause.release)
	if err := <-done; err != nil {
		t.Fatalf("A Create: %v", err)
	}
	if ids := recordsWithMAC(t, mem, mac); len(ids) != 1 || ids[0] != "dev-a" {
		t.Fatalf("records with MAC %s: got %v, want [dev-a]", mac, ids)
	}
	got, err := b.GetByMAC(ctx, mac)
	if err != nil {
		t.Fatalf("GetByMAC: %v", err)
	}
	if got.ID != "dev-a" {
		t.Fatalf("GetByMAC: got ID %q, want dev-a", got.ID)
	}
}

// TestDeviceStore_OrphanClaimLease: an orphan claim (no record) younger
// than the lease is refused; once older it is reclaimed.
func TestDeviceStore_OrphanClaimLease(t *testing.T) {
	ctx := context.Background()
	kv := newMemDeviceKV()
	mac := "aa:bb:cc:dd:ee:0c"
	t0 := time.Unix(1_700_000_000, 0)
	kv.data[macKey(mac)] = claimValue("dev-orphan", t0)
	s, err := newDeviceStore(kv)
	if err != nil {
		t.Fatalf("newDeviceStore: %v", err)
	}
	s.now = func() time.Time { return t0.Add(defaultMACClaimLease / 2) }
	var exists ErrDeviceAlreadyExists
	if err := s.Create(ctx, newTestDevice("dev-12", mac)); !errors.As(err, &exists) {
		t.Fatalf("Create on fresh orphan claim: got %v, want ErrDeviceAlreadyExists", err)
	}
	s.now = func() time.Time { return t0.Add(defaultMACClaimLease + time.Second) }
	if err := s.Create(ctx, newTestDevice("dev-12", mac)); err != nil {
		t.Fatalf("Create on expired orphan claim: %v", err)
	}
	got, err := s.GetByMAC(ctx, mac)
	if err != nil {
		t.Fatalf("GetByMAC: %v", err)
	}
	if got.ID != "dev-12" {
		t.Fatalf("GetByMAC: got ID %q, want dev-12", got.ID)
	}
}

// TestDeviceStore_SlowWriterLosesTakenOverClaim: A stalls past its lease
// before writing its record, B reclaims the MAC, and A's record write is
// then undone so only B holds the MAC.
func TestDeviceStore_SlowWriterLosesTakenOverClaim(t *testing.T) {
	ctx := context.Background()
	mem := newMemDeviceKV()
	pause := newPauseRecordKV(mem)
	a, err := newDeviceStore(pause)
	if err != nil {
		t.Fatalf("newDeviceStore A: %v", err)
	}
	b, err := newDeviceStore(mem)
	if err != nil {
		t.Fatalf("newDeviceStore B: %v", err)
	}
	b.now = func() time.Time { return time.Now().Add(2 * defaultMACClaimLease) }
	mac := "aa:bb:cc:dd:ee:0d"
	done := make(chan error, 1)
	go func() { done <- a.Create(ctx, newTestDevice("dev-slow", mac)) }()
	<-pause.reached

	if err := b.Create(ctx, newTestDevice("dev-fast", mac)); err != nil {
		close(pause.release)
		<-done
		t.Fatalf("B Create on expired claim: %v", err)
	}
	close(pause.release)
	var exists ErrDeviceAlreadyExists
	if err := <-done; !errors.As(err, &exists) {
		t.Fatalf("A Create after takeover: got %v, want ErrDeviceAlreadyExists", err)
	}
	if ids := recordsWithMAC(t, mem, mac); len(ids) != 1 || ids[0] != "dev-fast" {
		t.Fatalf("records with MAC %s: got %v, want [dev-fast]", mac, ids)
	}
	var nf ErrDeviceNotFound
	if _, err := b.Get(ctx, "dev-slow"); !errors.As(err, &nf) {
		t.Fatalf("Get dev-slow: got %v, want ErrDeviceNotFound", err)
	}
	slow := newTestDevice("dev-slow", mac)
	for _, key := range indexKeys(slow) {
		if v, _ := mem.Get(ctx, key); v != nil {
			t.Fatalf("index entry %s of the removed record is left", key)
		}
	}
	got, err := b.GetByMAC(ctx, mac)
	if err != nil {
		t.Fatalf("GetByMAC: %v", err)
	}
	if got.ID != "dev-fast" {
		t.Fatalf("GetByMAC: got ID %q, want dev-fast", got.ID)
	}
}

func TestNewDeviceStore_NilKV(t *testing.T) {
	if _, err := newDeviceStore(nil); err == nil {
		t.Fatal("newDeviceStore(nil) returned no error")
	}
}
