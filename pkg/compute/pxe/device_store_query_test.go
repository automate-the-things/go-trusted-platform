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
	"context"
	"sort"
	"strings"
	"sync"
	"testing"
)

// scanRecordingKV records every Scan prefix, so a test can tell an index
// query from a full device scan.
type scanRecordingKV struct {
	*memDeviceKV
	mu       sync.Mutex
	prefixes []string
}

func (r *scanRecordingKV) Scan(ctx context.Context, prefix string, fn func(key string, value []byte) error) error {
	r.mu.Lock()
	r.prefixes = append(r.prefixes, prefix)
	r.mu.Unlock()
	return r.memDeviceKV.Scan(ctx, prefix, fn)
}

func (r *scanRecordingKV) reset() {
	r.mu.Lock()
	r.prefixes = nil
	r.mu.Unlock()
}

func (r *scanRecordingKV) scannedDevices() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range r.prefixes {
		if p == pxeDeviceKeyPrefix {
			return true
		}
	}
	return false
}

func queryIDs(t *testing.T, s *deviceStore, state ProvisioningState, tenant string) []string {
	t.Helper()
	recs, err := s.Query(context.Background(), state, tenant)
	if err != nil {
		t.Fatalf("Query(%q, %q): %v", state, tenant, err)
	}
	ids := make([]string, 0, len(recs))
	for _, rec := range recs {
		if state != "" && rec.State != state {
			t.Fatalf("Query(%q, %q) returned %s in state %s", state, tenant, rec.ID, rec.State)
		}
		ids = append(ids, rec.ID)
	}
	sort.Strings(ids)
	return ids
}

func TestDeviceStore_QueryUsesStateAndTenantIndexes(t *testing.T) {
	ctx := context.Background()
	kv := &scanRecordingKV{memDeviceKV: newMemDeviceKV()}
	s, err := newDeviceStore(kv)
	if err != nil {
		t.Fatalf("newDeviceStore: %v", err)
	}
	a := newTestDevice("dev-a", "aa:bb:cc:00:00:0a")
	b := newTestDevice("dev-b", "aa:bb:cc:00:00:0b")
	b.State, b.TenantID = StateBooting, "t1"
	c := newTestDevice("dev-c", "aa:bb:cc:00:00:0c")
	c.TenantID = "t1"
	for _, d := range []*PXEDevice{a, b, c} {
		if err := s.Create(ctx, d); err != nil {
			t.Fatalf("Create %s: %v", d.ID, err)
		}
	}
	// dev-a moves discovered -> booting; its old state index entry must go.
	next := *a
	next.State = StateBooting
	if err := s.CompareAndSwap(ctx, &next, a.Version); err != nil {
		t.Fatalf("CompareAndSwap: %v", err)
	}

	cases := []struct {
		state  ProvisioningState
		tenant string
		want   string
	}{
		{StateBooting, "", "dev-a,dev-b"},
		{StateDiscovered, "", "dev-c"},
		{"", "t1", "dev-b,dev-c"},
		{"", "system", "dev-a"},
		{StateBooting, "t1", "dev-b"},
		{StateInstalling, "", ""},
	}
	for _, tc := range cases {
		kv.reset()
		got := strings.Join(queryIDs(t, s, tc.state, tc.tenant), ",")
		if got != tc.want {
			t.Errorf("Query(%q, %q) = %q, want %q", tc.state, tc.tenant, got, tc.want)
		}
		if kv.scannedDevices() {
			t.Errorf("Query(%q, %q) scanned every device instead of an index", tc.state, tc.tenant)
		}
	}
	if got := strings.Join(queryIDs(t, s, "", ""), ","); got != "dev-a,dev-b,dev-c" {
		t.Errorf("Query with no filter = %q, want every device", got)
	}
}

func TestDeviceStore_QueryDropsStaleIndexEntries(t *testing.T) {
	ctx := context.Background()
	kv := newMemDeviceKV()
	s, err := newDeviceStore(kv)
	if err != nil {
		t.Fatalf("newDeviceStore: %v", err)
	}
	if err := s.Create(ctx, newTestDevice("dev-s", "aa:bb:cc:00:00:1a")); err != nil {
		t.Fatalf("Create: %v", err)
	}
	// A writer that stopped between the index write and the record swap
	// leaves an index entry the record does not match.
	if _, err := kv.PutIfAbsent(ctx, stateIndexKey(StateFailed, "dev-s"), []byte("dev-s")); err != nil {
		t.Fatalf("PutIfAbsent: %v", err)
	}
	if got := queryIDs(t, s, StateFailed, ""); len(got) != 0 {
		t.Fatalf("Query(failed) = %v, want none (stale index entry)", got)
	}

	if err := s.Delete(ctx, "dev-s"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if got := queryIDs(t, s, StateDiscovered, ""); len(got) != 0 {
		t.Fatalf("Query(discovered) after Delete = %v, want none", got)
	}
	if got := queryIDs(t, s, "", "system"); len(got) != 0 {
		t.Fatalf("Query(tenant system) after Delete = %v, want none", got)
	}
	var left []string
	_ = kv.Scan(ctx, "pxe/devices_by_", func(key string, _ []byte) error {
		if strings.HasSuffix(key, "/dev-s") {
			left = append(left, key)
		}
		return nil
	})
	// The stale failed entry is not the device's own, so Delete leaves it to
	// the read-side filter; the device's live index entries must be gone.
	for _, k := range left {
		if k != stateIndexKey(StateFailed, "dev-s") {
			t.Errorf("index entry %s left after Delete", k)
		}
	}
}
