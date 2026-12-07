// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/service"

	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/manifest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

var daoTestBase = time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)

func daoTestHour(h int) time.Time { return daoTestBase.Add(time.Duration(h) * time.Hour) }

func newDAOTestMock(t *testing.T) *quicbaas.MockStorage {
	t.Helper()
	mock := quicbaas.NewMockStorage()
	if err := mock.Start(context.Background()); err != nil {
		t.Fatalf("mock Start: %v", err)
	}
	return mock
}

func newDAOTestStore(t *testing.T, mock *quicbaas.MockStorage) *DAOStore {
	t.Helper()
	s, err := NewDAOStore(mock, logging.DefaultLogger())
	if err != nil {
		t.Fatalf("NewDAOStore: %v", err)
	}
	return s
}

// daoTestEvents is the shared seed: 3 hosts, 2 manifests, 3 kinds, one
// distinct hour each. A fresh copy is returned so stores never share
// pointers.
func daoTestEvents() []*Event {
	type row struct {
		id, host, man string
		kind          EventKind
		hour          int
	}
	rows := []row{
		{"e1", "h1", "m1", EventKindEnrollSuccess, 1},
		{"e2", "h2", "m2", EventKindEnrollFailure, 2},
		{"e3", "h1", "m1", EventKindManifestCaptured, 3},
		{"e4", "h3", "m2", EventKindEnrollSuccess, 4},
		{"e5", "h2", "m1", EventKindEnrollFailure, 5},
		{"e6", "h1", "m2", EventKindManifestCaptured, 6},
		{"e7", "h3", "m1", EventKindEnrollSuccess, 7},
		{"e8", "h2", "m2", EventKindManifestCaptured, 8},
	}
	out := make([]*Event, 0, len(rows))
	for _, r := range rows {
		out = append(out, &Event{
			ID: r.id, Kind: r.kind, HostID: r.host, ManifestID: r.man,
			Timestamp: daoTestHour(r.hour), Metadata: map[string]string{"row": r.id},
		})
	}
	return out
}

func daoTestManifests() []*manifest.HostManifest {
	return []*manifest.HostManifest{
		testManifest("m1", "h1", daoTestHour(1)),
		testManifest("m2", "h2", daoTestHour(2)),
		testManifest("m3", "h1", daoTestHour(3)),
		testManifest("m4", "h3", daoTestHour(4)),
		testManifest("m5", "h2", daoTestHour(5)),
	}
}

// bothStores returns a FileStore and a DAOStore seeded with the same data.
func bothStores(t *testing.T) map[string]Store {
	t.Helper()
	fs := newTestStore(t)
	ds := newDAOTestStore(t, newDAOTestMock(t))
	stores := map[string]Store{"file": fs, "dao": ds}
	for name, s := range stores {
		for _, e := range daoTestEvents() {
			if err := s.PutEvent(e); err != nil {
				t.Fatalf("%s PutEvent %s: %v", name, e.ID, err)
			}
		}
		for _, m := range daoTestManifests() {
			if err := s.PutManifest(m); err != nil {
				t.Fatalf("%s PutManifest %s: %v", name, m.ID, err)
			}
		}
	}
	return stores
}

func TestStores_ListEventsTable(t *testing.T) {
	stores := bothStores(t)
	cases := []struct {
		name   string
		filter EventFilter
		want   []string
	}{
		{"no filter", EventFilter{}, []string{"e8", "e7", "e6", "e5", "e4", "e3", "e2", "e1"}},
		{"host", EventFilter{HostID: "h1"}, []string{"e6", "e3", "e1"}},
		{"kind", EventFilter{Kind: EventKindEnrollSuccess}, []string{"e7", "e4", "e1"}},
		{"manifest", EventFilter{ManifestID: "m1"}, []string{"e7", "e5", "e3", "e1"}},
		{"since", EventFilter{Since: daoTestHour(5)}, []string{"e8", "e7", "e6", "e5"}},
		{"until", EventFilter{Until: daoTestHour(3)}, []string{"e3", "e2", "e1"}},
		{"since until", EventFilter{Since: daoTestHour(3), Until: daoTestHour(6)}, []string{"e6", "e5", "e4", "e3"}},
		{"limit", EventFilter{Limit: 2}, []string{"e8", "e7"}},
		{"host limit", EventFilter{HostID: "h2", Limit: 1}, []string{"e8"}},
	}
	for _, tc := range cases {
		for name, s := range stores {
			t.Run(tc.name+"/"+name, func(t *testing.T) {
				got, err := s.ListEvents(tc.filter)
				if err != nil {
					t.Fatalf("ListEvents: %v", err)
				}
				ids := make([]string, 0, len(got))
				for _, e := range got {
					ids = append(ids, e.ID)
				}
				if !reflect.DeepEqual(ids, tc.want) {
					t.Fatalf("got %v, want %v", ids, tc.want)
				}
			})
		}
	}
}

func TestStores_ListManifestsTable(t *testing.T) {
	stores := bothStores(t)
	cases := []struct {
		name   string
		filter ListFilter
		want   []string
	}{
		{"no filter", ListFilter{}, []string{"m5", "m4", "m3", "m2", "m1"}},
		{"host", ListFilter{HostID: "h1"}, []string{"m3", "m1"}},
		{"since", ListFilter{Since: daoTestHour(3)}, []string{"m5", "m4", "m3"}},
		{"until", ListFilter{Until: daoTestHour(2)}, []string{"m2", "m1"}},
		{"since until", ListFilter{Since: daoTestHour(2), Until: daoTestHour(4)}, []string{"m4", "m3", "m2"}},
		{"limit", ListFilter{Limit: 2}, []string{"m5", "m4"}},
		{"host limit", ListFilter{HostID: "h2", Limit: 1}, []string{"m5"}},
	}
	for _, tc := range cases {
		for name, s := range stores {
			t.Run(tc.name+"/"+name, func(t *testing.T) {
				got, err := s.ListManifests(tc.filter)
				if err != nil {
					t.Fatalf("ListManifests: %v", err)
				}
				ids := make([]string, 0, len(got))
				for _, m := range got {
					ids = append(ids, m.ID)
				}
				if !reflect.DeepEqual(ids, tc.want) {
					t.Fatalf("got %v, want %v", ids, tc.want)
				}
			})
		}
	}
}

func TestDAOStore_SharedBackend(t *testing.T) {
	mock := newDAOTestMock(t)
	a := newDAOTestStore(t, mock)
	b := newDAOTestStore(t, mock)
	if err := a.PutManifest(testManifest("shared", "h1", daoTestHour(1))); err != nil {
		t.Fatalf("PutManifest: %v", err)
	}
	if err := a.PutEvent(&Event{ID: "ev", Kind: EventKindEnrollSuccess, HostID: "h1", Timestamp: daoTestHour(2)}); err != nil {
		t.Fatalf("PutEvent: %v", err)
	}
	m, err := b.GetManifest("shared")
	if err != nil || m.HostID != "h1" {
		t.Fatalf("GetManifest through the second store: %v %+v", err, m)
	}
	evs, err := b.ListEvents(EventFilter{HostID: "h1"})
	if err != nil || len(evs) != 1 || evs[0].ID != "ev" {
		t.Fatalf("ListEvents through the second store: %v %+v", err, evs)
	}
}

func TestImportFileStore_RoundTripAndIdempotent(t *testing.T) {
	fs := newTestStore(t)
	for _, e := range daoTestEvents() {
		if err := fs.PutEvent(e); err != nil {
			t.Fatalf("PutEvent: %v", err)
		}
	}
	for _, m := range daoTestManifests() {
		if err := fs.PutManifest(m); err != nil {
			t.Fatalf("PutManifest: %v", err)
		}
	}
	mock := newDAOTestMock(t)
	ds := newDAOTestStore(t, mock)

	res, err := ImportFileStore(context.Background(), fs, ds)
	if err != nil {
		t.Fatalf("ImportFileStore: %v", err)
	}
	if res.Manifests != 5 || res.Events != 8 {
		t.Fatalf("import counts = %+v", res)
	}

	wantManifests, _ := fs.ListManifests(ListFilter{})
	for _, want := range wantManifests {
		got, err := ds.GetManifest(want.ID)
		if err != nil {
			t.Fatalf("GetManifest %s: %v", want.ID, err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("manifest %s differs:\n got %+v\nwant %+v", want.ID, got, want)
		}
	}
	wantEvents, _ := fs.ListEvents(EventFilter{})
	gotEvents, err := ds.ListEvents(EventFilter{})
	if err != nil {
		t.Fatalf("ListEvents: %v", err)
	}
	if !reflect.DeepEqual(gotEvents, wantEvents) {
		t.Fatalf("events differ:\n got %+v\nwant %+v", gotEvents, wantEvents)
	}

	manSnap := mock.GetAllData(entityTypeAttestationManifest)
	evSnap := mock.GetAllData(entityTypeAttestationEvent)
	res2, err := ImportFileStore(context.Background(), fs, ds)
	if err != nil {
		t.Fatalf("second ImportFileStore: %v", err)
	}
	if res2 != res {
		t.Fatalf("second import counts = %+v, want %+v", res2, res)
	}
	if got := mock.GetAllData(entityTypeAttestationManifest); !reflect.DeepEqual(got, manSnap) {
		t.Fatalf("second import changed the manifest records")
	}
	if got := mock.GetAllData(entityTypeAttestationEvent); !reflect.DeepEqual(got, evSnap) {
		t.Fatalf("second import changed the event records")
	}
}

func TestDAOStore_GetDeleteMissing(t *testing.T) {
	ds := newDAOTestStore(t, newDAOTestMock(t))
	var nf ErrManifestNotFound
	if _, err := ds.GetManifest("absent"); !errors.As(err, &nf) {
		t.Fatalf("GetManifest missing = %v, want ErrManifestNotFound", err)
	}
	if err := ds.DeleteManifest("absent"); !errors.As(err, &nf) {
		t.Fatalf("DeleteManifest missing = %v, want ErrManifestNotFound", err)
	}
	if err := ds.PutManifest(testManifest("gone", "h1", daoTestHour(1))); err != nil {
		t.Fatalf("PutManifest: %v", err)
	}
	if err := ds.DeleteManifest("gone"); err != nil {
		t.Fatalf("DeleteManifest: %v", err)
	}
	if _, err := ds.GetManifest("gone"); !errors.As(err, &nf) {
		t.Fatalf("GetManifest after delete = %v, want ErrManifestNotFound", err)
	}
}

func TestDAOStore_RejectsManifestIDTraversal(t *testing.T) {
	ds := newDAOTestStore(t, newDAOTestMock(t))
	for _, id := range []string{"../events/x", "a/b", "..", ".", `a\b`, "a\x00b"} {
		t.Run(id, func(t *testing.T) {
			if err := ds.PutManifest(testManifest(id, "h1", daoTestHour(1))); err == nil {
				t.Fatalf("PutManifest(%q) accepted", id)
			}
			if _, err := ds.GetManifest(id); err == nil {
				t.Fatalf("GetManifest(%q) accepted", id)
			}
			if err := ds.DeleteManifest(id); err == nil {
				t.Fatalf("DeleteManifest(%q) accepted", id)
			}
		})
	}
	if _, err := NewDAOStore(nil, logging.DefaultLogger()); err == nil {
		t.Fatalf("NewDAOStore(nil) accepted")
	}
}

func TestDAOStore_PutEventContext_CancelledWritesNothing(t *testing.T) {
	mock := newDAOTestMock(t)
	ds := newDAOTestStore(t, mock)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := ds.PutEventContext(ctx, &Event{Kind: EventKindEnrollSuccess, HostID: "h1"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("PutEventContext = %v, want context.Canceled", err)
	}
	if n := len(mock.GetAllData(entityTypeAttestationEvent)); n != 0 {
		t.Fatalf("cancelled put wrote %d events", n)
	}
}

// partialQueryStorage mimics Client.Query: it answers an index query with a
// truncated, unfiltered first page instead of every matching record.
type partialQueryStorage struct {
	quicbaas.Storage
	queries int
}

func (p *partialQueryStorage) Query(ctx context.Context, entityType, indexField string, value []byte, shardID uint64) ([]*service.Entity, error) {
	p.queries++
	all, err := p.Storage.Query(ctx, entityType, indexField, value, shardID)
	if err != nil || len(all) <= 1 {
		return all, err
	}
	return all[:1], nil
}

func TestDAOStore_ListByHostReturnsEveryRecordPastQueryPage(t *testing.T) {
	mock := newDAOTestMock(t)
	wrapped := &partialQueryStorage{Storage: mock}
	s, err := NewDAOStore(wrapped, logging.DefaultLogger())
	if err != nil {
		t.Fatalf("NewDAOStore: %v", err)
	}
	for _, m := range daoTestManifests() {
		if err := s.PutManifest(m); err != nil {
			t.Fatalf("PutManifest: %v", err)
		}
	}
	for _, e := range daoTestEvents() {
		if err := s.PutEvent(e); err != nil {
			t.Fatalf("PutEvent: %v", err)
		}
	}
	fs := newTestStore(t)
	for _, m := range daoTestManifests() {
		if err := fs.PutManifest(m); err != nil {
			t.Fatalf("file PutManifest: %v", err)
		}
	}
	for _, e := range daoTestEvents() {
		if err := fs.PutEvent(e); err != nil {
			t.Fatalf("file PutEvent: %v", err)
		}
	}
	for _, host := range []string{"h1", "h2"} {
		wantM, _ := fs.ListManifests(ListFilter{HostID: host})
		gotM, err := s.ListManifests(ListFilter{HostID: host})
		if err != nil {
			t.Fatalf("ListManifests %s: %v", host, err)
		}
		if len(wantM) < 2 || !reflect.DeepEqual(gotM, wantM) {
			t.Fatalf("ListManifests %s: got %d manifests, want %d", host, len(gotM), len(wantM))
		}
		wantE, _ := fs.ListEvents(EventFilter{HostID: host})
		gotE, err := s.ListEvents(EventFilter{HostID: host})
		if err != nil {
			t.Fatalf("ListEvents %s: %v", host, err)
		}
		if !reflect.DeepEqual(gotE, wantE) {
			t.Fatalf("ListEvents %s: got %d events, want %d", host, len(gotE), len(wantE))
		}
	}
}

func TestImportFileStore_FailsOnUnreadableOrMalformedFile(t *testing.T) {
	cases := []struct {
		name string
		seed func(t *testing.T, fs *FileStore) string
	}{
		{
			name: "unreadable manifest",
			seed: func(t *testing.T, fs *FileStore) string {
				if err := os.MkdirAll(fs.manifests, 0o700); err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(fs.manifests, "unreadable.json")
				// A dangling symlink cannot be read even by root.
				if err := os.Symlink(filepath.Join(fs.root, "missing-target"), path); err != nil {
					t.Fatal(err)
				}
				return path
			},
		},
		{
			name: "malformed event",
			seed: func(t *testing.T, fs *FileStore) string {
				if err := os.MkdirAll(fs.events, 0o700); err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(fs.events, "malformed.json")
				if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
					t.Fatal(err)
				}
				return path
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := newTestStore(t)
			for _, m := range daoTestManifests() {
				if err := fs.PutManifest(m); err != nil {
					t.Fatalf("PutManifest: %v", err)
				}
			}
			for _, e := range daoTestEvents() {
				if err := fs.PutEvent(e); err != nil {
					t.Fatalf("PutEvent: %v", err)
				}
			}
			bad := tc.seed(t, fs)
			ds := newDAOTestStore(t, newDAOTestMock(t))
			_, err := ImportFileStore(context.Background(), fs, ds)
			if err == nil {
				t.Fatalf("ImportFileStore succeeded with %s in the source", bad)
			}
			if !strings.Contains(err.Error(), bad) {
				t.Fatalf("ImportFileStore error %q does not name %s", err, bad)
			}
		})
	}
}

// TestImportFileStore_RejectsIncompleteEvent: a source event that decodes
// but lacks an ID or a timestamp ({} or null, or an ID with no time) fails
// the import with its path, and repeating the import never adds an event.
func TestImportFileStore_RejectsIncompleteEvent(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{name: "empty object", body: "{}"},
		{name: "null", body: "null"},
		{name: "id without timestamp", body: `{"id":"evt-no-time"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := newTestStore(t)
			if err := os.MkdirAll(fs.events, 0o700); err != nil {
				t.Fatal(err)
			}
			bad := filepath.Join(fs.events, "incomplete.json")
			if err := os.WriteFile(bad, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			ds := newDAOTestStore(t, newDAOTestMock(t))
			for i := 0; i < 2; i++ {
				_, err := ImportFileStore(context.Background(), fs, ds)
				if err == nil {
					t.Fatalf("import %d succeeded with incomplete event %s", i+1, tc.body)
				}
				if !strings.Contains(err.Error(), bad) {
					t.Fatalf("import %d error %q does not name %s", i+1, err, bad)
				}
				got, err := ds.ListEvents(EventFilter{})
				if err != nil {
					t.Fatalf("ListEvents: %v", err)
				}
				if len(got) != 0 {
					t.Fatalf("import %d stored %d events from an incomplete source", i+1, len(got))
				}
			}
		})
	}
}

// mutatingListStorage runs mutate once, right after the first List call
// returns, so a list that re-reads storage sees a changed record set.
type mutatingListStorage struct {
	quicbaas.Storage
	lists  int
	mutate func()
}

func (m *mutatingListStorage) List(ctx context.Context, entityType string, pageSize uint64, pageToken string, shardID uint64) ([]*service.Entity, string, error) {
	out, next, err := m.Storage.List(ctx, entityType, pageSize, pageToken, shardID)
	m.lists++
	if m.lists == 1 && m.mutate != nil {
		m.mutate()
	}
	return out, next, err
}

// pagingMutationRecords is more than one daoStorePageSize page.
const pagingMutationRecords = daoStorePageSize + 1

// lowerKeyedID returns an ID with prefix whose entity key sorts below
// every key in keys but the first, so inserting it shifts the offsets of
// every record after it.
func lowerKeyedID(t *testing.T, prefix string, keys []uint64) string {
	t.Helper()
	sorted := slices.Clone(keys)
	slices.Sort(sorted)
	for i := 0; i < 100000; i++ {
		id := fmt.Sprintf("%s-%d", prefix, i)
		if attestationEntityID(id) < sorted[1] {
			return id
		}
	}
	t.Fatalf("no lower-keyed %s ID found", prefix)
	return ""
}

// assertEachOnce fails unless every ID in want appears exactly once in got.
func assertEachOnce(t *testing.T, what string, got []string, want map[string]bool) {
	t.Helper()
	seen := make(map[string]int, len(got))
	for _, id := range got {
		seen[id]++
	}
	for id := range want {
		if seen[id] != 1 {
			t.Fatalf("%s: record %s returned %d times, want once (got %d records)", what, id, seen[id], len(got))
		}
	}
	for id, n := range seen {
		if n > 1 {
			t.Fatalf("%s: record %s returned %d times", what, id, n)
		}
	}
}

func TestDAOStore_ListManifestsSnapshotAcrossMutation(t *testing.T) {
	for _, mode := range []string{"delete", "insert"} {
		t.Run(mode, func(t *testing.T) {
			mock := newDAOTestMock(t)
			wrapped := &mutatingListStorage{Storage: mock}
			s, err := NewDAOStore(wrapped, logging.DefaultLogger())
			if err != nil {
				t.Fatalf("NewDAOStore: %v", err)
			}
			want := make(map[string]bool, pagingMutationRecords)
			keys := make([]uint64, 0, pagingMutationRecords)
			byKey := make(map[uint64]string, pagingMutationRecords)
			for i := 0; i < pagingMutationRecords; i++ {
				id := fmt.Sprintf("m%04d", i)
				if err := s.PutManifest(testManifest(id, "h1", daoTestHour(i))); err != nil {
					t.Fatalf("PutManifest: %v", err)
				}
				want[id] = true
				keys = append(keys, attestationEntityID(id))
				byKey[attestationEntityID(id)] = id
			}
			switch mode {
			case "delete":
				first := slices.Min(keys)
				delete(want, byKey[first])
				wrapped.mutate = func() {
					if err := mock.Delete(context.Background(), entityTypeAttestationManifest, first, 0); err != nil {
						t.Errorf("Delete: %v", err)
					}
				}
			case "insert":
				id := lowerKeyedID(t, "mins", keys)
				wrapped.mutate = func() {
					if err := s.PutManifest(testManifest(id, "h1", daoTestHour(0))); err != nil {
						t.Errorf("PutManifest: %v", err)
					}
				}
			}
			got, err := s.ListManifests(ListFilter{})
			if err != nil {
				t.Fatalf("ListManifests: %v", err)
			}
			ids := make([]string, 0, len(got))
			for _, m := range got {
				ids = append(ids, m.ID)
			}
			assertEachOnce(t, "ListManifests", ids, want)
		})
	}
}

func TestDAOStore_ListEventsSnapshotAcrossMutation(t *testing.T) {
	for _, mode := range []string{"delete", "insert"} {
		t.Run(mode, func(t *testing.T) {
			mock := newDAOTestMock(t)
			wrapped := &mutatingListStorage{Storage: mock}
			s, err := NewDAOStore(wrapped, logging.DefaultLogger())
			if err != nil {
				t.Fatalf("NewDAOStore: %v", err)
			}
			want := make(map[string]bool, pagingMutationRecords)
			keys := make([]uint64, 0, pagingMutationRecords)
			byKey := make(map[uint64]string, pagingMutationRecords)
			for i := 0; i < pagingMutationRecords; i++ {
				id := fmt.Sprintf("e%04d", i)
				e := &Event{ID: id, Kind: EventKindEnrollSuccess, HostID: "h1", ManifestID: "m1", Timestamp: daoTestHour(i)}
				if err := s.PutEvent(e); err != nil {
					t.Fatalf("PutEvent: %v", err)
				}
				want[id] = true
				keys = append(keys, attestationEntityID(id))
				byKey[attestationEntityID(id)] = id
			}
			switch mode {
			case "delete":
				first := slices.Min(keys)
				delete(want, byKey[first])
				wrapped.mutate = func() {
					if err := mock.Delete(context.Background(), entityTypeAttestationEvent, first, 0); err != nil {
						t.Errorf("Delete: %v", err)
					}
				}
			case "insert":
				id := lowerKeyedID(t, "eins", keys)
				wrapped.mutate = func() {
					e := &Event{ID: id, Kind: EventKindEnrollSuccess, HostID: "h1", ManifestID: "m1", Timestamp: daoTestHour(0)}
					if err := s.PutEvent(e); err != nil {
						t.Errorf("PutEvent: %v", err)
					}
				}
			}
			got, err := s.ListEvents(EventFilter{})
			if err != nil {
				t.Fatalf("ListEvents: %v", err)
			}
			ids := make([]string, 0, len(got))
			for _, e := range got {
				ids = append(ids, e.ID)
			}
			assertEachOnce(t, "ListEvents", ids, want)
		})
	}
}

// stallingListStorage is a backend whose List never answers: it waits until
// the caller's context is done and returns its error.
type stallingListStorage struct {
	quicbaas.Storage
}

func (s *stallingListStorage) List(ctx context.Context, entityType string, pageSize uint64, pageToken string, shardID uint64) ([]*service.Entity, string, error) {
	<-ctx.Done()
	return nil, "", ctx.Err()
}

func TestDAOStore_ListsApplyRequestTimeout(t *testing.T) {
	cases := []struct {
		name string
		list func(s *DAOStore) error
	}{
		{"ListManifests", func(s *DAOStore) error { _, err := s.ListManifests(ListFilter{}); return err }},
		{"ListEvents", func(s *DAOStore) error { _, err := s.ListEvents(EventFilter{}); return err }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wrapped := &stallingListStorage{Storage: newDAOTestMock(t)}
			s, err := NewDAOStore(wrapped, logging.DefaultLogger(), quicbaas.WithRequestTimeout(50*time.Millisecond))
			if err != nil {
				t.Fatalf("NewDAOStore: %v", err)
			}
			done := make(chan error, 1)
			go func() { done <- tc.list(s) }()
			select {
			case err := <-done:
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("%s error = %v, want context.DeadlineExceeded", tc.name, err)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("%s still waiting on a stalled backend past the 50ms request timeout", tc.name)
			}
		})
	}
}
