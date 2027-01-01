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

package platform

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/viper"
	"gopkg.in/yaml.v3"

	tpconfig "github.com/jeremyhahn/go-trusted-platform/pkg/config"
)

// memSnapshotStore is an in-memory tpconfig.SnapshotStore.
type memSnapshotStore struct {
	snaps     map[string]*tpconfig.Snapshot
	err       error
	lastLimit int
}

func newMemSnapshotStore() *memSnapshotStore {
	return &memSnapshotStore{snaps: map[string]*tpconfig.Snapshot{}}
}

func (m *memSnapshotStore) Put(s *tpconfig.Snapshot) error {
	if m.err != nil {
		return m.err
	}
	m.snaps[s.ID] = s
	return nil
}

func (m *memSnapshotStore) Get(id string) (*tpconfig.Snapshot, error) {
	if m.err != nil {
		return nil, m.err
	}
	s, ok := m.snaps[id]
	if !ok {
		return nil, tpconfig.ErrSnapshotNotFound{ID: id}
	}
	return s, nil
}

func (m *memSnapshotStore) List(limit int) ([]tpconfig.SnapshotSummary, error) {
	m.lastLimit = limit
	if m.err != nil {
		return nil, m.err
	}
	out := make([]tpconfig.SnapshotSummary, 0, len(m.snaps))
	for _, s := range m.snaps {
		out = append(out, tpconfig.SnapshotSummary{ID: s.ID, Reason: s.Reason, Actor: s.Actor})
	}
	return out, nil
}

func (m *memSnapshotStore) Delete(id string) error {
	if m.err != nil {
		return m.err
	}
	if _, ok := m.snaps[id]; !ok {
		return tpconfig.ErrSnapshotNotFound{ID: id}
	}
	delete(m.snaps, id)
	return nil
}

// storeReloader is a ConfigReloader backed by a memSnapshotStore that
// records the arguments of RollbackConfig.
type storeReloader struct {
	store       *memSnapshotStore
	rollbackErr error
	rolledTo    string
	actor       string
}

func (s *storeReloader) ReloadConfigFromDisk() ([]string, error) { return nil, nil }

func (s *storeReloader) ReloadConfigWithSnapshot(string) ([]string, string, error) {
	return nil, "", nil
}

func (s *storeReloader) RollbackConfig(id, actor string) (string, error) {
	s.rolledTo = id
	s.actor = actor
	if s.rollbackErr != nil {
		return "", s.rollbackErr
	}
	return "pre-" + id, nil
}

func (s *storeReloader) SnapshotStore() tpconfig.SnapshotStore {
	if s.store == nil {
		return nil
	}
	return s.store
}

func TestSnapshotRoutes_NoStoreIsUnavailable(t *testing.T) {
	cases := []struct {
		name, method, path string
		reloader           ConfigReloader
	}{
		{"list without reloader", http.MethodGet, "/api/v1/platform/config/snapshots", nil},
		{"create without reloader", http.MethodPost, "/api/v1/platform/config/snapshots", nil},
		{"get without reloader", http.MethodGet, "/api/v1/platform/config/snapshots/a", nil},
		{"delete without reloader", http.MethodDelete, "/api/v1/platform/config/snapshots/a", nil},
		{"rollback without reloader", http.MethodPost, "/api/v1/platform/config/snapshots/a/rollback", nil},
		{"list with nil store", http.MethodGet, "/api/v1/platform/config/snapshots", &storeReloader{}},
		{"get with nil store", http.MethodGet, "/api/v1/platform/config/snapshots/a", &storeReloader{}},
		{"delete with nil store", http.MethodDelete, "/api/v1/platform/config/snapshots/a", &storeReloader{}},
		{"create with nil store", http.MethodPost, "/api/v1/platform/config/snapshots", &storeReloader{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pr, root := newMountedRouter(t)
			if tc.reloader != nil {
				pr.SetConfigReloader(tc.reloader)
			}
			rec := serve(root, tc.method, tc.path, "", nil)
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("status = %d, want 503 (body %s)", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestSnapshotHandlers_MissingIDIsBadRequest(t *testing.T) {
	cases := []struct {
		name    string
		handler func(*PlatformHandlers) http.HandlerFunc
	}{
		{"get", func(h *PlatformHandlers) http.HandlerFunc { return h.GetSnapshot }},
		{"delete", func(h *PlatformHandlers) http.HandlerFunc { return h.DeleteSnapshot }},
		{"rollback", func(h *PlatformHandlers) http.HandlerFunc { return h.Rollback }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestHandlers(t)
			h.SetConfigReloader(&storeReloader{store: newMemSnapshotStore()})
			rec := httptest.NewRecorder()
			tc.handler(h)(rec, httptest.NewRequest(http.MethodGet, "/snapshots/", nil))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", rec.Code)
			}
			if !strings.Contains(rec.Body.String(), ErrSnapshotIDRequired{}.Error()) {
				t.Errorf("body %s does not carry ErrSnapshotIDRequired", rec.Body.String())
			}
		})
	}
}

func TestListSnapshots_ReturnsStoreContentsAndPassesLimit(t *testing.T) {
	store := newMemSnapshotStore()
	store.snaps["s1"] = &tpconfig.Snapshot{ID: "s1", Reason: "manual"}
	pr, root := newMountedRouter(t)
	pr.SetConfigReloader(&storeReloader{store: store})

	rec := serve(root, http.MethodGet, "/api/v1/platform/config/snapshots?limit=7", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d (body %s)", rec.Code, rec.Body.String())
	}
	var got struct {
		Snapshots []tpconfig.SnapshotSummary `json:"snapshots"`
		Total     int                        `json:"total"`
	}
	payloadOf(t, rec, &got)
	if got.Total != 1 || len(got.Snapshots) != 1 || got.Snapshots[0].ID != "s1" {
		t.Errorf("payload = %+v, want one snapshot s1", got)
	}
	if store.lastLimit != 7 {
		t.Errorf("store limit = %d, want 7", store.lastLimit)
	}

	// A non-numeric limit falls back to 0 (all).
	serve(root, http.MethodGet, "/api/v1/platform/config/snapshots?limit=abc", "", nil)
	if store.lastLimit != 0 {
		t.Errorf("store limit for bad input = %d, want 0", store.lastLimit)
	}
}

func TestListSnapshots_StoreErrorIsServerError(t *testing.T) {
	store := newMemSnapshotStore()
	store.err = errStoreBroken{}
	pr, root := newMountedRouter(t)
	pr.SetConfigReloader(&storeReloader{store: store})
	rec := serve(root, http.MethodGet, "/api/v1/platform/config/snapshots", "", nil)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
}

func TestGetAndDeleteSnapshot_StatusByStoreOutcome(t *testing.T) {
	cases := []struct {
		name     string
		method   string
		id       string
		storeErr error
		want     int
	}{
		{"get found", http.MethodGet, "s1", nil, http.StatusOK},
		{"get missing", http.MethodGet, "nope", nil, http.StatusNotFound},
		{"get broken store", http.MethodGet, "s1", errStoreBroken{}, http.StatusInternalServerError},
		{"delete found", http.MethodDelete, "s1", nil, http.StatusOK},
		{"delete missing", http.MethodDelete, "nope", nil, http.StatusNotFound},
		{"delete broken store", http.MethodDelete, "s1", errStoreBroken{}, http.StatusInternalServerError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := newMemSnapshotStore()
			store.snaps["s1"] = &tpconfig.Snapshot{ID: "s1", Reason: "seed"}
			store.err = tc.storeErr
			pr, root := newMountedRouter(t)
			pr.SetConfigReloader(&storeReloader{store: store})

			rec := serve(root, tc.method, "/api/v1/platform/config/snapshots/"+tc.id, "", nil)
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d (body %s)", rec.Code, tc.want, rec.Body.String())
			}
			if tc.want != http.StatusOK {
				return
			}
			var got map[string]any
			payloadOf(t, rec, &got)
			if got["id"] != "s1" {
				t.Errorf("payload id = %v, want s1", got["id"])
			}
			_, stillThere := store.snaps["s1"]
			if tc.method == http.MethodDelete && stillThere {
				t.Error("delete returned 200 but the snapshot is still stored")
			}
			if tc.method == http.MethodGet && !stillThere {
				t.Error("get removed the snapshot")
			}
		})
	}
}

// The answers about a snapshot do not carry the recorded content of the
// configuration file.
func TestSnapshotAnswers_LeaveOutTheFileContent(t *testing.T) {
	cases := []struct {
		accept string
		decode func([]byte, any) error
		keys   []string
	}{
		{"application/json", json.Unmarshal,
			[]string{"actor", "created_at", "id", "reason", "source_path", "tree"}},
		{"application/yaml", yaml.Unmarshal,
			[]string{"actor", "createdat", "id", "reason", "sourcepath", "tree"}},
	}
	for _, tc := range cases {
		t.Run(tc.accept, func(t *testing.T) {
			store := newMemSnapshotStore()
			store.snaps["s1"] = &tpconfig.Snapshot{
				ID: "s1", Reason: "manual", Actor: "alice", SourcePath: "/etc/config.yaml",
				Tree:        map[string]interface{}{"a": 1},
				FileContent: []byte("a: 1\n"),
			}
			pr, root := newMountedRouter(t)
			pr.SetConfigReloader(&storeReloader{store: store})

			rec := serve(root, http.MethodGet, "/api/v1/platform/config/snapshots/s1", "",
				map[string]string{"Accept": tc.accept})
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d (body %s)", rec.Code, rec.Body.String())
			}
			if got := rec.Header().Get("Content-Type"); got != tc.accept {
				t.Fatalf("Content-Type = %q, want %q", got, tc.accept)
			}
			var answer struct {
				Payload map[string]any `json:"payload" yaml:"payload"`
			}
			if err := tc.decode(rec.Body.Bytes(), &answer); err != nil {
				t.Fatalf("decode: %v (body %s)", err, rec.Body.String())
			}
			if got := slices.Sorted(maps.Keys(answer.Payload)); !slices.Equal(got, tc.keys) {
				t.Errorf("payload keys = %v, want %v", got, tc.keys)
			}
		})
	}
}

func TestCreateSnapshot_CapturesReasonAndActor(t *testing.T) {
	viper.Reset()
	defer viper.Reset()
	viper.Set("ca.cn", "cp.example.com")

	cases := []struct {
		name       string
		body       string
		hdr        map[string]string
		wantReason string
		wantActor  string
	}{
		{"explicit reason, platform actor", `{"reason":"before-upgrade"}`,
			map[string]string{"X-Platform-Actor": "alice", "X-User-Id": "u-1"}, "before-upgrade", "alice"},
		{"empty body defaults to manual, user id actor", "",
			map[string]string{"X-User-Id": "u-1"}, "manual", "u-1"},
		{"no headers is anonymous", `{}`, nil, "manual", "anonymous"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := newMemSnapshotStore()
			pr, root := newMountedRouter(t)
			pr.SetConfigReloader(&storeReloader{store: store})

			rec := serve(root, http.MethodPost, "/api/v1/platform/config/snapshots", tc.body, tc.hdr)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d (body %s)", rec.Code, rec.Body.String())
			}
			var got struct {
				ID     string `json:"id"`
				Reason string `json:"reason"`
			}
			payloadOf(t, rec, &got)
			if got.Reason != tc.wantReason {
				t.Errorf("reason = %q, want %q", got.Reason, tc.wantReason)
			}
			stored, ok := store.snaps[got.ID]
			if !ok {
				t.Fatalf("snapshot %q was not persisted", got.ID)
			}
			if stored.Actor != tc.wantActor {
				t.Errorf("actor = %q, want %q", stored.Actor, tc.wantActor)
			}
		})
	}
}

func TestCreateSnapshot_StorePutErrorIsServerError(t *testing.T) {
	store := newMemSnapshotStore()
	store.err = errStoreBroken{}
	pr, root := newMountedRouter(t)
	pr.SetConfigReloader(&storeReloader{store: store})
	rec := serve(root, http.MethodPost, "/api/v1/platform/config/snapshots", "", nil)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
}

func TestRollback_StatusByReloaderOutcome(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want int
	}{
		{"success", nil, http.StatusOK},
		{"unknown snapshot", tpconfig.ErrSnapshotNotFound{ID: "s9"}, http.StatusNotFound},
		{"rollback failure", errStoreBroken{}, http.StatusInternalServerError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rl := &storeReloader{store: newMemSnapshotStore(), rollbackErr: tc.err}
			pr, root := newMountedRouter(t)
			pr.SetConfigReloader(rl)

			rec := serve(root, http.MethodPost, "/api/v1/platform/config/snapshots/s9/rollback", "",
				map[string]string{"X-Platform-Actor": "bob"})
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d (body %s)", rec.Code, tc.want, rec.Body.String())
			}
			if rl.rolledTo != "s9" || rl.actor != "bob" {
				t.Errorf("RollbackConfig(%q, %q), want (s9, bob)", rl.rolledTo, rl.actor)
			}
			if tc.want != http.StatusOK {
				return
			}
			var got map[string]string
			payloadOf(t, rec, &got)
			if got["rolled_back_to"] != "s9" || got["pre_rollback_snapshot"] != "pre-s9" {
				t.Errorf("payload = %v", got)
			}
		})
	}
}
