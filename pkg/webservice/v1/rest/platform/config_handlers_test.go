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
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/spf13/viper"

	tpconfig "github.com/jeremyhahn/go-trusted-platform/pkg/config"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
)

func newTestHandlers(t *testing.T) *PlatformHandlers {
	t.Helper()
	l := logging.NewLogger(slog.LevelDebug, nil)
	w := response.NewResponseWriter(l, nil)
	return NewPlatformHandlers(l, w)
}

type fakeReloader struct {
	sections []string
	err      error
	called   bool
	snapID   string
}

func (f *fakeReloader) ReloadConfigFromDisk() ([]string, error) {
	f.called = true
	return f.sections, f.err
}

func (f *fakeReloader) ReloadConfigWithSnapshot(actor string) ([]string, string, error) {
	f.called = true
	return f.sections, f.snapID, f.err
}

func (f *fakeReloader) RollbackConfig(snapshotID, actor string) (string, error) {
	f.called = true
	return f.snapID, f.err
}

func (f *fakeReloader) SnapshotStore() tpconfig.SnapshotStore {
	return nil
}

func TestGetConfig_RedactsByDefault(t *testing.T) {
	viper.Reset()
	defer viper.Reset()
	yamlBody := []byte("ca:\n  password: hunter2\n  cn: cp.example.com\n")
	viper.SetConfigType("yaml")
	if err := viper.ReadConfig(bytes.NewReader(yamlBody)); err != nil {
		t.Fatalf("ReadConfig: %v", err)
	}

	h := newTestHandlers(t)
	req := httptest.NewRequest(http.MethodGet, "/config", nil)
	rec := httptest.NewRecorder()
	h.GetConfig(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	payload := body["payload"].(map[string]any)
	if hidden, _ := payload["secrets_hidden"].(bool); !hidden {
		t.Errorf("expected secrets_hidden=true, got %v", payload["secrets_hidden"])
	}
	tree := payload["tree"].(map[string]any)
	ca := tree["ca"].(map[string]any)
	if ca["password"] == "hunter2" {
		t.Error("password leaked despite default redaction")
	}
}

func TestGetConfig_SectionFilter(t *testing.T) {
	viper.Reset()
	defer viper.Reset()
	yamlBody := []byte("a:\n  v: 1\nb:\n  v: 2\n")
	viper.SetConfigType("yaml")
	if err := viper.ReadConfig(bytes.NewReader(yamlBody)); err != nil {
		t.Fatalf("ReadConfig: %v", err)
	}

	h := newTestHandlers(t)
	req := httptest.NewRequest(http.MethodGet, "/config?section=a", nil)
	rec := httptest.NewRecorder()
	h.GetConfig(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"a"`) {
		t.Errorf("expected section a in body, got %s", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), `"b"`) {
		t.Errorf("section b should be filtered out, got %s", rec.Body.String())
	}
}

func TestGetConfig_SectionNotFound(t *testing.T) {
	viper.Reset()
	defer viper.Reset()
	viper.SetConfigType("yaml")
	if err := viper.ReadConfig(bytes.NewReader([]byte("a: 1\n"))); err != nil {
		t.Fatalf("ReadConfig: %v", err)
	}
	h := newTestHandlers(t)
	req := httptest.NewRequest(http.MethodGet, "/config?section=does-not-exist", nil)
	rec := httptest.NewRecorder()
	h.GetConfig(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", rec.Code)
	}
}

// Two keys JSON cannot tell apart answer 500, not a 200 that lacks one of
// them, and the error carries no config value.
func TestGetConfig_KeyCollision(t *testing.T) {
	viper.Reset()
	defer viper.Reset()
	viper.Set("ok", map[string]interface{}{"items": []map[interface{}]interface{}{{7: "x"}}})
	viper.Set("box", map[string]interface{}{"items": []map[interface{}]interface{}{{7: "value-a", "7": "value-b"}}})

	h := newTestHandlers(t)
	rec := httptest.NewRecorder()
	h.GetConfig(rec, httptest.NewRequest(http.MethodGet, "/config", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want 500", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "value-") {
		t.Errorf("the error carries a config value: %s", rec.Body.String())
	}

	rec = httptest.NewRecorder()
	h.GetConfig(rec, httptest.NewRequest(http.MethodGet, "/config?section=ok", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"7":"x"`) {
		t.Errorf("section without a collision: status = %d, body = %s", rec.Code, rec.Body.String())
	}
}

func TestReloadConfig_Unconfigured(t *testing.T) {
	h := newTestHandlers(t)
	req := httptest.NewRequest(http.MethodPost, "/config/reload", nil)
	rec := httptest.NewRecorder()
	h.ReloadConfig(rec, req)
	if rec.Code < 500 {
		t.Errorf("expected 5xx when reloader unset, got %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestReloadConfig_Success(t *testing.T) {
	h := newTestHandlers(t)
	r := &fakeReloader{sections: []string{"ca", "tpm"}}
	h.SetConfigReloader(r)

	req := httptest.NewRequest(http.MethodPost, "/config/reload", nil)
	rec := httptest.NewRecorder()
	h.ReloadConfig(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if !r.called {
		t.Error("reloader was not called")
	}
}

func TestReloadConfig_Failure(t *testing.T) {
	h := newTestHandlers(t)
	h.SetConfigReloader(&fakeReloader{err: errors.New("disk gone")})
	req := httptest.NewRequest(http.MethodPost, "/config/reload", nil)
	rec := httptest.NewRecorder()
	h.ReloadConfig(rec, req)
	if rec.Code < 500 {
		t.Errorf("expected 5xx, got %d", rec.Code)
	}
}

func TestValidateConfig_Good(t *testing.T) {
	h := newTestHandlers(t)
	body := []byte("ca:\n  cn: cp.example.com\n")
	req := httptest.NewRequest(http.MethodPost, "/config/validate", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	h.ValidateConfig(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"valid":true`) {
		t.Errorf("expected valid=true, got %s", rec.Body.String())
	}
}

func TestValidateConfig_Bad(t *testing.T) {
	h := newTestHandlers(t)
	body := []byte("this: is: not: yaml")
	req := httptest.NewRequest(http.MethodPost, "/config/validate", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	h.ValidateConfig(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d (validate always 200, ships issues in body)", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"valid":false`) {
		t.Errorf("expected valid=false, got %s", rec.Body.String())
	}
}

// TestConfigSurfaces_UnwiredAre503 pins the dark-surface contract the
// router documents: with no config reloader or no snapshot store wired,
// the config reload and snapshot routes answer 503 with the "not
// configured on this daemon" error, not a 500 server fault (#2047).
func TestConfigSurfaces_UnwiredAre503(t *testing.T) {
	cases := []struct {
		name, method, path string
		reloader           ConfigReloader
	}{
		{"reload without reloader", http.MethodPost, "/api/v1/platform/config/reload", nil},
		{"list without reloader", http.MethodGet, "/api/v1/platform/config/snapshots", nil},
		{"create without reloader", http.MethodPost, "/api/v1/platform/config/snapshots", nil},
		{"get without reloader", http.MethodGet, "/api/v1/platform/config/snapshots/a", nil},
		{"delete without reloader", http.MethodDelete, "/api/v1/platform/config/snapshots/a", nil},
		{"rollback without reloader", http.MethodPost, "/api/v1/platform/config/snapshots/a/rollback", nil},
		{"list with nil store", http.MethodGet, "/api/v1/platform/config/snapshots", &storeReloader{}},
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
			if !strings.Contains(rec.Body.String(), "is not configured on this daemon") {
				t.Fatalf("body %q lacks the not-configured error", rec.Body.String())
			}
		})
	}
}

// TestCreateSnapshot_Body covers the optional request body: an absent
// reason gives "manual", and a body that does not decode is refused
// before a snapshot is taken.
func TestCreateSnapshot_Body(t *testing.T) {
	viper.Reset()
	defer viper.Reset()
	viper.Set("ca.cn", "cp.example.com")

	cases := []struct {
		name, body string
		wantStatus int
		wantReason string
	}{
		{"truncated JSON", `{"reason": "before dns`, http.StatusBadRequest, ""},
		{"reason is not a string", `{"reason": 7}`, http.StatusBadRequest, ""},
		{"trailing text", `{} garbage`, http.StatusBadRequest, ""},
		{"second JSON value", `{"reason": "a"} {"reason": "b"}`, http.StatusBadRequest, ""},
		{"trailing whitespace", "{\"reason\": \"a\"} \n", http.StatusOK, "a"},
		{"empty body", "", http.StatusOK, "manual"},
		{"empty object", `{}`, http.StatusOK, "manual"},
		{"reason given", `{"reason": "before dns change"}`, http.StatusOK, "before dns change"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := newMemSnapshotStore()
			pr, root := newMountedRouter(t)
			pr.SetConfigReloader(&storeReloader{store: store})

			rec := serve(root, http.MethodPost, "/api/v1/platform/config/snapshots", tc.body, nil)
			if rec.Code != tc.wantStatus {
				t.Errorf("status = %d, want %d (body %s)", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if tc.wantStatus != http.StatusOK {
				if len(store.snaps) != 0 {
					t.Errorf("store holds %d snapshots, want none", len(store.snaps))
				}
				return
			}
			if len(store.snaps) != 1 {
				t.Fatalf("store holds %d snapshots, want 1", len(store.snaps))
			}
			for _, snap := range store.snaps {
				if snap.Reason != tc.wantReason {
					t.Errorf("stored reason = %q, want %q", snap.Reason, tc.wantReason)
				}
			}
		})
	}
}
