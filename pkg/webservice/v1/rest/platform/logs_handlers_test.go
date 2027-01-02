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
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/log/jsonfile"
)

type fakeQuerier struct {
	result   jsonfile.QueryResult
	services []string
	err      error
}

func (f *fakeQuerier) Query(filter jsonfile.Filter) (jsonfile.QueryResult, error) {
	return f.result, f.err
}

func (f *fakeQuerier) ListServices() ([]string, error) { return f.services, f.err }

func (f *fakeQuerier) Subscribe() (<-chan []byte, func()) {
	ch := make(chan []byte)
	close(ch)
	return ch, func() {}
}

func TestQueryLogs_Unconfigured(t *testing.T) {
	h := newTestHandlers(t)
	req := httptest.NewRequest(http.MethodGet, "/logs", nil)
	rec := httptest.NewRecorder()
	h.QueryLogs(rec, req)
	if rec.Code < 500 {
		t.Errorf("expected 5xx when log querier unset, got %d", rec.Code)
	}
}

func TestQueryLogs_ReturnsEntries(t *testing.T) {
	h := newTestHandlers(t)
	h.SetLogQuerier(&fakeQuerier{
		result: jsonfile.QueryResult{
			Entries: []jsonfile.Entry{{
				Time:    time.Now().UTC(),
				Level:   "INFO",
				Msg:     "first record",
				Service: "ca",
			}},
		},
	})
	req := httptest.NewRequest(http.MethodGet, "/logs?level=info&limit=10", nil)
	rec := httptest.NewRecorder()
	h.QueryLogs(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "first record") {
		t.Errorf("expected entry in body, got %s", rec.Body.String())
	}
}

func TestQueryLogs_BadSince(t *testing.T) {
	h := newTestHandlers(t)
	h.SetLogQuerier(&fakeQuerier{})
	req := httptest.NewRequest(http.MethodGet, "/logs?since=not-a-date", nil)
	rec := httptest.NewRecorder()
	h.QueryLogs(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", rec.Code)
	}
}

func TestQueryLogs_QuerierError(t *testing.T) {
	h := newTestHandlers(t)
	h.SetLogQuerier(&fakeQuerier{err: errors.New("disk gone")})
	req := httptest.NewRequest(http.MethodGet, "/logs", nil)
	rec := httptest.NewRecorder()
	h.QueryLogs(rec, req)
	if rec.Code < 500 {
		t.Errorf("expected 5xx, got %d", rec.Code)
	}
}

func TestListLogServices(t *testing.T) {
	h := newTestHandlers(t)
	h.SetLogQuerier(&fakeQuerier{services: []string{"ca", "tpm", "sdn"}})
	req := httptest.NewRequest(http.MethodGet, "/logs/services", nil)
	rec := httptest.NewRecorder()
	h.ListLogServices(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	for _, s := range []string{`"ca"`, `"tpm"`, `"sdn"`} {
		if !strings.Contains(rec.Body.String(), s) {
			t.Errorf("expected service %s in body, got %s", s, rec.Body.String())
		}
	}
}

func TestParseLogFilter_LimitClamp(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/logs?limit=99999", nil)
	f, err := parseLogFilter(req)
	if err != nil {
		t.Fatalf("parseLogFilter: %v", err)
	}
	if f.Limit != 5000 {
		t.Errorf("limit = %d, want clamp to 5000", f.Limit)
	}
}

func TestParseLogFilter_Defaults(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/logs", nil)
	f, err := parseLogFilter(req)
	if err != nil {
		t.Fatalf("parseLogFilter: %v", err)
	}
	if f.MinLevel != "" {
		t.Errorf("MinLevel = %q, want empty", f.MinLevel)
	}
}

func TestListLogServices_ReturnsServicesAndErrors(t *testing.T) {
	pr, root := newMountedRouter(t)
	pr.SetLogQuerier(&fakeQuerier{services: []string{"ca", "dns"}})
	rec := serve(root, http.MethodGet, "/api/v1/platform/logs/services", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	var got struct {
		Services []string `json:"services"`
	}
	payloadOf(t, rec, &got)
	if strings.Join(got.Services, ",") != "ca,dns" {
		t.Errorf("services = %v, want [ca dns]", got.Services)
	}

	pr.SetLogQuerier(&fakeQuerier{err: errStoreBroken{}})
	rec = serve(root, http.MethodGet, "/api/v1/platform/logs/services", "", nil)
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("status on querier error = %d, want 500", rec.Code)
	}
}

func TestParseLogFilter(t *testing.T) {
	cases := []struct {
		name    string
		query   string
		wantErr bool
		check   func(t *testing.T, f jsonfile.Filter)
	}{
		{"bad until", "until=yesterday", true, nil},
		{"bad limit", "limit=many", true, nil},
		{"limit capped at 5000", "limit=99999", false, func(t *testing.T, f jsonfile.Filter) {
			if f.Limit != 5000 {
				t.Errorf("limit = %d, want 5000", f.Limit)
			}
		}},
		{"limit floored at 1", "limit=-4", false, func(t *testing.T, f jsonfile.Filter) {
			if f.Limit != 1 {
				t.Errorf("limit = %d, want 1", f.Limit)
			}
		}},
		{"fields parsed", "service=ca&service=dns&level=+warn+&grep=disk&until=2026-01-02T03:04:05Z", false,
			func(t *testing.T, f jsonfile.Filter) {
				if f.MinLevel != "WARN" || f.Grep != "disk" || len(f.Services) != 2 {
					t.Errorf("filter = %+v", f)
				}
				if !f.Until.Equal(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)) {
					t.Errorf("until = %v", f.Until)
				}
			}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, err := parseLogFilter(httptest.NewRequest(http.MethodGet, "/logs?"+tc.query, nil))
			if tc.wantErr {
				var we *WrappedError
				if !errors.As(err, &we) {
					t.Fatalf("err = %v, want *WrappedError", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			tc.check(t, f)
		})
	}
}

func TestFilterMatchesLine(t *testing.T) {
	caInfo := []byte(`{"time":"2026-01-02T03:04:05Z","level":"INFO","msg":"issued cert","service":"ca"}`)
	cases := []struct {
		name   string
		filter jsonfile.Filter
		line   []byte
		want   bool
	}{
		{"empty filter accepts anything", jsonfile.Filter{}, []byte("not json"), true},
		{"malformed line passes through", jsonfile.Filter{Services: []string{"ca"}}, []byte("{bad"), true},
		{"service match", jsonfile.Filter{Services: []string{"ca"}}, caInfo, true},
		{"service mismatch", jsonfile.Filter{Services: []string{"dns"}}, caInfo, false},
		{"level below minimum", jsonfile.Filter{MinLevel: "ERROR"}, caInfo, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := filterMatchesLine(tc.filter, tc.line); got != tc.want {
				t.Errorf("filterMatchesLine = %v, want %v", got, tc.want)
			}
		})
	}
}

// streamQuerier hands StreamLogs a channel the test controls and
// records whether the subscription was released.
type streamQuerier struct {
	fakeQuerier
	ch           chan []byte
	unsubscribed bool
}

func (s *streamQuerier) Subscribe() (<-chan []byte, func()) {
	return s.ch, func() { s.unsubscribed = true }
}

func TestStreamLogs_WritesMatchingLinesAsSSE(t *testing.T) {
	q := &streamQuerier{ch: make(chan []byte, 3)}
	q.ch <- []byte(`{"level":"INFO","msg":"from ca","service":"ca"}` + "\n")
	q.ch <- []byte(`{"level":"INFO","msg":"from dns","service":"dns"}` + "\n")
	q.ch <- []byte(`{"level":"INFO","msg":"ca again","service":"ca"}`)
	close(q.ch)

	pr, root := newMountedRouter(t)
	pr.SetLogQuerier(q)
	rec := serve(root, http.MethodGet, "/api/v1/platform/logs/stream?service=ca", "", nil)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/event-stream" {
		t.Errorf("Content-Type = %q", ct)
	}
	want := `data: {"level":"INFO","msg":"from ca","service":"ca"}` + "\n\n" +
		`data: {"level":"INFO","msg":"ca again","service":"ca"}` + "\n\n"
	if rec.Body.String() != want {
		t.Errorf("body = %q, want %q", rec.Body.String(), want)
	}
	if !q.unsubscribed {
		t.Error("stream ended without releasing its subscription")
	}
}

func TestStreamLogs_ReturnsOnClientDisconnect(t *testing.T) {
	q := &streamQuerier{ch: make(chan []byte)}
	h := newTestHandlers(t)
	h.SetLogQuerier(q)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rec := httptest.NewRecorder()
	h.StreamLogs(rec, httptest.NewRequest(http.MethodGet, "/logs/stream", nil).WithContext(ctx))
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Errorf("status = %d body = %q, want 200 with no events", rec.Code, rec.Body.String())
	}
	if !q.unsubscribed {
		t.Error("disconnect did not release the subscription")
	}
}

// plainWriter is an http.ResponseWriter that cannot flush.
type plainWriter struct {
	header http.Header
	code   int
}

func (p *plainWriter) Header() http.Header { return p.header }

func (p *plainWriter) Write(b []byte) (int, error) { return len(b), nil }

func (p *plainWriter) WriteHeader(code int) { p.code = code }

func TestStreamLogs_RefusesBeforeSubscribing(t *testing.T) {
	cases := []struct {
		name    string
		querier LogQuerier
		query   string
		flusher bool
		want    int
	}{
		{"no querier", nil, "", true, http.StatusServiceUnavailable},
		{"bad filter", &fakeQuerier{}, "?since=soon", true, http.StatusBadRequest},
		{"writer cannot flush", &fakeQuerier{}, "", false, http.StatusInternalServerError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestHandlers(t)
			if tc.querier != nil {
				h.SetLogQuerier(tc.querier)
			}
			req := httptest.NewRequest(http.MethodGet, "/logs/stream"+tc.query, nil)
			if tc.flusher {
				rec := httptest.NewRecorder()
				h.StreamLogs(rec, req)
				if rec.Code != tc.want {
					t.Errorf("status = %d, want %d", rec.Code, tc.want)
				}
				return
			}
			pw := &plainWriter{header: http.Header{}}
			h.StreamLogs(pw, req)
			if pw.code != tc.want {
				t.Errorf("status = %d, want %d", pw.code, tc.want)
			}
		})
	}
}
