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

package bmc

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/mux"
)

// recordingGuard records the scope a request was checked against, then
// lets it through. Requests to a real server may run at once, so mu guards
// scopes; a test reads scopes directly only once its requests have returned
// from the router.
type recordingGuard struct {
	mu     sync.Mutex
	scopes []string
}

func (g *recordingGuard) Require(scope string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		g.scopes = append(g.scopes, scope)
		g.mu.Unlock()
		next(w, r)
	}
}

// powerStub counts PowerAction calls and keeps the body it saw; every other
// method panics through the nil embedded interface.
type powerStub struct {
	RestHandler
	calls int
	body  string
}

func (s *powerStub) PowerAction(w http.ResponseWriter, r *http.Request) {
	s.calls++
	b, _ := io.ReadAll(r.Body)
	s.body = string(b)
	w.WriteHeader(http.StatusOK)
}

// TestRegisterRoutes_PowerScopes pins that PowerOn needs bmc:write while
// off, reset and cycle need bmc:power, and that the handler still reads the
// whole body.
func TestRegisterRoutes_PowerScopes(t *testing.T) {
	cases := map[string]string{
		"on":    ScopeWrite,
		"off":   ScopePower,
		"reset": ScopePower,
		"cycle": ScopePower,
	}
	for action, want := range cases {
		t.Run(action, func(t *testing.T) {
			guard := &recordingGuard{}
			stub := &powerStub{}
			router := mux.NewRouter()
			RegisterRoutes(router, stub, guard)

			body := `{"action":"` + action + `"}`
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/bmc/7/power", strings.NewReader(body)))

			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rec.Code)
			}
			if len(guard.scopes) != 1 || guard.scopes[0] != want {
				t.Fatalf("scopes = %v, want [%s]", guard.scopes, want)
			}
			if stub.calls != 1 {
				t.Fatalf("PowerAction calls = %d, want 1", stub.calls)
			}
			if stub.body != body {
				t.Fatalf("handler body = %q, want %q", stub.body, body)
			}
		})
	}

	// A caller holding bmc:power but not bmc:write must not reach PowerOn by
	// hiding the action behind trailing data the scope check fails to parse.
	for name, body := range map[string]string{
		"trailing_object": `{"action":"on"}{}`,
		"trailing_text":   `{"action":"on"} trailing`,
	} {
		t.Run(name, func(t *testing.T) {
			guard := powerOnlyGuard{}
			stub := &powerStub{}
			router := mux.NewRouter()
			RegisterRoutes(router, stub, guard)

			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/bmc/7/power", strings.NewReader(body)))

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", rec.Code)
			}
			if stub.calls != 0 {
				t.Fatalf("PowerAction calls = %d, want 0", stub.calls)
			}
		})
	}
}

// TestRegisterRoutes_PowerBodyOverLimit: a body past maxPowerActionBody is
// refused with 413, never truncated into a prefix that decodes and runs.
func TestRegisterRoutes_PowerBodyOverLimit(t *testing.T) {
	serve := func(router *mux.Router, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/bmc/7/power", strings.NewReader(body)))
		return rec
	}

	t.Run("trailing_json_past_limit", func(t *testing.T) {
		prefix := `{"action":"on"}`
		body := prefix + strings.Repeat(" ", maxPowerActionBody-len(prefix)) + `{"action":"off"}`
		stub := &powerStub{}
		router := mux.NewRouter()
		RegisterRoutes(router, stub, powerOnlyGuard{})

		rec := serve(router, body)
		if rec.Code == http.StatusOK || rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("status = %d, want 413", rec.Code)
		}
		if stub.calls != 0 {
			t.Fatalf("PowerAction calls = %d, want 0", stub.calls)
		}
	})

	t.Run("oversized_off_refused", func(t *testing.T) {
		body := `{"action":"off"}` + strings.Repeat(" ", maxPowerActionBody)
		guard := &recordingGuard{}
		stub := &powerStub{}
		router := mux.NewRouter()
		RegisterRoutes(router, stub, guard)

		rec := serve(router, body)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("status = %d, want 413", rec.Code)
		}
		if stub.calls != 0 {
			t.Fatalf("PowerAction calls = %d, want 0", stub.calls)
		}
		if len(guard.scopes) != 0 {
			t.Fatalf("scopes = %v, want none", guard.scopes)
		}
	})

	t.Run("body_at_limit_accepted", func(t *testing.T) {
		prefix := `{"action":"off"}`
		body := prefix + strings.Repeat(" ", maxPowerActionBody-len(prefix))
		guard := &recordingGuard{}
		stub := &powerStub{}
		router := mux.NewRouter()
		RegisterRoutes(router, stub, guard)

		rec := serve(router, body)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if len(guard.scopes) != 1 || guard.scopes[0] != ScopePower {
			t.Fatalf("scopes = %v, want [%s]", guard.scopes, ScopePower)
		}
		if stub.calls != 1 {
			t.Fatalf("PowerAction calls = %d, want 1", stub.calls)
		}
		if stub.body != body {
			t.Fatalf("handler body differs from the request body (len %d, want %d)", len(stub.body), len(body))
		}
	})
}

// powerOnlyGuard grants bmc:power and refuses every other scope with 403.
type powerOnlyGuard struct{}

func (powerOnlyGuard) Require(scope string, next http.HandlerFunc) http.HandlerFunc {
	if scope == ScopePower {
		return next
	}
	return func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
	}
}

// okStub answers 200 on the routes that wait on the BMC and on the power
// status; every other method panics through the nil embedded interface.
type okStub struct {
	RestHandler
}

func okReply(w http.ResponseWriter) { w.WriteHeader(http.StatusOK) }

func (okStub) EnrollBMC(w http.ResponseWriter, _ *http.Request)             { okReply(w) }
func (okStub) RestoreBMC(w http.ResponseWriter, _ *http.Request)            { okReply(w) }
func (okStub) ReplaceWebCertificate(w http.ResponseWriter, _ *http.Request) { okReply(w) }
func (okStub) CreateUser(w http.ResponseWriter, _ *http.Request)            { okReply(w) }
func (okStub) DeleteUser(w http.ResponseWriter, _ *http.Request)            { okReply(w) }
func (okStub) SetUserPassword(w http.ResponseWriter, _ *http.Request)       { okReply(w) }
func (okStub) EnableUser(w http.ResponseWriter, _ *http.Request)            { okReply(w) }
func (okStub) DisableUser(w http.ResponseWriter, _ *http.Request)           { okReply(w) }
func (okStub) SetUserPrivilege(w http.ResponseWriter, _ *http.Request)      { okReply(w) }
func (okStub) PowerStatus(w http.ResponseWriter, _ *http.Request)           { okReply(w) }

// longRoutes are the routes that wait on the BMC.
var longRoutes = []struct{ method, path string }{
	{http.MethodPost, "/bmc/7/enroll"},
	{http.MethodPost, "/bmc/7/cert/restore"},
	{http.MethodPut, "/bmc/7/cert"},
	{http.MethodPost, "/bmc/7/users"},
	{http.MethodDelete, "/bmc/7/users/3"},
	{http.MethodPut, "/bmc/7/users/3/password"},
	{http.MethodPost, "/bmc/7/users/3/enable"},
	{http.MethodPost, "/bmc/7/users/3/disable"},
	{http.MethodPut, "/bmc/7/users/3/privilege"},
}

// deadlineRecorder records the write deadlines a handler sets.
type deadlineRecorder struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
}

func (d *deadlineRecorder) SetWriteDeadline(deadline time.Time) error {
	d.deadlines = append(d.deadlines, deadline)
	return nil
}

// TestRegisterRoutes_LongRoutesSetAFifteenMinuteDeadline pins the write
// deadline itself: a reply that waits on the BMC gets 15 minutes, not an
// unlimited time, and a route that does not wait leaves the deadline alone.
func TestRegisterRoutes_LongRoutesSetAFifteenMinuteDeadline(t *testing.T) {
	const window = 15 * time.Minute
	router := mux.NewRouter()
	RegisterRoutes(router, okStub{}, &recordingGuard{})

	for _, route := range longRoutes {
		t.Run(route.method+route.path, func(t *testing.T) {
			w := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
			before := time.Now()
			router.ServeHTTP(w, httptest.NewRequest(route.method, route.path, http.NoBody))
			after := time.Now()

			if w.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", w.Code)
			}
			if len(w.deadlines) != 1 {
				t.Fatalf("write deadline set %d times, want once", len(w.deadlines))
			}
			if got := w.deadlines[0]; got.Before(before.Add(window)) || got.After(after.Add(window)) {
				t.Fatalf("write deadline = %s, want %s after the request at %s", got, window, before)
			}
		})
	}

	t.Run("power status sets no deadline", func(t *testing.T) {
		w := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
		router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/bmc/7/power", http.NoBody))
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", w.Code)
		}
		if len(w.deadlines) != 0 {
			t.Fatalf("write deadlines = %v, want none", w.deadlines)
		}
	})
}

// TestRegisterRoutes_LongRoutesOutliveTheWriteTimeout serves the routes from
// a server whose write timeout has passed by the time a handler runs, as a
// BMC restart leaves it. The routes that wait on the BMC still answer; a
// route that does not keeps the server's write timeout.
func TestRegisterRoutes_LongRoutesOutliveTheWriteTimeout(t *testing.T) {
	router := mux.NewRouter()
	RegisterRoutes(router, okStub{}, &recordingGuard{})
	server := httptest.NewUnstartedServer(router)
	server.Config.WriteTimeout = time.Nanosecond
	server.Start()
	defer server.Close()

	send := func(t *testing.T, method, path string) (int, error) {
		t.Helper()
		req, err := http.NewRequest(method, server.URL+path, http.NoBody)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		resp, err := server.Client().Do(req)
		if err != nil {
			return 0, err
		}
		defer resp.Body.Close()
		return resp.StatusCode, nil
	}

	for _, route := range longRoutes {
		t.Run(route.method+route.path, func(t *testing.T) {
			code, err := send(t, route.method, route.path)
			if err != nil {
				t.Fatalf("the reply must reach the client after the write timeout: %v", err)
			}
			if code != http.StatusOK {
				t.Fatalf("status = %d, want 200", code)
			}
		})
	}

	t.Run("power status keeps the write timeout", func(t *testing.T) {
		if code, err := send(t, http.MethodGet, "/bmc/7/power"); err == nil {
			t.Fatalf("status = %d, want the connection closed at the write timeout", code)
		}
	})
}
