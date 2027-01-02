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

// The router over the daemon's real gateway service. An external test
// package: pkg/api/daemon imports this one.
package gateway_test

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"sync"
	"testing"

	"github.com/gorilla/mux"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/daemon"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam/backends"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/gateway"
)

// newIPAMServiceRouter mounts the IPAM routes over the real gateway service
// and an empty in-memory allocator.
func newIPAMServiceRouter() *mux.Router {
	logger := logging.NewLogger(slog.LevelError, io.Discard)
	svc := daemon.NewGatewayService(daemon.WithIPAMAllocator(backends.NewMemoryBackend()))
	mr := mux.NewRouter()
	r := gateway.NewIPAMRouter(logger, svc, response.NewResponseWriter(logger, nil))
	r.SetSystemTenantGuard(func(next http.Handler) http.Handler { return next })
	r.SetScopeAuthorizer(admitScopes{})
	r.RegisterRoutes(mr)
	return mr
}

// admitScopes is a scope authorizer that admits every caller.
type admitScopes struct{}

func (admitScopes) RequireScope(string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler { return next }
}

// TestIPAMRoutes_PoolIDRoundTrip creates a pool whose ID holds a slash in the
// real service, then reads, updates and deletes it through the router by its
// escaped ID; an ID that no path can name is refused before creation.
func TestIPAMRoutes_PoolIDRoundTrip(t *testing.T) {
	mr := newIPAMServiceRouter()
	const base = "/sdn/gateway/ipam/pools"
	serve := func(method, path, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		mr.ServeHTTP(rec, httptest.NewRequest(method, path, bytes.NewBufferString(body)))
		return rec
	}

	const id = "site/a 100%"
	rec := serve(http.MethodPost, base, `{"id":"site/a 100%","name":"site-a","cidr":"192.0.2.0/24"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d (body=%s)", rec.Code, rec.Body.String())
	}
	item := base + "/" + url.PathEscape(id)
	for _, step := range []struct{ method, body string }{
		{http.MethodGet, ""},
		{http.MethodPut, `{"description":"edge"}`},
	} {
		rec = serve(step.method, item, step.body)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s = %d (body=%s)", step.method, rec.Code, rec.Body.String())
		}
		var pool gateway.IPAMPoolResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &struct{ Payload any }{&pool}); err != nil {
			t.Fatalf("decode pool: %v", err)
		}
		if pool.ID != id {
			t.Errorf("%s pool ID = %q, want %q", step.method, pool.ID, id)
		}
	}
	if rec = serve(http.MethodDelete, item, ""); rec.Code != http.StatusOK {
		t.Fatalf("delete = %d (body=%s)", rec.Code, rec.Body.String())
	}
	if rec = serve(http.MethodGet, item, ""); rec.Code != http.StatusNotFound {
		t.Errorf("get after delete = %d, want 404", rec.Code)
	}
	if rec = serve(http.MethodPost, base, `{"id":"site//a","name":"bad","cidr":"192.0.2.0/24"}`); rec.Code != http.StatusBadRequest {
		t.Errorf("create of an unaddressable ID = %d, want 400", rec.Code)
	}
}

// putIPAMPool updates pool "prod-v4" through mr and returns the answer.
func putIPAMPool(t *testing.T, mr http.Handler, body string) gateway.IPAMPoolResponse {
	t.Helper()
	rec := httptest.NewRecorder()
	mr.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/sdn/gateway/ipam/pools/prod-v4", bytes.NewBufferString(body)))
	var pool gateway.IPAMPoolResponse
	if rec.Code != http.StatusOK {
		t.Errorf("PUT %s = %d (body=%s)", body, rec.Code, rec.Body.String())
		return pool
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &struct{ Payload any }{&pool}); err != nil {
		t.Errorf("decode pool: %v", err)
	}
	return pool
}

func newIPAMServiceRouterWithPool(t *testing.T) *mux.Router {
	t.Helper()
	mr := newIPAMServiceRouter()
	rec := httptest.NewRecorder()
	mr.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/sdn/gateway/ipam/pools", bytes.NewBufferString(
		`{"id":"prod-v4","name":"prod-v4","cidr":"198.51.100.0/24","gateway":"198.51.100.1","zone":"control-plane",`+
			`"description":"production IPv4","default_lease_duration_nanos":86400000000000,"inactivity_timeout_nanos":3600000000000,`+
			`"reserved":["198.51.100.1/32"],"range_start":"198.51.100.50","range_end":"198.51.100.254"}`)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d (body=%s)", rec.Code, rec.Body.String())
	}
	return mr
}

// TestIPAMRoutes_UpdatePoolIsPartial walks one pool through partial updates:
// each changes the fields it carries and keeps every other one.
func TestIPAMRoutes_UpdatePoolIsPartial(t *testing.T) {
	mr := newIPAMServiceRouterWithPool(t)
	want := gateway.IPAMPoolResponse{
		Name: "prod-v4", Gateway: "198.51.100.1", Zone: "control-plane", Description: "production IPv4",
		DefaultLeaseDurationNs: 86400e9, InactivityTimeoutNs: 3600e9,
		Reserved: []string{"198.51.100.1/32"}, RangeStart: "198.51.100.50", RangeEnd: "198.51.100.254",
	}
	for _, step := range []struct {
		body  string
		apply func()
	}{
		{`{"name":"renamed"}`, func() { want.Name = "renamed" }},
		{`{"range_start":"198.51.100.100"}`, func() { want.RangeStart = "198.51.100.100" }},
		{`{"reserved":[],"range_start":"","range_end":""}`, func() {
			want.Reserved, want.RangeStart, want.RangeEnd = nil, "", ""
		}},
		{`{"gateway":"198.51.100.254","zone":"edge","description":"edge IPv4",` +
			`"default_lease_duration_nanos":7200000000000,"inactivity_timeout_nanos":600000000000}`, func() {
			want.Gateway, want.Zone, want.Description = "198.51.100.254", "edge", "edge IPv4"
			want.DefaultLeaseDurationNs, want.InactivityTimeoutNs = 7200e9, 600e9
		}},
	} {
		step.apply()
		pool := putIPAMPool(t, mr, step.body)
		got := gateway.IPAMPoolResponse{
			Name: pool.Name, Gateway: pool.Gateway, Zone: pool.Zone, Description: pool.Description,
			DefaultLeaseDurationNs: pool.DefaultLeaseDurationNs, InactivityTimeoutNs: pool.InactivityTimeoutNs,
			Reserved: pool.Reserved, RangeStart: pool.RangeStart, RangeEnd: pool.RangeEnd,
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("after %s:\n got %+v\nwant %+v", step.body, got, want)
		}
	}
}

// TestIPAMRoutes_UpdatePoolDurations sends each duration as 0, null, negative
// and not at all: 0 is stored, and every other form keeps the pool's value.
func TestIPAMRoutes_UpdatePoolDurations(t *testing.T) {
	const lease, inactivity = int64(86400e9), int64(3600e9)
	for _, tc := range []struct {
		body                      string
		wantLease, wantInactivity int64
	}{
		{`{"default_lease_duration_nanos":0}`, 0, inactivity},
		{`{"inactivity_timeout_nanos":0}`, lease, 0},
		{`{}`, lease, inactivity},
		{`{"default_lease_duration_nanos":null,"inactivity_timeout_nanos":null}`, lease, inactivity},
		{`{"default_lease_duration_nanos":-1,"inactivity_timeout_nanos":-1}`, lease, inactivity},
	} {
		t.Run(tc.body, func(t *testing.T) {
			mr := newIPAMServiceRouterWithPool(t)
			putIPAMPool(t, mr, tc.body)
			// An empty update answers with the stored pool.
			pool := putIPAMPool(t, mr, `{}`)
			if pool.DefaultLeaseDurationNs != tc.wantLease || pool.InactivityTimeoutNs != tc.wantInactivity {
				t.Errorf("stored lease %d, inactivity %d; want %d, %d",
					pool.DefaultLeaseDurationNs, pool.InactivityTimeoutNs, tc.wantLease, tc.wantInactivity)
			}
		})
	}
}

// TestIPAMRoutes_ConcurrentUpdatesBothHold sends an update of the zone and
// one of the description at the same time, many times over: neither may undo
// the other.
func TestIPAMRoutes_ConcurrentUpdatesBothHold(t *testing.T) {
	mr := newIPAMServiceRouterWithPool(t)
	for i := range 300 {
		n := strconv.Itoa(i)
		var wg sync.WaitGroup
		wg.Go(func() { putIPAMPool(t, mr, `{"zone":"zone-`+n+`"}`) })
		wg.Go(func() { putIPAMPool(t, mr, `{"description":"description `+n+`"}`) })
		wg.Wait()
		if pool := putIPAMPool(t, mr, `{}`); pool.Zone != "zone-"+n || pool.Description != "description "+n {
			t.Fatalf("round %d lost an update: zone %q, description %q", i, pool.Zone, pool.Description)
		}
	}
}
