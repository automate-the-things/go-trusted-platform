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
	gateway.NewIPAMRouter(logger, svc, response.NewResponseWriter(logger, nil)).RegisterRoutes(mr)
	return mr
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
