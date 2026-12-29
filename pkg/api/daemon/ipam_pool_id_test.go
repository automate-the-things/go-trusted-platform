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

package daemon

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/quic"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam/backends"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// unaddressablePoolID is an ID that HTTP path cleaning rewrites.
const unaddressablePoolID = "site//a"

// TestIPAMPoolID_RESTRoundTrip creates a pool whose ID holds a slash through
// the daemon REST router and reads, updates and deletes it by its escaped
// ID; an ID that no path can name is refused before creation.
func TestIPAMPoolID_RESTRoundTrip(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	alloc := backends.NewMemoryBackend()
	router := mux.NewRouter()
	rest.NewGatewayHandlers(newGatewayRESTService(alloc, logger), logger).RegisterRoutes(router)
	const base = "/api/v1/sdn/gateway/ipam/pools"
	serve := func(method, path, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
		return rec
	}

	const id = "site/a 100%"
	rec := serve(http.MethodPost, base, `{"id":"site/a 100%","name":"site-a","cidr":"192.0.2.0/24"}`)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())

	item := base + "/" + url.PathEscape(id)
	for _, step := range []struct{ method, body string }{
		{http.MethodGet, ""},
		{http.MethodPut, `{"description":"edge"}`},
	} {
		rec = serve(step.method, item, step.body)
		require.Equal(t, http.StatusOK, rec.Code, "%s: %s", step.method, rec.Body.String())
		var pool rest.IPAMPoolResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &pool))
		assert.Equal(t, id, pool.ID)
	}
	rec = serve(http.MethodDelete, item, "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	_, err := alloc.GetPool(context.Background(), id)
	require.ErrorIs(t, err, ipam.ErrPoolNotFound)

	rec = serve(http.MethodPost, base, `{"id":"`+unaddressablePoolID+`","name":"bad","cidr":"192.0.2.0/24"}`)
	assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
}

// TestIPAMPoolID_UnaddressableRefused maps the refusal on gRPC and QUIC.
func TestIPAMPoolID_UnaddressableRefused(t *testing.T) {
	ctx := context.Background()

	_, err := NewGatewayService(WithIPAMAllocator(backends.NewMemoryBackend())).CreateIPAMPool(ctx,
		&platformv1.CreateIPAMPoolRequest{Id: unaddressablePoolID, Name: "bad", Cidr: windowCIDR})
	assert.Equal(t, codes.InvalidArgument, status.Code(err), "%v", err)

	_, err = newFullGatewayQUICAdapter(backends.NewMemoryBackend(), nil, nil, nil, nil, nil).CreateIPAMPool(ctx,
		&quic.CreateIPAMPoolOptions{ID: unaddressablePoolID, Name: "bad", CIDR: windowCIDR})
	assert.ErrorIs(t, err, quic.ErrGatewayInvalidPoolID)

	assert.ErrorIs(t, mapIPAMToQUICError(ipam.ErrInvalidPoolID), quic.ErrGatewayMissingPoolID)
}
