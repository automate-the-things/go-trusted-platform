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
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/quic"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam/backends"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

const (
	heldLease      = 24 * time.Hour
	heldInactivity = 2 * time.Hour
)

// newDurationPool returns an allocator that holds pool "prov" with a lease
// time of heldLease and an inactivity timeout of heldInactivity.
func newDurationPool(t *testing.T) ipam.Allocator {
	t.Helper()
	alloc := backends.NewMemoryBackend()
	t.Cleanup(func() { _ = alloc.Close() })
	require.NoError(t, alloc.CreatePool(context.Background(), &ipam.Pool{
		ID: "prov", Name: "prov", CIDR: netip.MustParsePrefix(windowCIDR),
		DefaultLeaseDuration: heldLease, InactivityTimeout: heldInactivity,
	}))
	return alloc
}

// requireDurations checks the durations of the stored pool "prov".
func requireDurations(t *testing.T, alloc ipam.Allocator, lease, inactivity time.Duration) {
	t.Helper()
	pool, err := alloc.GetPool(context.Background(), "prov")
	require.NoError(t, err)
	assert.Equal(t, lease, pool.DefaultLeaseDuration, "lease time")
	assert.Equal(t, inactivity, pool.InactivityTimeout, "inactivity timeout")
}

// TestIPAMPoolUpdate_RESTDurations sends JSON bodies to the daemon's REST
// route: a duration of 0 is stored, and a missing, null or negative one keeps
// the pool's value.
func TestIPAMPoolUpdate_RESTDurations(t *testing.T) {
	for _, tc := range []struct {
		name, body        string
		lease, inactivity time.Duration
	}{
		{"zero lease", `{"default_lease_duration_nanos":0}`, 0, heldInactivity},
		{"zero inactivity", `{"inactivity_timeout_nanos":0}`, heldLease, 0},
		{"missing", `{"description":"edge"}`, heldLease, heldInactivity},
		{"null", `{"default_lease_duration_nanos":null,"inactivity_timeout_nanos":null}`, heldLease, heldInactivity},
		{"negative", `{"default_lease_duration_nanos":-1,"inactivity_timeout_nanos":-1}`, heldLease, heldInactivity},
		{"positive", `{"default_lease_duration_nanos":60000000000,"inactivity_timeout_nanos":1000000000}`, time.Minute, time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			alloc := newDurationPool(t)
			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			router := mux.NewRouter()
			rest.NewGatewayHandlers(newGatewayRESTService(alloc, logger), logger).RegisterRoutes(router)

			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, httptest.NewRequest(http.MethodPut,
				"/api/v1/sdn/gateway/ipam/pools/prov", strings.NewReader(tc.body)))

			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			requireDurations(t, alloc, tc.lease, tc.inactivity)
		})
	}
}

// TestIPAMPoolUpdate_QUICDurations sends encoded requests to the QUIC handler.
// The encoding of the request type carries every field, so a client that only
// changes the description sends a 0 for both durations: a 0 keeps the pool's
// value, as a negative number does. A request that says its lease time is set
// stores a 0, and a request without that field, as an older client encodes it,
// keeps the pool's value.
func TestIPAMPoolUpdate_QUICDurations(t *testing.T) {
	encoded, err := quicwire.EncodePayload(&quicwire.GatewayUpdateIPAMPoolRequest{PoolID: "prov", Description: "edge"})
	require.NoError(t, err)
	var fields map[string]any
	require.NoError(t, quicwire.DecodePayload(encoded, &fields))
	require.Contains(t, fields, "LeaseDuration")
	require.Contains(t, fields, "InactivityTimeout")

	for _, tc := range []struct {
		name              string
		request           quicwire.GatewayUpdateIPAMPoolRequest
		lease, inactivity time.Duration
	}{
		{"zero", quicwire.GatewayUpdateIPAMPoolRequest{Description: "edge"}, heldLease, heldInactivity},
		{"negative", quicwire.GatewayUpdateIPAMPoolRequest{LeaseDuration: -1, InactivityTimeout: -1}, heldLease, heldInactivity},
		{"positive", quicwire.GatewayUpdateIPAMPoolRequest{
			LeaseDuration: int64(time.Minute), InactivityTimeout: int64(time.Second),
		}, time.Minute, time.Second},
		{"set zero lease", quicwire.GatewayUpdateIPAMPoolRequest{UpdateLeaseDuration: true}, 0, heldInactivity},
		{"set negative lease", quicwire.GatewayUpdateIPAMPoolRequest{
			UpdateLeaseDuration: true, LeaseDuration: -1,
		}, heldLease, heldInactivity},
		{"set positive lease", quicwire.GatewayUpdateIPAMPoolRequest{
			UpdateLeaseDuration: true, LeaseDuration: int64(time.Minute),
		}, time.Minute, heldInactivity},
	} {
		t.Run(tc.name, func(t *testing.T) {
			alloc := newDurationPool(t)
			handler := quic.NewGatewayHandler(logging.DefaultLogger(), newFullGatewayQUICAdapter(alloc, nil, nil, nil, nil, nil))
			tc.request.PoolID = "prov"
			payload, err := quicwire.EncodePayload(&tc.request)
			require.NoError(t, err)

			resp := handler.HandleRequest(context.Background(),
				&quicwire.Request{Opcode: quicwire.OpGatewayUpdateIPAMPool, Payload: payload})

			require.Equal(t, quicwire.StatusOK, resp.Status, string(resp.Payload))
			requireDurations(t, alloc, tc.lease, tc.inactivity)
		})
	}

	t.Run("older client", func(t *testing.T) {
		require.Contains(t, fields, "UpdateLeaseDuration")
		delete(fields, "UpdateLeaseDuration")
		payload, err := quicwire.EncodePayload(fields)
		require.NoError(t, err)
		alloc := newDurationPool(t)
		handler := quic.NewGatewayHandler(logging.DefaultLogger(), newFullGatewayQUICAdapter(alloc, nil, nil, nil, nil, nil))

		resp := handler.HandleRequest(context.Background(),
			&quicwire.Request{Opcode: quicwire.OpGatewayUpdateIPAMPool, Payload: payload})

		require.Equal(t, quicwire.StatusOK, resp.Status, string(resp.Payload))
		pool, err := alloc.GetPool(context.Background(), "prov")
		require.NoError(t, err)
		assert.Equal(t, "edge", pool.Description)
		requireDurations(t, alloc, heldLease, heldInactivity)
	})
}
