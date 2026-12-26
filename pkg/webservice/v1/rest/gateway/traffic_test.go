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

package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	gwstate "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/state"
	sdkmetering "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/metering"
)

// storeTrafficSink counts straight into a traffic store.
type storeTrafficSink struct {
	t     *testing.T
	store gwstate.TrafficStore
}

func (s storeTrafficSink) RecordGatewayTraffic(_ context.Context, gatewayID string, report *gwstate.TrafficReport) {
	s.t.Helper()
	require.NoError(s.t, s.store.Add(gatewayID, gwstate.DefaultLinkRateMbps, report))
}

// newTrafficTotals is a store that has the first report of node-01, so that
// the next one, a second later, counts.
func newTrafficTotals(t *testing.T) *gwstate.TrafficFileStore {
	t.Helper()
	store, err := gwstate.NewTrafficFileStore(filepath.Join(t.TempDir(), "traffic"))
	require.NoError(t, err)
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	store.Now = func() time.Time {
		now = now.Add(time.Second)
		return now
	}
	require.NoError(t, store.Add("node-01", gwstate.DefaultLinkRateMbps, &gwstate.TrafficReport{StartID: "run-1"}))
	return store
}

func trafficCounters() []sdkmetering.TrafficCounters {
	return []sdkmetering.TrafficCounters{{
		TenantID: "tenant-metered",
		Point:    sdkmetering.Point{Kind: sdkmetering.PointGateway, ID: "edge-a"},
		BytesIn:  1234, BytesOut: 5678, ConnectionsOpened: 1,
	}}
}

// trafficTelemetry is a telemetry POST of gatewayID that carries counters.
func trafficTelemetry(t *testing.T, gatewayID string) *http.Request {
	t.Helper()
	body, err := json.Marshal(&gwstate.Snapshot{
		GatewayID: gatewayID,
		Hostname:  "gw.example.com",
		Traffic:   &gwstate.TrafficReport{StartID: "run-1", Counters: trafficCounters()},
	})
	require.NoError(t, err)
	require.Contains(t, string(body), "tenant-metered")
	return httptest.NewRequest(http.MethodPost, "/api/v1/gateway/telemetry", bytes.NewReader(body))
}

func TestTraffic_NotInGatewaySnapshot(t *testing.T) {
	root := t.TempDir()
	store, err := gwstate.NewFileStore(root)
	require.NoError(t, err)
	totals := newTrafficTotals(t)

	for name, sink := range map[string]TrafficSink{"with a sink": storeTrafficSink{t, totals}, "without a sink": nil} {
		t.Run(name, func(t *testing.T) {
			cp := newControlPlane(store, nil)
			cp.SetTrafficSink(sink)
			router := controlPlaneRouter(cp)

			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, withClientCert(trafficTelemetry(t, "node-01"), "node-01"))
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

			stored, err := os.ReadFile(filepath.Join(root, "node-01.json"))
			require.NoError(t, err)
			bodies := map[string]string{"stored file": string(stored)}
			for _, path := range []string{"/api/v1/gateway/state", "/api/v1/gateway/state/node-01"} {
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
				require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
				bodies[path] = rec.Body.String()
			}
			for where, body := range bodies {
				assert.Contains(t, body, "gw.example.com", where)
				assert.NotContains(t, body, "traffic", where)
				assert.NotContains(t, body, "tenant-metered", where)
			}
		})
	}

	got, err := totals.Totals("node-01")
	require.NoError(t, err)
	assert.Equal(t, trafficCounters(), got, "the sink received what the snapshot does not show")
}

func TestTraffic_GatewayReportsOnlyAsItself(t *testing.T) {
	totals := newTrafficTotals(t)
	cp := newControlPlane(newMemStore(), nil)
	cp.SetTrafficSink(storeTrafficSink{t, totals})
	router := controlPlaneRouter(cp)

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, withClientCert(trafficTelemetry(t, "node-02"), "node-01"))
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	for _, id := range []string{"node-01", "node-02"} {
		got, err := totals.Totals(id)
		require.NoError(t, err)
		assert.Empty(t, got, id)
	}

	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, withClientCert(trafficTelemetry(t, "node-01"), "node-01"))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	got, err := totals.Totals("node-01")
	require.NoError(t, err)
	assert.Equal(t, trafficCounters(), got)
}
