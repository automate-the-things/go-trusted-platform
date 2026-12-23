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
	"encoding/json"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	gwstate "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/state"
	sdkmetering "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/metering"
)

// meteredTestHandler is a proxy handler with scripted counters.
type meteredTestHandler struct {
	registeredTestHandler
	startID  string
	counters []sdkmetering.TrafficCounters
	metered  bool
}

func (h *meteredTestHandler) AllTrafficCounters() (string, []sdkmetering.TrafficCounters, bool) {
	return h.startID, h.counters, h.metered
}

func testTrafficCounters() []sdkmetering.TrafficCounters {
	return []sdkmetering.TrafficCounters{{
		TenantID: "tenant-a",
		Point:    sdkmetering.Point{Kind: sdkmetering.PointGateway, ID: "edge-a"},
		BytesIn:  10, BytesOut: 20, ConnectionsOpened: 1,
	}}
}

func TestTraffic_SupervisedProxyReported(t *testing.T) {
	sup := newFakeSupervisor()
	gw := newSupervisedGateway(t, sup)
	require.NoError(t, gw.RegisterSupervisedService(ServiceProxy))
	want := &gwstate.TrafficReport{StartID: "child-run", Counters: testTrafficCounters()}
	sup.snapshots[ServiceProxy] = &gwstate.Snapshot{Traffic: want}

	assert.Equal(t, want, gw.Snapshot().Traffic, "the child's section is the gateway's")

	sup.snapshotErr = errors.New("child is gone")
	assert.Nil(t, gw.Snapshot().Traffic, "an unreadable child leaves no section")
}

func TestTraffic_InProcessProxyReported(t *testing.T) {
	gw := newGatewayWithoutSupervisor(t)
	handler := &meteredTestHandler{startID: "run-1", counters: testTrafficCounters(), metered: true}
	handler.name = ServiceProxy
	require.NoError(t, gw.RegisterServiceHandler(handler))

	assert.Equal(t, &gwstate.TrafficReport{StartID: "run-1", Counters: testTrafficCounters()}, gw.Snapshot().Traffic)

	handler.metered = false
	assert.Nil(t, gw.Snapshot().Traffic, "a proxy without a meter has no section")
}

func TestTraffic_NoSectionWithoutAMeteredProxy(t *testing.T) {
	gw := newGatewayWithoutSupervisor(t)
	assert.Nil(t, gw.Snapshot().Traffic, "no proxy")

	require.NoError(t, gw.RegisterServiceHandler(&registeredTestHandler{name: ServiceProxy}))
	snap := gw.Snapshot()
	assert.Nil(t, snap.Traffic, "a proxy handler that does not meter")
	body, err := json.Marshal(snap)
	require.NoError(t, err)
	assert.NotContains(t, string(body), `"traffic"`)
}
