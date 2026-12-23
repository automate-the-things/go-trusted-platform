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

package state

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	sdkmetering "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/metering"
)

const trafficGateway = "edge-01"

func newTrafficStore(t *testing.T) *TrafficFileStore {
	t.Helper()
	store, err := NewTrafficFileStore(filepath.Join(t.TempDir(), "traffic"))
	require.NoError(t, err)
	return store
}

func trafficOf(tenant string, in, out, opened, active uint64) sdkmetering.TrafficCounters {
	return sdkmetering.TrafficCounters{
		TenantID:          tenant,
		Point:             sdkmetering.Point{Kind: sdkmetering.PointGateway, ID: "edge"},
		BytesIn:           in,
		BytesOut:          out,
		ConnectionsOpened: opened,
		ConnectionsActive: active,
	}
}

func addTraffic(t *testing.T, store TrafficStore, startID string, counters ...sdkmetering.TrafficCounters) {
	t.Helper()
	require.NoError(t, store.Add(trafficGateway, &TrafficReport{StartID: startID, Counters: counters}))
}

func requireTotals(t *testing.T, store TrafficStore, want ...sdkmetering.TrafficCounters) {
	t.Helper()
	got, err := store.Totals(trafficGateway)
	require.NoError(t, err)
	require.Equal(t, want, got)
}

func TestTraffic_GrowthAdded(t *testing.T) {
	store := newTrafficStore(t)
	addTraffic(t, store, "run-1", trafficOf("tenant-b", 5, 6, 1, 0), trafficOf("tenant-a", 100, 200, 2, 2))
	addTraffic(t, store, "run-1", trafficOf("tenant-a", 150, 260, 3, 1))

	// The gauge holds its last value, and the tenant missing from the second
	// report keeps its total.
	requireTotals(t, store, trafficOf("tenant-a", 150, 260, 3, 1), trafficOf("tenant-b", 5, 6, 1, 0))
}

func TestTraffic_GatewayRestartKeepsTotal(t *testing.T) {
	store := newTrafficStore(t)
	addTraffic(t, store, "run-1", trafficOf("tenant-a", 100, 200, 2, 2), trafficOf("tenant-b", 7, 8, 1, 1))
	addTraffic(t, store, "run-2", trafficOf("tenant-a", 10, 20, 1, 1))
	requireTotals(t, store, trafficOf("tenant-a", 110, 220, 3, 1), trafficOf("tenant-b", 7, 8, 1, 1))

	// A tenant first seen again later in the run is counted from zero too.
	addTraffic(t, store, "run-2", trafficOf("tenant-a", 10, 20, 1, 0), trafficOf("tenant-b", 9, 9, 1, 0))
	requireTotals(t, store, trafficOf("tenant-a", 110, 220, 3, 0), trafficOf("tenant-b", 16, 17, 2, 0))
}

func TestTraffic_RestartPastOldValueDetected(t *testing.T) {
	store := newTrafficStore(t)
	addTraffic(t, store, "run-1", trafficOf("tenant-a", 100, 200, 2, 0))
	addTraffic(t, store, "run-2", trafficOf("tenant-a", 1000, 2000, 20, 0))
	requireTotals(t, store, trafficOf("tenant-a", 1100, 2200, 22, 0))
}

func TestTraffic_ReportSentTwiceCountedOnce(t *testing.T) {
	store := newTrafficStore(t)
	for _, run := range []string{"run-1", "run-2"} {
		addTraffic(t, store, run, trafficOf("tenant-a", 100, 200, 2, 1))
		addTraffic(t, store, run, trafficOf("tenant-a", 100, 200, 2, 1))
	}
	requireTotals(t, store, trafficOf("tenant-a", 200, 400, 4, 1))
}

func TestTraffic_LateReportIgnored(t *testing.T) {
	t.Run("same run", func(t *testing.T) {
		store := newTrafficStore(t)
		addTraffic(t, store, "run-1", trafficOf("tenant-a", 100, 200, 2, 0), trafficOf("tenant-b", 5, 5, 1, 0))
		// One lower value makes the whole report late, tenant-b's higher
		// ones included.
		addTraffic(t, store, "run-1", trafficOf("tenant-b", 50, 50, 5, 5), trafficOf("tenant-a", 100, 199, 2, 1))
		requireTotals(t, store, trafficOf("tenant-a", 100, 200, 2, 0), trafficOf("tenant-b", 5, 5, 1, 0))
	})
	t.Run("replaced run", func(t *testing.T) {
		store := newTrafficStore(t)
		addTraffic(t, store, "run-1", trafficOf("tenant-a", 100, 200, 2, 0))
		addTraffic(t, store, "run-2", trafficOf("tenant-a", 1, 2, 1, 1))
		addTraffic(t, store, "run-1", trafficOf("tenant-a", 500, 500, 5, 5))
		requireTotals(t, store, trafficOf("tenant-a", 101, 202, 3, 1))
	})
}

func TestTraffic_ReplacedStartsAreBounded(t *testing.T) {
	store := newTrafficStore(t)
	const runs = 3 * maxReplacedStarts
	for i := range runs {
		addTraffic(t, store, fmt.Sprintf("run-%d", i), trafficOf("tenant-a", 1, 1, 1, 0))
	}
	file, err := store.load(trafficGateway)
	require.NoError(t, err)
	assert.Len(t, file.Replaced, maxReplacedStarts)
	assert.Equal(t, fmt.Sprintf("run-%d", runs-2), file.Replaced[maxReplacedStarts-1], "the newest are kept")
}

func TestTraffic_StoreReopenKeepsTotal(t *testing.T) {
	root := filepath.Join(t.TempDir(), "traffic")
	first, err := NewTrafficFileStore(root)
	require.NoError(t, err)
	addTraffic(t, first, "run-1", trafficOf("tenant-a", 100, 200, 2, 1))

	second, err := NewTrafficFileStore(root)
	require.NoError(t, err)
	requireTotals(t, second, trafficOf("tenant-a", 100, 200, 2, 1))
	addTraffic(t, second, "run-1", trafficOf("tenant-a", 130, 230, 2, 0))
	requireTotals(t, second, trafficOf("tenant-a", 130, 230, 2, 0))

	info, err := os.Stat(filepath.Join(root, trafficGateway+".json"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

func TestTraffic_OverflowRefusedOthersCount(t *testing.T) {
	store := newTrafficStore(t)
	addTraffic(t, store, "run-1", trafficOf("tenant-a", math.MaxUint64-1, 0, 1, 1), trafficOf("tenant-b", 1, 1, 1, 0))

	err := store.Add(trafficGateway, &TrafficReport{StartID: "run-2", Counters: []sdkmetering.TrafficCounters{
		trafficOf("tenant-a", 2, 7, 1, 0), trafficOf("tenant-b", 4, 4, 1, 0),
	}})
	var overflow *ErrTrafficOverflow
	require.ErrorAs(t, err, &overflow)
	assert.Equal(t, "tenant-a", overflow.TenantID)
	requireTotals(t, store, trafficOf("tenant-a", math.MaxUint64-1, 0, 1, 1), trafficOf("tenant-b", 5, 5, 2, 0))
}

func TestTraffic_InvalidReportsChangeNothing(t *testing.T) {
	store := newTrafficStore(t)
	want := trafficOf("tenant-a", 100, 200, 2, 1)
	addTraffic(t, store, "run-1", want)

	more := trafficOf("tenant-a", 500, 500, 5, 5)
	assert.Error(t, store.Add("", &TrafficReport{StartID: "run-1"}))
	assert.Error(t, store.Add(trafficGateway, nil))
	assert.Error(t, store.Add(trafficGateway, &TrafficReport{Counters: []sdkmetering.TrafficCounters{more}}))
	assert.Error(t, store.Add(trafficGateway, &TrafficReport{StartID: "run-1", Counters: []sdkmetering.TrafficCounters{more, more}}))
	requireTotals(t, store, want)

	_, err := NewTrafficFileStore("")
	assert.Error(t, err)
}

// TestTraffic_UnreadableRecordIsAnError: a record that cannot be read, or
// that another gateway's ID also maps to, is refused and left as it is.
func TestTraffic_UnreadableRecordIsAnError(t *testing.T) {
	store := newTrafficStore(t)
	report := &TrafficReport{StartID: "run-1", Counters: []sdkmetering.TrafficCounters{trafficOf("tenant-a", 1, 1, 1, 0)}}

	require.NoError(t, store.Add("site/a", report))
	require.Error(t, store.Add("site_a", report), "both IDs are stored as site_a.json")
	got, err := store.Totals("site/a")
	require.NoError(t, err)
	assert.Equal(t, report.Counters, got)

	path := store.path(trafficGateway)
	require.NoError(t, os.WriteFile(path, []byte("{"), 0o600))
	require.Error(t, store.Add(trafficGateway, report))
	body, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "{", string(body))
}
