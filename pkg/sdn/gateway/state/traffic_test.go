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
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	sdkmetering "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/metering"
)

const trafficGateway = "edge-01"

// unboundedRate is a link rate that carries any report within an hour.
const unboundedRate = math.MaxUint64

// hourlyClock advances by an hour at every reading.
func hourlyClock() func() time.Time {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	return func() time.Time {
		now = now.Add(time.Hour)
		return now
	}
}

// newTrafficStore is a store that has the first report of trafficGateway, so
// that the next one counts.
func newTrafficStore(t *testing.T) *TrafficFileStore {
	t.Helper()
	store, err := NewTrafficFileStore(filepath.Join(t.TempDir(), "traffic"))
	require.NoError(t, err)
	store.Now = hourlyClock()
	addTraffic(t, store, "run-0")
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
	require.NoError(t, store.Add(trafficGateway, unboundedRate, &TrafficReport{StartID: startID, Counters: counters}))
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

// requireLate sends a report that is refused as late, and checks that it
// leaves the stored record as it was.
func requireLate(t *testing.T, store *TrafficFileStore, startID string, replaced bool, counters ...sdkmetering.TrafficCounters) {
	t.Helper()
	before, err := os.ReadFile(store.path(trafficGateway))
	require.NoError(t, err)
	err = store.Add(trafficGateway, unboundedRate, &TrafficReport{StartID: startID, Counters: counters})
	var late *ErrTrafficLate
	require.ErrorAs(t, err, &late)
	assert.Equal(t, ErrTrafficLate{GatewayID: trafficGateway, StartID: startID, Replaced: replaced}, *late)
	assert.Contains(t, late.Error(), startID)
	after, err := os.ReadFile(store.path(trafficGateway))
	require.NoError(t, err)
	assert.Equal(t, string(before), string(after))
}

func TestTraffic_LateReportIgnored(t *testing.T) {
	t.Run("same run", func(t *testing.T) {
		store := newTrafficStore(t)
		addTraffic(t, store, "run-1", trafficOf("tenant-a", 100, 200, 2, 0), trafficOf("tenant-b", 5, 5, 1, 0))
		// One lower value makes the whole report late, tenant-b's higher
		// ones included.
		requireLate(t, store, "run-1", false, trafficOf("tenant-b", 50, 50, 5, 5), trafficOf("tenant-a", 100, 199, 2, 1))
		requireTotals(t, store, trafficOf("tenant-a", 100, 200, 2, 0), trafficOf("tenant-b", 5, 5, 1, 0))
	})
	t.Run("replaced run", func(t *testing.T) {
		store := newTrafficStore(t)
		addTraffic(t, store, "run-1", trafficOf("tenant-a", 100, 200, 2, 0))
		addTraffic(t, store, "run-2", trafficOf("tenant-a", 1, 2, 1, 1))
		requireLate(t, store, "run-1", true, trafficOf("tenant-a", 500, 500, 5, 5))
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
	first.Now = hourlyClock()
	addTraffic(t, first, "run-1")
	addTraffic(t, first, "run-1", trafficOf("tenant-a", 100, 200, 2, 1))

	second, err := NewTrafficFileStore(root)
	require.NoError(t, err)
	second.Now = func() time.Time { return first.Now().Add(time.Hour) }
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

	err := store.Add(trafficGateway, unboundedRate, &TrafficReport{StartID: "run-2", Counters: []sdkmetering.TrafficCounters{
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
	assert.Error(t, store.Add("", unboundedRate, &TrafficReport{StartID: "run-1"}))
	assert.Error(t, store.Add(trafficGateway, unboundedRate, nil))
	assert.Error(t, store.Add(trafficGateway, unboundedRate, &TrafficReport{Counters: []sdkmetering.TrafficCounters{more}}))
	assert.Error(t, store.Add(trafficGateway, unboundedRate, &TrafficReport{StartID: "run-1", Counters: []sdkmetering.TrafficCounters{more, more}}))
	requireTotals(t, store, want)

	_, err := NewTrafficFileStore("")
	assert.Error(t, err)
}

// TestTraffic_UnreadableRecordIsAnError: a record that cannot be read, or
// that another gateway's ID also maps to, is refused and left as it is.
func TestTraffic_UnreadableRecordIsAnError(t *testing.T) {
	store := newTrafficStore(t)
	report := &TrafficReport{StartID: "run-1", Counters: []sdkmetering.TrafficCounters{trafficOf("tenant-a", 1, 1, 1, 0)}}

	require.NoError(t, store.Add("site/a", unboundedRate, &TrafficReport{StartID: "run-1"}))
	require.NoError(t, store.Add("site/a", unboundedRate, report))
	require.Error(t, store.Add("site_a", unboundedRate, report), "both IDs are stored as site_a.json")
	got, err := store.Totals("site/a")
	require.NoError(t, err)
	assert.Equal(t, report.Counters, got)

	path := store.path(trafficGateway)
	require.NoError(t, os.WriteFile(path, []byte("{"), 0o600))
	require.Error(t, store.Add(trafficGateway, unboundedRate, report))
	body, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "{", string(body))
}

// manualClock is a clock the test moves.
type manualClock struct{ now time.Time }

func (c *manualClock) read() time.Time { return c.now }

// boundedRate is a link that carries 1,000,000 bytes, or 15,625 connections,
// in a second.
const boundedRate = 8

const (
	bytesPerSecond       = 1_000_000
	connectionsPerSecond = bytesPerSecond / minBytesPerConnection
)

// newBoundedStore is an empty store with a clock the test moves.
func newBoundedStore(t *testing.T) (*TrafficFileStore, *manualClock) {
	t.Helper()
	store, err := NewTrafficFileStore(filepath.Join(t.TempDir(), "traffic"))
	require.NoError(t, err)
	clock := &manualClock{now: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	store.Now = clock.read
	return store, clock
}

func addBounded(store *TrafficFileStore, startID string, counters ...sdkmetering.TrafficCounters) error {
	return store.Add(trafficGateway, boundedRate, &TrafficReport{StartID: startID, Counters: counters})
}

func requireOverRate(t *testing.T, err error) {
	t.Helper()
	var rate *ErrTrafficRate
	require.ErrorAs(t, err, &rate)
	assert.Equal(t, trafficGateway, rate.GatewayID)
	assert.Contains(t, rate.Error(), trafficGateway)
}

// TestTraffic_FirstReportAddsNothing: the first report sets the time and the
// run, and the next one counts the values of both.
func TestTraffic_FirstReportAddsNothing(t *testing.T) {
	store, clock := newBoundedStore(t)
	require.NoError(t, addBounded(store, "run-1", trafficOf("tenant-a", 100, 200, 2, 1)))
	got, err := store.Totals(trafficGateway)
	require.NoError(t, err)
	assert.Empty(t, got)

	clock.now = clock.now.Add(time.Second)
	require.NoError(t, addBounded(store, "run-1", trafficOf("tenant-a", 150, 260, 3, 1)))
	requireTotals(t, store, trafficOf("tenant-a", 150, 260, 3, 1))
}

func TestTraffic_GrowthBoundedByTheLink(t *testing.T) {
	const b, c = bytesPerSecond, connectionsPerSecond
	for name, over := range map[string][]sdkmetering.TrafficCounters{
		"bytes in":           {trafficOf("tenant-a", b+1, 0, 0, 0)},
		"bytes out":          {trafficOf("tenant-a", 0, b+1, 0, 0)},
		"connections":        {trafficOf("tenant-a", 0, 0, c+1, 0)},
		"together only":      {trafficOf("tenant-a", b/2+1, 0, 0, 0), trafficOf("tenant-b", b/2, 0, 0, 0)},
		"sum past a uint64":  {trafficOf("tenant-a", math.MaxUint64, 0, 0, 0), trafficOf("tenant-b", 2, 0, 0, 0)},
		"out past a uint64":  {trafficOf("tenant-a", 0, math.MaxUint64, 0, 0), trafficOf("tenant-b", 0, 2, 0, 0)},
		"open past a uint64": {trafficOf("tenant-a", 0, 0, math.MaxUint64, 0), trafficOf("tenant-b", 0, 0, 2, 0)},
	} {
		t.Run(name, func(t *testing.T) {
			store, clock := newBoundedStore(t)
			require.NoError(t, addBounded(store, "run-1"))
			clock.now = clock.now.Add(time.Second)
			before, err := os.ReadFile(store.path(trafficGateway))
			require.NoError(t, err)

			requireOverRate(t, addBounded(store, "run-1", over...))
			requireOverRate(t, addBounded(store, "run-2", over...))

			after, err := os.ReadFile(store.path(trafficGateway))
			require.NoError(t, err)
			assert.Equal(t, string(before), string(after))
		})
	}

	t.Run("at the bound", func(t *testing.T) {
		store, clock := newBoundedStore(t)
		require.NoError(t, addBounded(store, "run-1"))
		clock.now = clock.now.Add(time.Second)
		full := []sdkmetering.TrafficCounters{trafficOf("tenant-a", b/2, b/2, 1, 0), trafficOf("tenant-b", b/2, b/2, c-1, 0)}
		require.NoError(t, addBounded(store, "run-1", full...))
		requireTotals(t, store, full...)
		// The same second is not counted twice.
		requireOverRate(t, addBounded(store, "run-1", trafficOf("tenant-a", b/2+1, b/2, 1, 0)))
		requireTotals(t, store, full...)
	})

	t.Run("a later report catches up", func(t *testing.T) {
		store, clock := newBoundedStore(t)
		require.NoError(t, addBounded(store, "run-1"))
		clock.now = clock.now.Add(time.Second)
		requireOverRate(t, addBounded(store, "run-1", trafficOf("tenant-a", 2*b, 0, 1, 0)))
		clock.now = clock.now.Add(time.Second)
		require.NoError(t, addBounded(store, "run-1", trafficOf("tenant-a", 2*b, 0, 1, 0)))
		requireTotals(t, store, trafficOf("tenant-a", 2*b, 0, 1, 0))
	})
}

func TestTraffic_NewRunAddsOnTopWithinTheBound(t *testing.T) {
	store, clock := newBoundedStore(t)
	require.NoError(t, addBounded(store, "run-1"))
	clock.now = clock.now.Add(time.Second)
	require.NoError(t, addBounded(store, "run-1", trafficOf("tenant-a", bytesPerSecond, 0, 1, 0)))

	clock.now = clock.now.Add(time.Second)
	requireOverRate(t, addBounded(store, "run-2", trafficOf("tenant-a", bytesPerSecond+1, 0, 1, 0)))
	require.NoError(t, addBounded(store, "run-2", trafficOf("tenant-a", bytesPerSecond, 0, 1, 0)))
	requireTotals(t, store, trafficOf("tenant-a", 2*bytesPerSecond, 0, 2, 0))
}

// TestTraffic_ClockGoesBackwards: no time has passed, so only a report
// without growth is accepted, and the stored time stays.
func TestTraffic_ClockGoesBackwards(t *testing.T) {
	store, clock := newBoundedStore(t)
	start := clock.now
	require.NoError(t, addBounded(store, "run-1"))
	clock.now = start.Add(time.Second)
	counted := trafficOf("tenant-a", 10, 10, 1, 0)
	require.NoError(t, addBounded(store, "run-1", counted))

	clock.now = start.Add(-time.Hour)
	requireOverRate(t, addBounded(store, "run-1", trafficOf("tenant-a", 11, 10, 1, 0)))
	require.NoError(t, addBounded(store, "run-1", counted))

	clock.now = start.Add(2 * time.Second)
	requireOverRate(t, addBounded(store, "run-1", trafficOf("tenant-a", 11+bytesPerSecond, 10, 1, 0)))
	require.NoError(t, addBounded(store, "run-1", trafficOf("tenant-a", 10+bytesPerSecond, 10, 1, 0)))
	requireTotals(t, store, trafficOf("tenant-a", 10+bytesPerSecond, 10, 1, 0))
}

// TestTraffic_RecordWithoutATime: the first report on such a record sets the
// time and adds nothing, and the record keeps its totals and last values.
func TestTraffic_RecordWithoutATime(t *testing.T) {
	const record = `{"gateway_id": "edge-01", "start_id": "run-1", "entries": [{
		"total": {"tenant_id": "tenant-a", "point": {"kind": "gateway", "id": "edge"}, "bytes_in": 500, "bytes_out": 600, "connections_opened": 7, "connections_active": 0},
		"last": {"start_id": "run-1", "bytes_in": 100, "bytes_out": 200, "connections_opened": 2}}]}`
	for name, tc := range map[string]struct {
		run  string
		want sdkmetering.TrafficCounters
	}{
		"same run": {"run-1", trafficOf("tenant-a", 550, 660, 8, 0)},
		"new run":  {"run-2", trafficOf("tenant-a", 650, 860, 10, 0)},
	} {
		t.Run(name, func(t *testing.T) {
			store, clock := newBoundedStore(t)
			require.NoError(t, os.WriteFile(store.path(trafficGateway), []byte(record), 0o600))
			report := trafficOf("tenant-a", 150, 260, 3, 0)

			require.NoError(t, addBounded(store, tc.run, report))
			requireTotals(t, store, trafficOf("tenant-a", 500, 600, 7, 0))

			clock.now = clock.now.Add(time.Second)
			require.NoError(t, addBounded(store, tc.run, report))
			requireTotals(t, store, tc.want)
		})
	}
}

// TestTraffic_ReopenedStoreKeepsTheTime: the bound counts from the last
// accepted report also when another store accepted it.
func TestTraffic_ReopenedStoreKeepsTheTime(t *testing.T) {
	first, clock := newBoundedStore(t)
	require.NoError(t, addBounded(first, "run-1"))

	second, err := NewTrafficFileStore(first.root)
	require.NoError(t, err)
	second.Now = clock.read
	clock.now = clock.now.Add(time.Second)
	requireOverRate(t, addBounded(second, "run-1", trafficOf("tenant-a", bytesPerSecond+1, 0, 1, 0)))
	require.NoError(t, addBounded(second, "run-1", trafficOf("tenant-a", bytesPerSecond, 0, 1, 0)))
	requireTotals(t, second, trafficOf("tenant-a", bytesPerSecond, 0, 1, 0))
}

func TestLinkBytes(t *testing.T) {
	for _, tc := range []struct {
		rate    uint64
		elapsed time.Duration
		want    uint64
	}{
		{1, time.Second, 125_000},
		{DefaultLinkRateMbps, time.Second, 12_500_000_000},
		{1, 7_999, 0},
		{0, time.Hour, 0},
		{DefaultLinkRateMbps, -time.Second, 0},
		{maxLinkRateMbps, 24 * time.Hour, 86_400 * 125_000_000_000_000},
		{maxLinkRateMbps, math.MaxInt64, math.MaxUint64},
		{math.MaxUint64, math.MaxInt64, math.MaxUint64},
	} {
		assert.Equal(t, tc.want, linkBytes(tc.rate, tc.elapsed), "%d Mbit/s for %s", tc.rate, tc.elapsed)
	}
}
