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

package metering

import "testing"

func TestWithinAppliesThePerConnectionTolerance(t *testing.T) {
	for _, tc := range []struct {
		counted, recorded, conns uint64
		want                     bool
	}{
		{100, 100, 0, true},
		{101, 100, 0, false},
		{100 + ByteTolerancePerConnection, 100, 1, true},
		{100, 100 + ByteTolerancePerConnection, 1, true},
		{101 + ByteTolerancePerConnection, 100, 1, false},
		{100, 101 + 2*ByteTolerancePerConnection, 2, false},
	} {
		if got := Within(tc.counted, tc.recorded, tc.conns); got != tc.want {
			t.Errorf("Within(%d, %d, %d) = %v, want %v", tc.counted, tc.recorded, tc.conns, got, tc.want)
		}
	}
}

func TestTotalSumsOneTenantOnly(t *testing.T) {
	sets := []TrafficCounters{
		{TenantID: "a", Point: Point{Kind: PointGateway, ID: "l1"}, BytesIn: 10, BytesOut: 20, ConnectionsOpened: 1, ConnectionsActive: 1},
		{TenantID: "b", Point: Point{Kind: PointGateway, ID: "l2"}, BytesIn: 1000, BytesOut: 2000, ConnectionsOpened: 9, ConnectionsActive: 9},
		{TenantID: "a", Point: Point{Kind: PointUnitPort, Node: "n1", ID: "web"}, BytesIn: 5, BytesOut: 7, ConnectionsOpened: 2},
	}
	got := Total("a", sets)
	want := TrafficCounters{TenantID: "a", BytesIn: 15, BytesOut: 27, ConnectionsOpened: 3, ConnectionsActive: 1}
	if got != want {
		t.Fatalf("Total(a) = %+v, want %+v", got, want)
	}
	if empty := Total("c", sets); empty != (TrafficCounters{TenantID: "c"}) {
		t.Fatalf("Total(c) = %+v, want zero counters", empty)
	}
}
