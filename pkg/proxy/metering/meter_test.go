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

import (
	"bytes"
	"errors"
	"io"
	"net"
	"slices"
	"sync"
	"testing"

	sdkmetering "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/metering"
)

// recordedSession is what a client recorded of its own session.
type recordedSession struct {
	sent, received uint64
	conns          uint64
}

// serveReply accepts connections on ln; each reads a request of reqLen
// bytes and writes a reply of replyLen bytes, then closes.
func serveReply(t *testing.T, ln net.Listener, reqLen, replyLen int, wg *sync.WaitGroup) {
	t.Helper()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer c.Close()
				buf := make([]byte, reqLen)
				if _, err := io.ReadFull(c, buf); err != nil {
					return
				}
				_, _ = c.Write(bytes.Repeat([]byte{'r'}, replyLen))
			}(c)
		}
	}()
}

// runSession dials addr n times, sends reqLen bytes, reads the reply to
// EOF and records what it sent and received.
func runSession(t *testing.T, addr string, n, reqLen int) recordedSession {
	t.Helper()
	var rec recordedSession
	for i := 0; i < n; i++ {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatalf("dial %s: %v", addr, err)
		}
		w, err := c.Write(bytes.Repeat([]byte{'q'}, reqLen))
		if err != nil {
			t.Fatalf("write: %v", err)
		}
		got, err := io.ReadAll(c)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		_ = c.Close()
		rec.sent += uint64(w)
		rec.received += uint64(len(got))
		rec.conns++
	}
	return rec
}

func meteredListener(t *testing.T, m *Meter, tenant string, point sdkmetering.Point) net.Listener {
	t.Helper()
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ln, err := m.Listener(raw, tenant, point)
	if err != nil {
		_ = raw.Close()
		t.Fatalf("Listener(%q): %v", tenant, err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

func onlyCounters(t *testing.T, m *Meter, tenant string) sdkmetering.TrafficCounters {
	t.Helper()
	sets, err := m.Counters(tenant)
	if err != nil {
		t.Fatalf("Counters(%q): %v", tenant, err)
	}
	if len(sets) != 1 {
		t.Fatalf("Counters(%q) = %d sets, want 1: %+v", tenant, len(sets), sets)
	}
	return sets[0]
}

// TestRecordedSessionEqualsCountersAndTenantsStayApart drives two tenants'
// sessions at the same time through two metering points and checks each
// tenant's counters equal its own recorded session, with none of the
// other tenant's traffic.
func TestRecordedSessionEqualsCountersAndTenantsStayApart(t *testing.T) {
	m := New()
	pa := sdkmetering.Point{Kind: sdkmetering.PointGateway, ID: "listener-a"}
	pb := sdkmetering.Point{Kind: sdkmetering.PointUnitPort, Node: "node-1", ID: "web"}
	lnA := meteredListener(t, m, "tenant-a", pa)
	lnB := meteredListener(t, m, "tenant-b", pb)

	var wg sync.WaitGroup
	serveReply(t, lnA, 300, 1700, &wg)
	serveReply(t, lnB, 50000, 90000, &wg)

	recA := runSession(t, lnA.Addr().String(), 3, 300)
	recB := runSession(t, lnB.Addr().String(), 5, 50000)
	wg.Wait()

	for _, tc := range []struct {
		tenant string
		point  sdkmetering.Point
		rec    recordedSession
	}{{"tenant-a", pa, recA}, {"tenant-b", pb, recB}} {
		got := onlyCounters(t, m, tc.tenant)
		if got.TenantID != tc.tenant || got.Point != tc.point {
			t.Fatalf("%s counters carry %q at %+v, want its own point %+v", tc.tenant, got.TenantID, got.Point, tc.point)
		}
		// Plaintext sessions match exactly; Within is the stated tolerance.
		if got.BytesIn != tc.rec.sent || got.BytesOut != tc.rec.received ||
			!sdkmetering.Within(got.BytesIn, tc.rec.sent, tc.rec.conns) {
			t.Fatalf("%s: counters in=%d out=%d, recorded session sent=%d received=%d",
				tc.tenant, got.BytesIn, got.BytesOut, tc.rec.sent, tc.rec.received)
		}
		if got.ConnectionsOpened != tc.rec.conns || got.ConnectionsActive != 0 {
			t.Fatalf("%s: connections opened=%d active=%d, recorded %d closed",
				tc.tenant, got.ConnectionsOpened, got.ConnectionsActive, tc.rec.conns)
		}
	}
	if recA.sent == recB.sent || recA.received == recB.received {
		t.Fatal("test sessions must differ to tell the tenants apart")
	}
}

func TestCountersOfAnUnmeteredTenantAreEmpty(t *testing.T) {
	m := New()
	ln := meteredListener(t, m, "tenant-a", sdkmetering.Point{Kind: sdkmetering.PointGateway, ID: "l"})
	var wg sync.WaitGroup
	serveReply(t, ln, 10, 10, &wg)
	runSession(t, ln.Addr().String(), 1, 10)
	wg.Wait()
	sets, err := m.Counters("tenant-b")
	if err != nil {
		t.Fatalf("Counters(tenant-b): %v", err)
	}
	if len(sets) != 0 {
		t.Fatalf("tenant-b sees %+v, want none of tenant-a's traffic", sets)
	}
}

// TestAllCountersNamesTheRunAndListsEveryTenant: the whole meter is read in
// one call, sorted by tenant and point, under an ID only this run has.
func TestAllCountersNamesTheRunAndListsEveryTenant(t *testing.T) {
	m := New()
	start, all := m.AllCounters()
	if start == "" || len(all) != 0 {
		t.Fatalf("new meter: start ID %q, counters %+v, want an ID and none", start, all)
	}
	for _, p := range []struct{ tenant, id string }{{"tenant-b", "l1"}, {"tenant-a", "l3"}, {"tenant-a", "l2"}} {
		meteredListener(t, m, p.tenant, sdkmetering.Point{Kind: sdkmetering.PointGateway, ID: p.id})
	}
	again, all := m.AllCounters()
	if again != start {
		t.Fatalf("start ID changed from %q to %q in one run", start, again)
	}
	var got []string
	for _, c := range all {
		got = append(got, c.TenantID+"/"+c.Point.ID)
	}
	if want := []string{"tenant-a/l2", "tenant-a/l3", "tenant-b/l1"}; !slices.Equal(got, want) {
		t.Fatalf("counters of %v, want %v", got, want)
	}
	if other, _ := New().AllCounters(); other == start {
		t.Fatalf("two meters share the start ID %q", start)
	}
}

func TestActiveCountsOpenConnectionsAndCloseCountsOnce(t *testing.T) {
	m := New()
	a, b := net.Pipe()
	defer b.Close()
	point := sdkmetering.Point{Kind: sdkmetering.PointUnitPort, Node: "n", ID: "p"}
	c, err := m.Conn(a, "tenant-a", point)
	if err != nil {
		t.Fatalf("Conn: %v", err)
	}
	if got := onlyCounters(t, m, "tenant-a"); got.ConnectionsActive != 1 || got.ConnectionsOpened != 1 {
		t.Fatalf("open: %+v, want opened=1 active=1", got)
	}
	_ = c.Close()
	_ = c.Close()
	if got := onlyCounters(t, m, "tenant-a"); got.ConnectionsActive != 0 || got.ConnectionsOpened != 1 {
		t.Fatalf("after two Close: %+v, want opened=1 active=0", got)
	}
}

func TestRefusesMissingTenantOrInvalidPoint(t *testing.T) {
	m := New()
	good := sdkmetering.Point{Kind: sdkmetering.PointGateway, ID: "l"}
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer raw.Close()

	for _, tenant := range []string{"", "  ", " tenant-a"} {
		if _, err := m.Listener(raw, tenant, good); !errors.Is(err, ErrTenantRequired) {
			t.Fatalf("Listener(%q) err = %v, want ErrTenantRequired", tenant, err)
		}
		if _, err := m.Counters(tenant); !errors.Is(err, ErrTenantRequired) {
			t.Fatalf("Counters(%q) err = %v, want ErrTenantRequired", tenant, err)
		}
	}
	for _, p := range []sdkmetering.Point{{}, {Kind: "other", ID: "l"}, {Kind: sdkmetering.PointUnitPort, ID: " "}} {
		if _, err := m.Listener(raw, "tenant-a", p); !errors.Is(err, ErrInvalidPoint) {
			t.Fatalf("Listener(point %+v) err = %v, want ErrInvalidPoint", p, err)
		}
	}
	if _, err := m.Listener(nil, "tenant-a", good); err == nil {
		t.Fatal("Listener(nil) succeeded")
	}
	if _, err := m.Conn(nil, "tenant-a", good); err == nil {
		t.Fatal("Conn(nil) succeeded")
	}
	if sets, _ := m.Counters("tenant-a"); len(sets) != 0 {
		t.Fatalf("refused points left counters: %+v", sets)
	}
}
