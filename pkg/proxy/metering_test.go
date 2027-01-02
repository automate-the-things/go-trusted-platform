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

package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/proxy/metering"
	sdkmetering "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/metering"
)

// rawSession sends one HTTP/1.1 request on its own connection, reads the
// reply to EOF and returns the bytes it sent and received.
func rawSession(t *testing.T, addr, path string) (sent, received uint64) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer c.Close()
	req := "GET " + path + " HTTP/1.1\r\nHost: svc.example\r\nConnection: close\r\n\r\n"
	n, err := io.WriteString(c, req)
	if err != nil {
		t.Fatalf("write request: %v", err)
	}
	reply, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	if !strings.HasPrefix(string(reply), "HTTP/1.1 200") {
		t.Fatalf("reply = %q, want 200", reply)
	}
	return uint64(n), uint64(len(reply))
}

// settledCounters waits for tenant's connections at the listener to close
// and returns its one counter set.
func settledCounters(t *testing.T, m *metering.Meter, tenant string) sdkmetering.TrafficCounters {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	poll := time.NewTicker(10 * time.Millisecond)
	defer poll.Stop()
	for {
		sets, err := m.Counters(tenant)
		if err != nil {
			t.Fatalf("Counters(%q): %v", tenant, err)
		}
		if len(sets) != 1 {
			t.Fatalf("Counters(%q) = %+v, want one set", tenant, sets)
		}
		if sets[0].ConnectionsActive == 0 || time.Now().After(deadline) {
			return sets[0]
		}
		<-poll.C
	}
}

func listenerAddr(t *testing.T, e *Engine, id string) string {
	t.Helper()
	for _, l := range e.Status().Listeners {
		if l.ID == id {
			return l.BoundAddress
		}
	}
	t.Fatalf("listener %q not bound", id)
	return ""
}

// TestTenantListenersMeterTheirOwnSessions drives a recorded session of
// each tenant through its gateway listener and checks the counters equal
// the session, with the other tenant's traffic in neither.
func TestTenantListenersMeterTheirOwnSessions(t *testing.T) {
	backend := okBackend(t)
	cfg := publicConfig(backend.URL)
	cfg.Listeners = []ListenerConfig{
		{ID: "tenant-a-edge", Address: "127.0.0.1:0", Tenant: "tenant-a"},
		{ID: "tenant-b-edge", Address: "127.0.0.1:0", Tenant: "tenant-b"},
		{ID: "shared", Address: "127.0.0.1:0"},
	}
	m := metering.New()
	e, err := New(cfg, Deps{Audit: &captureSink{}, Logger: testLogger(), Meter: m})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := e.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = e.Stop(context.Background()) })

	var sentA, recvA, sentB, recvB uint64
	for i := 0; i < 3; i++ {
		s, r := rawSession(t, listenerAddr(t, e, "tenant-a-edge"), "/a")
		sentA, recvA = sentA+s, recvA+r
	}
	s, r := rawSession(t, listenerAddr(t, e, "tenant-b-edge"), "/a-much-longer-path-for-tenant-b")
	sentB, recvB = s, r
	rawSession(t, listenerAddr(t, e, "shared"), "/unmetered")

	a := settledCounters(t, m, "tenant-a")
	b := settledCounters(t, m, "tenant-b")
	wantPointA := sdkmetering.Point{Kind: sdkmetering.PointGateway, ID: "tenant-a-edge"}
	if a.Point != wantPointA || a.BytesIn != sentA || a.BytesOut != recvA || a.ConnectionsOpened != 3 || a.ConnectionsActive != 0 {
		t.Fatalf("tenant-a counters %+v, recorded sent=%d received=%d over 3 closed connections", a, sentA, recvA)
	}
	if b.Point.ID != "tenant-b-edge" || b.BytesIn != sentB || b.BytesOut != recvB || b.ConnectionsOpened != 1 || b.ConnectionsActive != 0 {
		t.Fatalf("tenant-b counters %+v, recorded sent=%d received=%d over 1 closed connection", b, sentB, recvB)
	}
}

func TestTenantListenerWithoutMeterIsRefused(t *testing.T) {
	cfg := publicConfig("http://127.0.0.1:1")
	cfg.Listeners[0].Tenant = "tenant-a"
	if _, err := New(cfg, Deps{Logger: testLogger()}); !errors.Is(err, ErrMeterRequired) {
		t.Fatalf("New without meter err = %v, want ErrMeterRequired", err)
	}
}

func TestListenerTenantWithSpacesIsRefused(t *testing.T) {
	for _, tenant := range []string{" ", "tenant-a ", " tenant-a"} {
		cfg := publicConfig("http://127.0.0.1:1")
		cfg.Listeners[0].Tenant = tenant
		if _, err := New(cfg, Deps{Logger: testLogger(), Meter: metering.New()}); !errors.Is(err, ErrListenerTenantInvalid) {
			t.Fatalf("tenant %q err = %v, want ErrListenerTenantInvalid", tenant, err)
		}
	}
}

func TestStartRefusesTenantListenerWhenMeterIsGone(t *testing.T) {
	cfg := publicConfig("http://127.0.0.1:1")
	cfg.Listeners[0].Tenant = "tenant-a"
	e, err := New(cfg, Deps{Logger: testLogger(), Meter: metering.New()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	e.deps.Meter = nil
	if err := e.Start(); !errors.Is(err, ErrMeterRequired) {
		_ = e.Stop(context.Background())
		t.Fatalf("Start err = %v, want ErrMeterRequired", err)
	}
	if err := e.Start(); !errors.Is(err, ErrMeterRequired) {
		t.Fatalf("second Start err = %v, want the engine left unstarted and ErrMeterRequired again", err)
	}
}
