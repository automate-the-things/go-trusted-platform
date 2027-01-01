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

package commands

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/proxy"
	"github.com/jeremyhahn/go-trusted-platform/pkg/proxy/metering"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/proxysvc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil"
	sdkmetering "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/metering"
)

// recordingConn records the wire bytes a client sends and receives.
type recordingConn struct {
	net.Conn
	sent, received *atomic.Uint64
}

func (c *recordingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.received.Add(uint64(n))
	return n, err
}

func (c *recordingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.sent.Add(uint64(n))
	return n, err
}

// TestBuildProxyHandler_MetersTenantListenerTraffic drives a recorded mTLS
// session of tenant-a through its gatewayd listener and checks the
// tenant's counters equal the wire bytes the client recorded, while
// tenant-b's listener, which carried none of it, shows none.
func TestBuildProxyHandler_MetersTenantListenerTraffic(t *testing.T) {
	backend := startEchoBackend(t)
	bundle := testutil.GenerateTestTLSBundle(t)
	certFile, keyFile, caFile := writeKeypairFixtures(t, bundle, bundle.ServerCert, "server")
	cfg := &proxysvc.Config{
		Enabled: true,
		TLS:     proxysvc.TLSConfig{CertFile: certFile, KeyFile: keyFile, ClientCAFile: caFile},
		Listeners: []proxysvc.ListenerConfig{
			{ID: "edge-a", Address: "127.0.0.1:0", Tenant: "tenant-a"},
			{ID: "edge-b", Address: "127.0.0.1:0", Tenant: "tenant-b"},
		},
		Routes: []proxysvc.RouteConfig{{
			ID: "echo", PathPrefix: "/echo", PoolID: "echo",
			Auth: proxysvc.AuthConfig{Mode: proxy.AuthModeMTLS},
		}},
		Pools: []proxysvc.PoolConfig{{ID: "echo", Backends: []proxysvc.BackendConfig{{URL: backend.URL}}}},
	}
	handler, err := BuildProxyHandler(cfg, nil, nil, testLogger())
	if err != nil {
		t.Fatalf("BuildProxyHandler: %v", err)
	}
	if err := handler.Start(context.Background()); err != nil {
		t.Fatalf("start proxy handler: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = handler.Stop(ctx)
	})
	addr := ""
	for _, l := range handler.HealthSnapshot().Engine.Listeners {
		if l.ID == "edge-a" {
			addr = l.BoundAddress
		}
	}
	if addr == "" {
		t.Fatal("edge-a not bound")
	}

	var sent, received atomic.Uint64
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: bundle.CAPool, Certificates: []tls.Certificate{bundle.ClientCert}, MinVersion: tls.VersionTLS13},
		DialContext: func(ctx context.Context, network, a string) (net.Conn, error) {
			c, err := (&net.Dialer{}).DialContext(ctx, network, a)
			if err != nil {
				return nil, err
			}
			return &recordingConn{Conn: c, sent: &sent, received: &received}, nil
		},
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: transport}
	for i := 0; i < 2; i++ {
		resp, err := client.Get("https://" + addr + "/echo/session")
		if err != nil {
			t.Fatalf("GET: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
	}
	transport.CloseIdleConnections()

	var a sdkmetering.TrafficCounters
	deadline := time.Now().Add(5 * time.Second)
	poll := time.NewTicker(10 * time.Millisecond)
	defer poll.Stop()
	for {
		sets, err := handler.TrafficCounters("tenant-a")
		if err != nil {
			t.Fatalf("TrafficCounters(tenant-a): %v", err)
		}
		if len(sets) != 1 {
			t.Fatalf("tenant-a sets = %+v, want one", sets)
		}
		a = sets[0]
		if (a.ConnectionsActive == 0 && sdkmetering.Within(a.BytesIn, sent.Load(), 1) && sdkmetering.Within(a.BytesOut, received.Load(), 1)) || time.Now().After(deadline) {
			break
		}
		<-poll.C
	}
	if a.Point != (sdkmetering.Point{Kind: sdkmetering.PointGateway, ID: "edge-a"}) {
		t.Fatalf("tenant-a point = %+v", a.Point)
	}
	// The one connection's closing TLS alert is the stated tolerance.
	if !sdkmetering.Within(a.BytesIn, sent.Load(), 1) || !sdkmetering.Within(a.BytesOut, received.Load(), 1) ||
		a.BytesOut < received.Load() || a.ConnectionsOpened != 1 || a.ConnectionsActive != 0 {
		t.Fatalf("tenant-a counters %+v, client recorded sent=%d received=%d over one closed connection", a, sent.Load(), received.Load())
	}
	wantB := []sdkmetering.TrafficCounters{{TenantID: "tenant-b", Point: sdkmetering.Point{Kind: sdkmetering.PointGateway, ID: "edge-b"}}}
	if b, err := handler.TrafficCounters("tenant-b"); err != nil || len(b) != 1 || b[0] != wantB[0] {
		t.Fatalf("tenant-b counters = %+v, %v; want %+v: its own listener, none of tenant-a's traffic", b, err, wantB)
	}
	if _, err := handler.TrafficCounters(""); !errors.Is(err, metering.ErrTenantRequired) {
		t.Fatalf("TrafficCounters(\"\") err = %v, want ErrTenantRequired", err)
	}
}

func TestProxyHandlerWithoutMeterRefusesCounterReads(t *testing.T) {
	engine, err := proxy.New(proxy.Config{
		Listeners: []proxy.ListenerConfig{{ID: "l", Address: "127.0.0.1:0"}},
		Routes:    []proxy.RouteConfig{{ID: "r", PathPrefix: "/", PoolID: "p", Auth: proxy.AuthRequirements{Mode: proxy.AuthModePublic}}},
		Pools:     []proxy.BackendPoolConfig{{ID: "p", Backends: []proxy.BackendConfig{{URL: "http://127.0.0.1:1"}}}},
	}, proxy.Deps{})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	h, err := proxysvc.NewHandler(proxysvc.HandlerConfig{Engine: engine})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	var unavailable *proxysvc.ErrMeterUnavailable
	if _, err := h.TrafficCounters("tenant-a"); !errors.As(err, &unavailable) {
		t.Fatalf("err = %v, want ErrMeterUnavailable", err)
	}
}
