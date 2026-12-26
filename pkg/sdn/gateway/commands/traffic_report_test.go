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
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/proxy"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/controlplane"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/proxysvc"
	gwstate "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/state"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil"
	sdkmetering "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/metering"
)

const reportedGateway = "gw-report"

// meteredRun is one run of a gateway with a metered proxy listener for
// tenant-a, and one client connection through it.
type meteredRun struct {
	client         *http.Client
	url            string
	sent, received atomic.Uint64
	stopReporter   context.CancelFunc
	reporterDone   chan struct{}
}

// startMeteredRun starts a real Gateway with a metered proxy and a
// reporter that posts its snapshots to controlPlane.
func startMeteredRun(t *testing.T, controlPlane, backend string) *meteredRun {
	t.Helper()
	bundle := testutil.GenerateTestTLSBundle(t)
	certFile, keyFile, caFile := writeKeypairFixtures(t, bundle, bundle.ServerCert, "server")
	handler, err := BuildProxyHandler(&proxysvc.Config{
		Enabled:   true,
		TLS:       proxysvc.TLSConfig{CertFile: certFile, KeyFile: keyFile, ClientCAFile: caFile},
		Listeners: []proxysvc.ListenerConfig{{ID: "edge-a", Address: "127.0.0.1:0", Tenant: "tenant-a"}},
		Routes: []proxysvc.RouteConfig{{
			ID: "echo", PathPrefix: "/echo", PoolID: "echo",
			Auth: proxysvc.AuthConfig{Mode: proxy.AuthModeMTLS},
		}},
		Pools: []proxysvc.PoolConfig{{ID: "echo", Backends: []proxysvc.BackendConfig{{URL: backend}}}},
	}, nil, nil, testLogger())
	if err != nil {
		t.Fatalf("BuildProxyHandler: %v", err)
	}
	gw := testGateway(t)
	if err := gw.RegisterServiceHandler(handler); err != nil {
		t.Fatalf("RegisterServiceHandler: %v", err)
	}
	if err := handler.Start(context.Background()); err != nil {
		t.Fatalf("start proxy handler: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = handler.Stop(ctx)
	})

	run := &meteredRun{
		url:          "https://" + handler.HealthSnapshot().Engine.Listeners[0].BoundAddress + "/echo/session",
		reporterDone: make(chan struct{}),
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: bundle.CAPool, Certificates: []tls.Certificate{bundle.ClientCert}, MinVersion: tls.VersionTLS13},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return &recordingConn{Conn: c, sent: &run.sent, received: &run.received}, nil
		},
	}
	t.Cleanup(transport.CloseIdleConnections)
	run.client = &http.Client{Timeout: 5 * time.Second, Transport: transport}

	reporter, err := controlplane.NewReporter(controlplane.ReporterConfig{
		CPBaseURL: controlPlane,
		GatewayID: reportedGateway,
		Interval:  10 * time.Millisecond,
		Collector: &snapshotCollector{gw: gw},
	})
	if err != nil {
		t.Fatalf("NewReporter: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	run.stopReporter = cancel
	go func() {
		defer close(run.reporterDone)
		_ = reporter.Start(ctx)
	}()
	t.Cleanup(run.stop)
	return run
}

// stop ends the run's reports, as a gateway that dies does.
func (r *meteredRun) stop() {
	r.stopReporter()
	<-r.reporterDone
}

func (r *meteredRun) get(t *testing.T) {
	t.Helper()
	resp, err := r.client.Get(r.url)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
}

// waitForTotal waits until the stored total of tenant-a is within the
// tolerance of conns connections of what the clients recorded.
func waitForTotal(t *testing.T, store gwstate.TrafficStore, in, out, conns uint64) {
	t.Helper()
	var got []sdkmetering.TrafficCounters
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		var err error
		if got, err = store.Totals(reportedGateway); err != nil {
			t.Fatalf("Totals: %v", err)
		}
		if len(got) == 1 && got[0].TenantID == "tenant-a" && got[0].ConnectionsOpened == conns &&
			got[0].Point == (sdkmetering.Point{Kind: sdkmetering.PointGateway, ID: "edge-a"}) &&
			sdkmetering.Within(got[0].BytesIn, in, conns) && sdkmetering.Within(got[0].BytesOut, out, conns) {
			return
		}
	}
	t.Fatalf("stored total = %+v, clients recorded sent=%d received=%d over %d connections", got, in, out, conns)
}

// TestReporter_SendsTrafficCounters reads a real gateway's telemetry off
// the wire, and restarts the gateway in the middle of a session: the total
// kept from the reports is what the clients of both runs recorded.
func TestReporter_SendsTrafficCounters(t *testing.T) {
	totals, err := gwstate.NewTrafficFileStore(filepath.Join(t.TempDir(), "traffic"))
	if err != nil {
		t.Fatalf("NewTrafficFileStore: %v", err)
	}
	controlPlane := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			GatewayID string                 `json:"gateway_id"`
			Traffic   *gwstate.TrafficReport `json:"traffic"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode telemetry: %v", err)
			return
		}
		if body.Traffic == nil || body.Traffic.StartID == "" {
			t.Errorf("telemetry traffic section = %+v, want one with a start ID", body.Traffic)
			return
		}
		if err := totals.Add(body.GatewayID, gwstate.DefaultLinkRateMbps, body.Traffic); err != nil {
			t.Errorf("Add: %v", err)
		}
	}))
	t.Cleanup(controlPlane.Close)
	backend := startEchoBackend(t)

	first := startMeteredRun(t, controlPlane.URL, backend.URL)
	first.get(t)
	first.get(t)
	// The connection is still open: the gateway stops in mid-session.
	waitForTotal(t, totals, first.sent.Load(), first.received.Load(), 1)
	first.stop()

	second := startMeteredRun(t, controlPlane.URL, backend.URL)
	second.get(t)
	waitForTotal(t, totals, first.sent.Load()+second.sent.Load(), first.received.Load()+second.received.Load(), 2)
}
