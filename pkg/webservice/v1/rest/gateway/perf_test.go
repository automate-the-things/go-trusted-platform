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
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

func TestPerfRouter_Datapath(t *testing.T) {
	var got *platformv1.GetPerfDatapathRequest
	svc := &mockLBGatewayService{
		datapathFunc: func(_ context.Context, req *platformv1.GetPerfDatapathRequest) (*platformv1.GetPerfDatapathResponse, error) {
			got = req
			return &platformv1.GetPerfDatapathResponse{
				Hits:               100,
				Misses:             7,
				Lost:               1,
				OffloadedFlowCount: 30,
				HwOffloadEnabled:   true,
				DatapathType:       "system",
				Bridge:             req.GetBridge(),
			}, nil
		},
	}
	rec := serveGateway(t, newGatewayStatusTestRouter(t, svc, admitAll), http.MethodGet, "/sdn/gateway/perf/datapath?bridge=br-int", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	if got.GetBridge() != "br-int" {
		t.Fatalf("backend got bridge %q, want br-int", got.GetBridge())
	}
	var dp rest.PerfDatapathResponse
	if err := json.Unmarshal(decodeIPAMEnvelope(t, rec).Payload, &dp); err != nil {
		t.Fatalf("decode datapath: %v", err)
	}
	want := rest.PerfDatapathResponse{
		Hits: 100, Misses: 7, Lost: 1, OffloadedFlowCount: 30,
		HWOffloadEnabled: true, DatapathType: "system", Bridge: "br-int",
	}
	if dp != want {
		t.Fatalf("datapath = %+v, want %+v", dp, want)
	}
}

func TestPerfRouter_Conntrack(t *testing.T) {
	cases := []struct {
		name     string
		query    string
		wantZone *uint32
	}{
		{"all zones", "", nil},
		{"zone 0", "?zone=0", ptrUint32(0)},
		{"zone 12", "?zone=12", ptrUint32(12)},
		{"zone 65535", "?zone=65535", ptrUint32(65535)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got *platformv1.GetPerfConntrackRequest
			svc := &mockLBGatewayService{
				conntrackFunc: func(_ context.Context, req *platformv1.GetPerfConntrackRequest) (*platformv1.GetPerfConntrackResponse, error) {
					got = req
					return &platformv1.GetPerfConntrackResponse{
						TotalEntries: 9,
						PerZone:      map[uint32]uint64{12: 4, 0: 5},
					}, nil
				},
			}
			rec := serveGateway(t, newGatewayStatusTestRouter(t, svc, admitAll), http.MethodGet, "/sdn/gateway/perf/conntrack"+tc.query, nil)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
			}
			switch {
			case tc.wantZone == nil && got.Zone != nil:
				t.Fatalf("backend got zone %d, want all zones", got.GetZone())
			case tc.wantZone != nil && (got.Zone == nil || got.GetZone() != *tc.wantZone):
				t.Fatalf("backend got zone %v, want %d", got.Zone, *tc.wantZone)
			}
			var ct rest.PerfConntrackResponse
			if err := json.Unmarshal(decodeIPAMEnvelope(t, rec).Payload, &ct); err != nil {
				t.Fatalf("decode conntrack: %v", err)
			}
			if ct.TotalEntries != 9 || ct.PerZone[12] != 4 || ct.PerZone[0] != 5 {
				t.Fatalf("conntrack = %+v", ct)
			}
		})
	}
}

func TestPerfRouter_ConntrackBadZone(t *testing.T) {
	for _, value := range []string{"", "-1", "65536", "4294967296", "zone7", "1.5"} {
		t.Run(value, func(t *testing.T) {
			svc := &mockLBGatewayService{}
			rec := serveGateway(t, newGatewayStatusTestRouter(t, svc, admitAll), http.MethodGet, "/sdn/gateway/perf/conntrack?zone="+value, nil)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("zone=%q status = %d, want 400 (body=%s)", value, rec.Code, rec.Body.String())
			}
			if svc.calls.Load() != 0 {
				t.Fatalf("zone=%q reached the backend", value)
			}
		})
	}
}

// TestPerfRouter_MalformedQueryRefused: URL.Query drops a malformed pair,
// so ?zone=%zz would read every zone; both routes refuse a malformed query
// string with 400 before the backend.
func TestPerfRouter_MalformedQueryRefused(t *testing.T) {
	for _, path := range []string{
		"/sdn/gateway/perf/conntrack?zone=%zz",
		"/sdn/gateway/perf/conntrack?zone=7&x=%zz",
		"/sdn/gateway/perf/datapath?bridge=%zz",
		"/sdn/gateway/perf/datapath?bridge=br-int&x=%zz",
	} {
		t.Run(path, func(t *testing.T) {
			svc := &mockLBGatewayService{}
			rec := serveGateway(t, newGatewayStatusTestRouter(t, svc, admitAll), http.MethodGet, path, nil)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400 (body=%s)", rec.Code, rec.Body.String())
			}
			if svc.calls.Load() != 0 {
				t.Fatalf("a malformed query reached the backend")
			}
		})
	}
}

func ptrUint32(v uint32) *uint32 { return &v }

const perfFlowsPath = "/sdn/gateway/perf/flows"

// mockPerfFlowsService adds the flow measurement to mockLBGatewayService.
type mockPerfFlowsService struct {
	mockLBGatewayService
	flowsFunc func(ctx context.Context, req *platformv1.GetPerfFlowsRequest) (*platformv1.GetPerfFlowsResponse, error)
}

func (m *mockPerfFlowsService) GetPerfFlows(ctx context.Context, req *platformv1.GetPerfFlowsRequest) (*platformv1.GetPerfFlowsResponse, error) {
	m.calls.Add(1)
	if m.flowsFunc != nil {
		return m.flowsFunc(ctx, req)
	}
	return &platformv1.GetPerfFlowsResponse{}, nil
}

// postPerfFlows sends body as it is, so a test can send what no JSON
// encoder writes.
func postPerfFlows(t *testing.T, svc platformv1.GatewayServiceServer, body string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	newGatewayStatusTestRouter(t, svc, admitAll).ServeHTTP(rec,
		httptest.NewRequest(http.MethodPost, perfFlowsPath, strings.NewReader(body)))
	return rec
}

func TestPerfRouter_Flows(t *testing.T) {
	var got *platformv1.GetPerfFlowsRequest
	svc := &mockPerfFlowsService{
		flowsFunc: func(_ context.Context, req *platformv1.GetPerfFlowsRequest) (*platformv1.GetPerfFlowsResponse, error) {
			got = req
			return &platformv1.GetPerfFlowsResponse{
				Installed:      5000,
				DurationNs:     250000000,
				FlowsPerSecond: 20000,
				Batched:        true,
				Bridge:         "br-int",
			}, nil
		},
	}
	rec := postPerfFlows(t, svc, `{"count":5000,"batch":true,"bridge":"br-int"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	if got.GetCount() != 5000 || !got.GetBatch() || got.GetBridge() != "br-int" {
		t.Fatalf("backend got count %d, batch %t, bridge %q", got.GetCount(), got.GetBatch(), got.GetBridge())
	}
	// The daemon's REST server encodes rest.PerfFlowsResponse.
	want, err := json.Marshal(rest.PerfFlowsResponse{
		Installed: 5000, DurationNs: 250000000, FlowsPerSecond: 20000, Batched: true, Bridge: "br-int",
	})
	if err != nil {
		t.Fatalf("encode the daemon's answer: %v", err)
	}
	var payload bytes.Buffer
	if err := json.Compact(&payload, decodeIPAMEnvelope(t, rec).Payload); err != nil {
		t.Fatalf("compact the payload: %v", err)
	}
	if payload.String() != string(want) {
		t.Fatalf("payload = %s, want %s", payload.String(), want)
	}
}

// TestPerfRouter_FlowsDefaults: an empty object leaves every choice to the
// service, which picks its own count and bridge.
func TestPerfRouter_FlowsDefaults(t *testing.T) {
	var got *platformv1.GetPerfFlowsRequest
	svc := &mockPerfFlowsService{
		flowsFunc: func(_ context.Context, req *platformv1.GetPerfFlowsRequest) (*platformv1.GetPerfFlowsResponse, error) {
			got = req
			return &platformv1.GetPerfFlowsResponse{Installed: 1000}, nil
		},
	}
	rec := postPerfFlows(t, svc, `{}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	if got == nil || got.GetCount() != 0 || got.GetBatch() || got.GetBridge() != "" {
		t.Fatalf("backend got %+v, want an empty request", got)
	}
}

func TestPerfRouter_FlowsBodyRefused(t *testing.T) {
	const limit = 4 << 10
	object := `{"count":10}`
	cases := []struct {
		name string
		body string
		want int
	}{
		{"empty", "", http.StatusBadRequest},
		{"malformed", `{"count":`, http.StatusBadRequest},
		{"negative count", `{"count":-1}`, http.StatusBadRequest},
		{"count over 32 bits", `{"count":4294967296}`, http.StatusBadRequest},
		{"a second value", object + `{"count":20}`, http.StatusBadRequest},
		{"data after the value", object + "x", http.StatusBadRequest},
		{"an unknown field", `{"count":10,"table":0}`, http.StatusBadRequest},
		{"a value over 4 KiB", `{"bridge":"` + strings.Repeat("b", limit) + `"}`, http.StatusBadRequest},
		{"padding over 4 KiB", object + strings.Repeat(" ", limit+1-len(object)), http.StatusBadRequest},
		{"exactly 4 KiB", object + strings.Repeat(" ", limit-len(object)), http.StatusOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc := &mockPerfFlowsService{}
			rec := postPerfFlows(t, svc, tc.body)
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d (body=%s)", rec.Code, tc.want, rec.Body.String())
			}
			wantCalls := int64(0)
			if tc.want == http.StatusOK {
				wantCalls = 1
			}
			if svc.calls.Load() != wantCalls {
				t.Fatalf("backend called %d times, want %d", svc.calls.Load(), wantCalls)
			}
		})
	}
}

func TestPerfRouter_FlowsErrors(t *testing.T) {
	for _, tc := range []struct {
		code codes.Code
		want int
	}{
		{codes.InvalidArgument, http.StatusBadRequest},
		{codes.NotFound, http.StatusNotFound},
		{codes.FailedPrecondition, http.StatusConflict},
		{codes.Unavailable, http.StatusServiceUnavailable},
	} {
		t.Run(tc.code.String(), func(t *testing.T) {
			svc := &mockPerfFlowsService{
				flowsFunc: func(context.Context, *platformv1.GetPerfFlowsRequest) (*platformv1.GetPerfFlowsResponse, error) {
					return nil, status.Error(tc.code, "from the service")
				},
			}
			if rec := postPerfFlows(t, svc, `{}`); rec.Code != tc.want {
				t.Fatalf("status = %d, want %d (body=%s)", rec.Code, tc.want, rec.Body.String())
			}
		})
	}
	t.Run("no service", func(t *testing.T) {
		if rec := postPerfFlows(t, nil, `{}`); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503 (body=%s)", rec.Code, rec.Body.String())
		}
	})
	t.Run("no guard", func(t *testing.T) {
		svc := &mockPerfFlowsService{}
		rec := serveGateway(t, newGatewayStatusTestRouter(t, svc, nil), http.MethodPost, perfFlowsPath, rest.PerfFlowsRequest{})
		if rec.Code != http.StatusForbidden || svc.calls.Load() != 0 {
			t.Fatalf("status = %d with %d backend calls, want 403 with none", rec.Code, svc.calls.Load())
		}
	})
}

// TestPerfRouter_FlowsIsNotAGet: a run changes the bridge, so a GET, which
// a browser sends on its own, must not start one.
func TestPerfRouter_FlowsIsNotAGet(t *testing.T) {
	svc := &mockPerfFlowsService{}
	mr := newGatewayStatusTestRouter(t, svc, admitAll)
	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPut, http.MethodDelete} {
		rec := serveGateway(t, mr, method, perfFlowsPath, rest.PerfFlowsRequest{})
		// The mux answers 404 or 405 by where the route is mounted.
		if rec.Code != http.StatusNotFound && rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s = %d, want no route", method, rec.Code)
		}
	}
	if svc.calls.Load() != 0 {
		t.Fatalf("backend called %d times without a POST", svc.calls.Load())
	}
}

// TestPerfRouter_FlowsOutliveTheWriteTimeout: the server's write timeout has
// passed before the handler runs, as a long run leaves it. The measurement's
// answer arrives; its neighbour, which keeps the timeout, loses its own.
func TestPerfRouter_FlowsOutliveTheWriteTimeout(t *testing.T) {
	svc := &mockPerfFlowsService{
		flowsFunc: func(context.Context, *platformv1.GetPerfFlowsRequest) (*platformv1.GetPerfFlowsResponse, error) {
			return &platformv1.GetPerfFlowsResponse{Installed: 1000}, nil
		},
	}
	server := httptest.NewUnstartedServer(newGatewayStatusTestRouter(t, svc, admitAll))
	server.Config.WriteTimeout = time.Nanosecond
	server.Start()
	t.Cleanup(server.Close)

	resp, err := server.Client().Post(server.URL+perfFlowsPath, "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("the answer did not outlive the write timeout: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read the answer: %v", err)
	}
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"installed":1000`) {
		t.Fatalf("status = %d, body = %s", resp.StatusCode, body)
	}

	short, err := server.Client().Get(server.URL + "/sdn/gateway/perf/datapath")
	if err == nil {
		short.Body.Close()
		t.Fatal("the datapath read answered after the write timeout, so this server proves nothing")
	}
}

// TestPerfRouter_FlowsRunIsBounded: the service gets 60 seconds, and a run
// cut short is an error, not a measurement.
func TestPerfRouter_FlowsRunIsBounded(t *testing.T) {
	const window = 60 * time.Second
	var remaining time.Duration
	var bounded bool
	svc := &mockPerfFlowsService{
		flowsFunc: func(ctx context.Context, _ *platformv1.GetPerfFlowsRequest) (*platformv1.GetPerfFlowsResponse, error) {
			var deadline time.Time
			deadline, bounded = ctx.Deadline()
			remaining = time.Until(deadline)
			return nil, status.FromContextError(context.DeadlineExceeded).Err()
		},
	}
	rec := postPerfFlows(t, svc, `{}`)
	if !bounded {
		t.Fatal("the run has no deadline")
	}
	if remaining > window || remaining < window-10*time.Second {
		t.Fatalf("the run has %s left, want about %s", remaining, window)
	}
	if rec.Code != http.StatusGatewayTimeout {
		t.Fatalf("status = %d, want 504 (body=%s)", rec.Code, rec.Body.String())
	}
}
