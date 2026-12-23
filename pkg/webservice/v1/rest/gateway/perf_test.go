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
	"context"
	"encoding/json"
	"net/http"
	"testing"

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
			if svc.calls != 0 {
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
			if svc.calls != 0 {
				t.Fatalf("a malformed query reached the backend")
			}
		})
	}
}

func ptrUint32(v uint32) *uint32 { return &v }
