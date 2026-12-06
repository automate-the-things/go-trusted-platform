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
	"fmt"
	"net/http"
	"strings"
	"testing"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// refusingGateway fails the test if a VIP write reaches the service: an
// oversized request must be refused before the protobuf request is built.
type refusingGateway struct {
	fakeSharedGateway
	t *testing.T
}

func (g *refusingGateway) AddVIP(context.Context, *platformv1.AddVIPRequest) (*platformv1.AddVIPResponse, error) {
	g.t.Error("AddVIP reached the service with an oversized request")
	return &platformv1.AddVIPResponse{}, nil
}

func (g *refusingGateway) SetVIPBackends(context.Context, *platformv1.SetVIPBackendsRequest) (*platformv1.SetVIPBackendsResponse, error) {
	g.t.Error("SetVIPBackends reached the service with an oversized request")
	return &platformv1.SetVIPBackendsResponse{}, nil
}

// backendsJSON renders n small backends.
func backendsJSON(n int) string {
	parts := make([]string, n)
	for i := range parts {
		parts[i] = fmt.Sprintf(`{"address":"198.51.100.%d","port":%d}`, i%250+1, 1000+i%60000)
	}
	return "[" + strings.Join(parts, ",") + "]"
}

// The VIP writes refuse a body over the byte limit and a backends list over
// the backend limit with 400, before decoding the rest or building the
// protobuf request (#2703 Codex).
func TestLBRouter_VIPWritesRefuseOversizedRequests(t *testing.T) {
	const vipPath = "/sdn/gateway/lb/vips"
	const backendsPath = "/sdn/gateway/lb/vips/tcp/192.0.2.10/443/backends"
	tooMany := backendsJSON(1025)
	huge := strings.Repeat("x", 2<<20)
	for _, tc := range []struct{ name, method, path, body string }{
		{"add: body over the byte limit", http.MethodPost, vipPath,
			`{"address":"192.0.2.10","port":443,"protocol":"tcp","algorithm":"` + huge + `"}`},
		{"add: too many backends", http.MethodPost, vipPath,
			`{"address":"192.0.2.10","port":443,"protocol":"tcp","backends":` + tooMany + `}`},
		{"set: body over the byte limit", http.MethodPut, backendsPath,
			`{"backends":[],"pad":"` + huge + `"}`},
		{"set: too many backends", http.MethodPut, backendsPath,
			`{"backends":` + tooMany + `}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := &refusingGateway{fakeSharedGateway: *newFakeSharedGateway(), t: t}
			mr := newLBTestMux(t, svc)
			rec := serveJSON(mr, tc.method, tc.path, tc.body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", rec.Code)
			}
		})
	}
}

// TestLBRouter_VIPWritesRefuseTrailingData: a valid VIP document followed by
// a second document or excess bytes, even past the byte limit, is refused
// before AddVIP or SetVIPBackends is reached (#2703 Codex P1).
func TestLBRouter_VIPWritesRefuseTrailingData(t *testing.T) {
	const vipPath = "/sdn/gateway/lb/vips"
	const backendsPath = "/sdn/gateway/lb/vips/tcp/192.0.2.10/443/backends"
	const vip = `{"address":"192.0.2.10","port":443,"protocol":"tcp"}`
	const backends = `{"backends":[]}`
	huge := strings.Repeat("x", 2<<20)
	for _, tc := range []struct{ name, method, path, body string }{
		{"add: a second document", http.MethodPost, vipPath, vip + vip},
		{"add: trailing bytes", http.MethodPost, vipPath, vip + " garbage"},
		{"add: trailing bytes over the byte limit", http.MethodPost, vipPath, vip + huge},
		{"set: a second document", http.MethodPut, backendsPath, backends + backends},
		{"set: trailing bytes over the byte limit", http.MethodPut, backendsPath, backends + huge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := &refusingGateway{fakeSharedGateway: *newFakeSharedGateway(), t: t}
			mr := newLBTestMux(t, svc)
			rec := serveJSON(mr, tc.method, tc.path, tc.body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", rec.Code)
			}
		})
	}
}

// The limit admits a full backend list.
func TestLBRouter_VIPWritesAdmitTheBackendLimit(t *testing.T) {
	mr := newLBTestMux(t, newFakeSharedGateway())
	rec := serveJSON(mr, http.MethodPost, "/sdn/gateway/lb/vips",
		`{"address":"192.0.2.10","port":443,"protocol":"tcp","backends":`+backendsJSON(1024)+`}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201 (body=%.200s)", rec.Code, rec.Body.String())
	}
}
