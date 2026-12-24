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
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// mockLBGatewayService implements the load balancer, NAT64 and perf RPCs
// of platformv1.GatewayServiceServer for the REST router tests. Every
// call is counted so a test can show a refused request never reached it.
type mockLBGatewayService struct {
	platformv1.UnimplementedGatewayServiceServer

	calls int

	addVIPFunc      func(ctx context.Context, req *platformv1.AddVIPRequest) (*platformv1.AddVIPResponse, error)
	listVIPsFunc    func(ctx context.Context, req *platformv1.ListVIPsRequest) (*platformv1.ListVIPsResponse, error)
	getVIPFunc      func(ctx context.Context, req *platformv1.GetVIPRequest) (*platformv1.GetVIPResponse, error)
	removeVIPFunc   func(ctx context.Context, req *platformv1.RemoveVIPRequest) (*platformv1.RemoveVIPResponse, error)
	setBackendsFunc func(ctx context.Context, req *platformv1.SetVIPBackendsRequest) (*platformv1.SetVIPBackendsResponse, error)
	lbStatusFunc    func(ctx context.Context, req *platformv1.GetLBStatusRequest) (*platformv1.GetLBStatusResponse, error)
	nat64Func       func(ctx context.Context, req *platformv1.GetNAT64StatusRequest) (*platformv1.GetNAT64StatusResponse, error)
	datapathFunc    func(ctx context.Context, req *platformv1.GetPerfDatapathRequest) (*platformv1.GetPerfDatapathResponse, error)
	conntrackFunc   func(ctx context.Context, req *platformv1.GetPerfConntrackRequest) (*platformv1.GetPerfConntrackResponse, error)
}

var errMockUnimplemented = status.Error(codes.Unimplemented, "not implemented")

func (m *mockLBGatewayService) AddVIP(ctx context.Context, req *platformv1.AddVIPRequest) (*platformv1.AddVIPResponse, error) {
	m.calls++
	if m.addVIPFunc != nil {
		return m.addVIPFunc(ctx, req)
	}
	return nil, errMockUnimplemented
}

func (m *mockLBGatewayService) ListVIPs(ctx context.Context, req *platformv1.ListVIPsRequest) (*platformv1.ListVIPsResponse, error) {
	m.calls++
	if m.listVIPsFunc != nil {
		return m.listVIPsFunc(ctx, req)
	}
	return nil, errMockUnimplemented
}

func (m *mockLBGatewayService) GetVIP(ctx context.Context, req *platformv1.GetVIPRequest) (*platformv1.GetVIPResponse, error) {
	m.calls++
	if m.getVIPFunc != nil {
		return m.getVIPFunc(ctx, req)
	}
	return nil, errMockUnimplemented
}

func (m *mockLBGatewayService) RemoveVIP(ctx context.Context, req *platformv1.RemoveVIPRequest) (*platformv1.RemoveVIPResponse, error) {
	m.calls++
	if m.removeVIPFunc != nil {
		return m.removeVIPFunc(ctx, req)
	}
	return nil, errMockUnimplemented
}

func (m *mockLBGatewayService) SetVIPBackends(ctx context.Context, req *platformv1.SetVIPBackendsRequest) (*platformv1.SetVIPBackendsResponse, error) {
	m.calls++
	if m.setBackendsFunc != nil {
		return m.setBackendsFunc(ctx, req)
	}
	return nil, errMockUnimplemented
}

func (m *mockLBGatewayService) GetLBStatus(ctx context.Context, req *platformv1.GetLBStatusRequest) (*platformv1.GetLBStatusResponse, error) {
	m.calls++
	if m.lbStatusFunc != nil {
		return m.lbStatusFunc(ctx, req)
	}
	return nil, errMockUnimplemented
}

func (m *mockLBGatewayService) GetNAT64Status(ctx context.Context, req *platformv1.GetNAT64StatusRequest) (*platformv1.GetNAT64StatusResponse, error) {
	m.calls++
	if m.nat64Func != nil {
		return m.nat64Func(ctx, req)
	}
	return nil, errMockUnimplemented
}

func (m *mockLBGatewayService) GetPerfDatapath(ctx context.Context, req *platformv1.GetPerfDatapathRequest) (*platformv1.GetPerfDatapathResponse, error) {
	m.calls++
	if m.datapathFunc != nil {
		return m.datapathFunc(ctx, req)
	}
	return nil, errMockUnimplemented
}

func (m *mockLBGatewayService) GetPerfConntrack(ctx context.Context, req *platformv1.GetPerfConntrackRequest) (*platformv1.GetPerfConntrackResponse, error) {
	m.calls++
	if m.conntrackFunc != nil {
		return m.conntrackFunc(ctx, req)
	}
	return nil, errMockUnimplemented
}

// admitAll stands in for the system tenant guard in the handler tests.
func admitAll(next http.Handler) http.Handler { return next }

// grantedScopes is a ScopeAuthorizer whose caller holds exactly the listed
// scopes: a route needing any other answers 403.
type grantedScopes []string

func (g grantedScopes) RequireScope(scope string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			for _, held := range g {
				if held == scope {
					next.ServeHTTP(w, req)
					return
				}
			}
			http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
		})
	}
}

// allSDNScopes holds every scope the load balancer, NAT64 and perf routes
// need.
var allSDNScopes = grantedScopes{"sdn:read", "sdn:write", "sdn:delete"}

// newGatewayStatusTestRouter mounts the load balancer, NAT64 and perf
// routers on one mux, each behind guard and a caller holding every sdn
// scope.
func newGatewayStatusTestRouter(t *testing.T, svc platformv1.GatewayServiceServer, guard func(http.Handler) http.Handler) *mux.Router {
	t.Helper()
	return newScopedGatewayTestRouter(t, svc, guard, allSDNScopes)
}

// newScopedGatewayTestRouter mounts the three routers behind guard and
// authorizer; a nil guard or authorizer is left unset.
func newScopedGatewayTestRouter(
	t *testing.T,
	svc platformv1.GatewayServiceServer,
	guard func(http.Handler) http.Handler,
	authorizer middleware.ScopeAuthorizer,
) *mux.Router {
	t.Helper()
	logger := logging.NewLogger(slog.LevelError, io.Discard)
	writer := response.NewResponseWriter(logger, nil)
	mr := mux.NewRouter()
	lb := NewLBRouter(logger, svc, writer)
	nat := NewNAT64Router(logger, svc, writer)
	perf := NewPerfRouter(logger, svc, writer)
	if guard != nil {
		lb.SetSystemTenantGuard(guard)
		nat.SetSystemTenantGuard(guard)
		perf.SetSystemTenantGuard(guard)
	}
	if authorizer != nil {
		lb.SetScopeAuthorizer(authorizer)
		nat.SetScopeAuthorizer(authorizer)
		perf.SetScopeAuthorizer(authorizer)
	}
	lb.RegisterRoutes(mr)
	nat.RegisterRoutes(mr)
	perf.RegisterRoutes(mr)
	return mr
}

func serveGateway(t *testing.T, mr *mux.Router, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, reader)
	rec := httptest.NewRecorder()
	mr.ServeHTTP(rec, req)
	return rec
}

func testVIPStatus(address string, port uint32) *platformv1.VIPStatus {
	return &platformv1.VIPStatus{
		Vip: &platformv1.VIPConfig{
			Address:   address,
			Port:      port,
			Protocol:  "tcp",
			Algorithm: "round-robin",
		},
		CtZone:  7,
		GroupId: 42,
		Backends: []*platformv1.VIPBackendStatus{{
			Backend: &platformv1.VIPBackend{Address: "192.0.2.10", Port: 8080, Weight: 3},
			Healthy: true,
		}},
	}
}

func decodeVIP(t *testing.T, rec *httptest.ResponseRecorder) rest.LBVIPResponse {
	t.Helper()
	var vip rest.LBVIPResponse
	if err := json.Unmarshal(decodeIPAMEnvelope(t, rec).Payload, &vip); err != nil {
		t.Fatalf("decode VIP: %v", err)
	}
	return vip
}

func TestLBRouter_AddVIP(t *testing.T) {
	var got *platformv1.AddVIPRequest
	svc := &mockLBGatewayService{
		addVIPFunc: func(_ context.Context, req *platformv1.AddVIPRequest) (*platformv1.AddVIPResponse, error) {
			got = req
			return &platformv1.AddVIPResponse{Vip: testVIPStatus("198.51.100.5", 443)}, nil
		},
	}
	mr := newGatewayStatusTestRouter(t, svc, admitAll)
	rec := serveGateway(t, mr, http.MethodPost, "/sdn/gateway/lb/vips", rest.LBVIPRequest{
		Address:   "198.51.100.5",
		Port:      443,
		Protocol:  "tcp",
		Algorithm: "round-robin",
		Backends:  []rest.LBBackend{{Address: "192.0.2.10", Port: 8080, Weight: 3}},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201 (body=%s)", rec.Code, rec.Body.String())
	}
	vip := got.GetVip()
	if vip.GetAddress() != "198.51.100.5" || vip.GetPort() != 443 || vip.GetProtocol() != "tcp" || vip.GetAlgorithm() != "round-robin" {
		t.Fatalf("backend got VIP %+v", vip)
	}
	if len(vip.GetBackends()) != 1 || vip.GetBackends()[0].GetPort() != 8080 || vip.GetBackends()[0].GetWeight() != 3 {
		t.Fatalf("backend got backends %+v", vip.GetBackends())
	}
	resp := decodeVIP(t, rec)
	if resp.Address != "198.51.100.5" || resp.Port != 443 || resp.CTZone != 7 || resp.GroupID != 42 {
		t.Fatalf("response VIP = %+v", resp)
	}
	if len(resp.Backends) != 1 || !resp.Backends[0].Healthy || resp.Backends[0].Backend.Port != 8080 {
		t.Fatalf("response backends = %+v", resp.Backends)
	}
}

func TestLBRouter_ListVIPs(t *testing.T) {
	svc := &mockLBGatewayService{
		listVIPsFunc: func(context.Context, *platformv1.ListVIPsRequest) (*platformv1.ListVIPsResponse, error) {
			return &platformv1.ListVIPsResponse{Vips: []*platformv1.VIPStatus{
				testVIPStatus("198.51.100.5", 443),
				testVIPStatus("198.51.100.6", 80),
			}}, nil
		},
	}
	rec := serveGateway(t, newGatewayStatusTestRouter(t, svc, admitAll), http.MethodGet, "/sdn/gateway/lb/vips", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	var list rest.LBVIPListResponse
	if err := json.Unmarshal(decodeIPAMEnvelope(t, rec).Payload, &list); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if list.Count != 2 || len(list.VIPs) != 2 || list.VIPs[1].Port != 80 {
		t.Fatalf("list = %+v", list)
	}
}

func TestLBRouter_GetVIP(t *testing.T) {
	var got *platformv1.GetVIPRequest
	svc := &mockLBGatewayService{
		getVIPFunc: func(_ context.Context, req *platformv1.GetVIPRequest) (*platformv1.GetVIPResponse, error) {
			got = req
			return &platformv1.GetVIPResponse{Vip: testVIPStatus("198.51.100.5", 443)}, nil
		},
	}
	rec := serveGateway(t, newGatewayStatusTestRouter(t, svc, admitAll), http.MethodGet, "/sdn/gateway/lb/vips/tcp/198.51.100.5/443", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	if got.GetProtocol() != "tcp" || got.GetAddress() != "198.51.100.5" || got.GetPort() != 443 {
		t.Fatalf("backend got %+v", got)
	}
	if vip := decodeVIP(t, rec); vip.Address != "198.51.100.5" {
		t.Fatalf("response VIP = %+v", vip)
	}
}

func TestLBRouter_GetVIP_IPv6(t *testing.T) {
	var got *platformv1.GetVIPRequest
	svc := &mockLBGatewayService{
		getVIPFunc: func(_ context.Context, req *platformv1.GetVIPRequest) (*platformv1.GetVIPResponse, error) {
			got = req
			return &platformv1.GetVIPResponse{Vip: testVIPStatus("2001:db8::5", 443)}, nil
		},
	}
	rec := serveGateway(t, newGatewayStatusTestRouter(t, svc, admitAll), http.MethodGet, "/sdn/gateway/lb/vips/udp/2001:db8::5/443", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	if got.GetProtocol() != "udp" || got.GetAddress() != "2001:db8::5" || got.GetPort() != 443 {
		t.Fatalf("backend got %+v", got)
	}
	if vip := decodeVIP(t, rec); vip.Address != "2001:db8::5" {
		t.Fatalf("response VIP = %+v", vip)
	}
}

func TestLBRouter_RemoveVIP(t *testing.T) {
	var got *platformv1.RemoveVIPRequest
	svc := &mockLBGatewayService{
		removeVIPFunc: func(_ context.Context, req *platformv1.RemoveVIPRequest) (*platformv1.RemoveVIPResponse, error) {
			got = req
			return &platformv1.RemoveVIPResponse{}, nil
		},
	}
	rec := serveGateway(t, newGatewayStatusTestRouter(t, svc, admitAll), http.MethodDelete, "/sdn/gateway/lb/vips/tcp/198.51.100.5/443", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	if got.GetProtocol() != "tcp" || got.GetAddress() != "198.51.100.5" || got.GetPort() != 443 {
		t.Fatalf("backend got %+v", got)
	}
	var action rest.GatewayActionResponse
	if err := json.Unmarshal(decodeIPAMEnvelope(t, rec).Payload, &action); err != nil {
		t.Fatalf("decode action: %v", err)
	}
	if action.ResourceID != "tcp/198.51.100.5:443" || action.ResourceType != "vip" || action.Action != "remove" || !action.Success {
		t.Fatalf("action = %+v", action)
	}
}

func TestLBRouter_SetBackends(t *testing.T) {
	var got *platformv1.SetVIPBackendsRequest
	svc := &mockLBGatewayService{
		setBackendsFunc: func(_ context.Context, req *platformv1.SetVIPBackendsRequest) (*platformv1.SetVIPBackendsResponse, error) {
			got = req
			return &platformv1.SetVIPBackendsResponse{Vip: testVIPStatus("198.51.100.5", 443)}, nil
		},
	}
	rec := serveGateway(t, newGatewayStatusTestRouter(t, svc, admitAll), http.MethodPut,
		"/sdn/gateway/lb/vips/tcp/198.51.100.5/443/backends",
		rest.LBSetBackendsRequest{Backends: []rest.LBBackend{
			{Address: "192.0.2.10", Port: 8080, Weight: 3},
			{Address: "192.0.2.11", Port: 8081},
		}})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	if got.GetPort() != 443 || len(got.GetBackends()) != 2 || got.GetBackends()[1].GetAddress() != "192.0.2.11" || got.GetBackends()[1].GetPort() != 8081 {
		t.Fatalf("backend got %+v", got)
	}
	if vip := decodeVIP(t, rec); vip.GroupID != 42 {
		t.Fatalf("response VIP = %+v", vip)
	}
}

func TestLBRouter_Status(t *testing.T) {
	reconciled := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	svc := &mockLBGatewayService{
		lbStatusFunc: func(context.Context, *platformv1.GetLBStatusRequest) (*platformv1.GetLBStatusResponse, error) {
			return &platformv1.GetLBStatusResponse{Status: &platformv1.LBStatus{
				Active:          true,
				VipCount:        2,
				HealthyBackends: 3,
				TotalBackends:   4,
				LastReconcile:   timestamppb.New(reconciled),
			}}, nil
		},
	}
	rec := serveGateway(t, newGatewayStatusTestRouter(t, svc, admitAll), http.MethodGet, "/sdn/gateway/lb/status", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	var st rest.LBStatusResponse
	if err := json.Unmarshal(decodeIPAMEnvelope(t, rec).Payload, &st); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if !st.Active || st.VIPCount != 2 || st.HealthyBackends != 3 || st.TotalBackends != 4 || !st.LastReconcile.Equal(reconciled) || st.Timestamp.IsZero() {
		t.Fatalf("status = %+v", st)
	}
}

func TestLBRouter_RefusesBadPort(t *testing.T) {
	cases := []struct {
		name   string
		method string
		path   string
		body   any
	}{
		{"path port zero", http.MethodGet, "/sdn/gateway/lb/vips/tcp/198.51.100.5/0", nil},
		{"path port above 65535", http.MethodGet, "/sdn/gateway/lb/vips/tcp/198.51.100.5/65979", nil},
		{"path port not a number", http.MethodDelete, "/sdn/gateway/lb/vips/tcp/198.51.100.5/https", nil},
		{"path port negative", http.MethodDelete, "/sdn/gateway/lb/vips/tcp/198.51.100.5/-1", nil},
		{"backends path port above 65535", http.MethodPut, "/sdn/gateway/lb/vips/tcp/198.51.100.5/70000/backends",
			rest.LBSetBackendsRequest{Backends: []rest.LBBackend{{Address: "192.0.2.10", Port: 8080}}}},
		{"body port zero", http.MethodPost, "/sdn/gateway/lb/vips",
			map[string]any{"address": "198.51.100.5", "port": 0, "protocol": "tcp"}},
		{"body port above 65535", http.MethodPost, "/sdn/gateway/lb/vips",
			map[string]any{"address": "198.51.100.5", "port": 65979, "protocol": "tcp"}},
		{"body backend port zero", http.MethodPost, "/sdn/gateway/lb/vips",
			map[string]any{"address": "198.51.100.5", "port": 443, "protocol": "tcp",
				"backends": []map[string]any{{"address": "192.0.2.10", "port": 0}}}},
		{"body backend port above 65535", http.MethodPut, "/sdn/gateway/lb/vips/tcp/198.51.100.5/443/backends",
			map[string]any{"backends": []map[string]any{{"address": "192.0.2.10", "port": 70000}}}},
		{"set backends port zero", http.MethodPut, "/sdn/gateway/lb/vips/tcp/198.51.100.5/443/backends",
			map[string]any{"backends": []map[string]any{{"address": "192.0.2.10", "port": 0}}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc := &mockLBGatewayService{}
			rec := serveGateway(t, newGatewayStatusTestRouter(t, svc, admitAll), tc.method, tc.path, tc.body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400 (body=%s)", rec.Code, rec.Body.String())
			}
			if svc.calls != 0 {
				t.Fatalf("backend called %d times; a bad port must never reach it", svc.calls)
			}
		})
	}
}

// TestLBRouter_RefusesOversizedBody: add and replace stop reading a body
// past maxLBRequestBody and answer 400 with no backend call.
func TestLBRouter_RefusesOversizedBody(t *testing.T) {
	oversized := `{"address":"` + strings.Repeat("a", maxLBRequestBody) + `","port":443,"protocol":"tcp"}`
	for _, rt := range []struct{ method, path string }{
		{http.MethodPost, "/sdn/gateway/lb/vips"},
		{http.MethodPut, "/sdn/gateway/lb/vips/tcp/198.51.100.5/443/backends"},
	} {
		t.Run(rt.method, func(t *testing.T) {
			svc := &mockLBGatewayService{}
			req := httptest.NewRequest(rt.method, rt.path, strings.NewReader(oversized))
			rec := httptest.NewRecorder()
			newGatewayStatusTestRouter(t, svc, admitAll).ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", rec.Code)
			}
			if svc.calls != 0 {
				t.Fatalf("an oversized body reached the backend")
			}
		})
	}
}

// TestLBRouter_RefusesDataAfterTheBody: a complete, valid first JSON value
// does not admit what follows it. A stream of unknown length that runs past
// maxLBRequestBody after that value, and one that carries a second value,
// both answer 400 with no backend call; trailing white space within the cap
// is still accepted.
func TestLBRouter_RefusesDataAfterTheBody(t *testing.T) {
	const valid = `{"address":"198.51.100.5","port":443,"protocol":"tcp",` +
		`"backends":[{"address":"192.0.2.10","port":8080,"weight":1}]}`
	for _, rt := range []struct{ method, path string }{
		{http.MethodPost, "/sdn/gateway/lb/vips"},
		{http.MethodPut, "/sdn/gateway/lb/vips/tcp/198.51.100.5/443/backends"},
	} {
		for _, tc := range []struct {
			name, trailer string
			refused       bool
		}{
			{"past the cap", strings.Repeat(" ", maxLBRequestBody), true},
			{"second value", valid, true},
			{"white space", "\n", false},
		} {
			t.Run(rt.method+" "+tc.name, func(t *testing.T) {
				svc := &mockLBGatewayService{}
				// A MultiReader hides the length, as a chunked body does.
				req := httptest.NewRequest(rt.method, rt.path,
					io.MultiReader(strings.NewReader(valid), strings.NewReader(tc.trailer)))
				if req.ContentLength != -1 {
					t.Fatalf("ContentLength = %d, want unknown", req.ContentLength)
				}
				rec := httptest.NewRecorder()
				newGatewayStatusTestRouter(t, svc, admitAll).ServeHTTP(rec, req)
				if refused := rec.Code == http.StatusBadRequest; refused != tc.refused {
					t.Fatalf("status = %d, want refused = %v (body=%s)", rec.Code, tc.refused, rec.Body.String())
				}
				wantCalls := 1
				if tc.refused {
					wantCalls = 0
				}
				if svc.calls != wantCalls {
					t.Fatalf("backend called %d times, want %d", svc.calls, wantCalls)
				}
			})
		}
	}
}

func TestLBRouter_ErrorCodes(t *testing.T) {
	cases := []struct {
		code codes.Code
		want int
	}{
		{codes.InvalidArgument, http.StatusBadRequest},
		{codes.NotFound, http.StatusNotFound},
		{codes.AlreadyExists, http.StatusConflict},
		{codes.Unavailable, http.StatusServiceUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.code.String(), func(t *testing.T) {
			err := status.Error(tc.code, "from the service")
			svc := &mockLBGatewayService{
				addVIPFunc: func(context.Context, *platformv1.AddVIPRequest) (*platformv1.AddVIPResponse, error) {
					return nil, err
				},
				getVIPFunc: func(context.Context, *platformv1.GetVIPRequest) (*platformv1.GetVIPResponse, error) {
					return nil, err
				},
				lbStatusFunc: func(context.Context, *platformv1.GetLBStatusRequest) (*platformv1.GetLBStatusResponse, error) {
					return nil, err
				},
			}
			mr := newGatewayStatusTestRouter(t, svc, admitAll)
			for _, rec := range []*httptest.ResponseRecorder{
				serveGateway(t, mr, http.MethodPost, "/sdn/gateway/lb/vips",
					rest.LBVIPRequest{Address: "198.51.100.5", Port: 443, Protocol: "tcp"}),
				serveGateway(t, mr, http.MethodGet, "/sdn/gateway/lb/vips/tcp/198.51.100.5/443", nil),
				serveGateway(t, mr, http.MethodGet, "/sdn/gateway/lb/status", nil),
			} {
				if rec.Code != tc.want {
					t.Fatalf("status = %d, want %d (body=%s)", rec.Code, tc.want, rec.Body.String())
				}
			}
		})
	}
}

func TestLBRouter_NilServerAnswers503(t *testing.T) {
	mr := newGatewayStatusTestRouter(t, nil, admitAll)
	for _, path := range []string{
		"/sdn/gateway/lb/vips",
		"/sdn/gateway/lb/status",
		"/sdn/gateway/nat64/status",
		"/sdn/gateway/perf/datapath",
		"/sdn/gateway/perf/conntrack",
	} {
		if rec := serveGateway(t, mr, http.MethodGet, path, nil); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("GET %s = %d, want 503", path, rec.Code)
		}
	}
}

func TestLBRouter_NoTenantGuardFailsClosed(t *testing.T) {
	routes := []struct{ method, path string }{
		{http.MethodPost, "/sdn/gateway/lb/vips"},
		{http.MethodGet, "/sdn/gateway/lb/vips"},
		{http.MethodGet, "/sdn/gateway/lb/vips/tcp/198.51.100.5/443"},
		{http.MethodDelete, "/sdn/gateway/lb/vips/tcp/198.51.100.5/443"},
		{http.MethodPut, "/sdn/gateway/lb/vips/tcp/198.51.100.5/443/backends"},
		{http.MethodGet, "/sdn/gateway/lb/status"},
		{http.MethodGet, "/sdn/gateway/nat64/status"},
		{http.MethodGet, "/sdn/gateway/perf/datapath"},
		{http.MethodGet, "/sdn/gateway/perf/conntrack"},
	}
	svc := &mockLBGatewayService{}
	mr := newGatewayStatusTestRouter(t, svc, nil)
	for _, rt := range routes {
		rec := serveGateway(t, mr, rt.method, rt.path,
			rest.LBVIPRequest{Address: "198.51.100.5", Port: 443, Protocol: "tcp"})
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s %s = %d, want 403 with no tenant guard", rt.method, rt.path, rec.Code)
		}
	}
	if svc.calls != 0 {
		t.Fatalf("backend called %d times with no tenant guard", svc.calls)
	}
}

// gatewayScopedRoutes lists the nine load balancer, NAT64 and perf routes
// with the scope each needs, as pkg/api/grpc/method_permissions.go gives
// the RPC each calls.
var gatewayScopedRoutes = []struct {
	method, path, scope string
}{
	{http.MethodPost, "/sdn/gateway/lb/vips", "sdn:write"},
	{http.MethodGet, "/sdn/gateway/lb/vips", "sdn:read"},
	{http.MethodGet, "/sdn/gateway/lb/vips/tcp/198.51.100.5/443", "sdn:read"},
	{http.MethodDelete, "/sdn/gateway/lb/vips/tcp/198.51.100.5/443", "sdn:delete"},
	{http.MethodPut, "/sdn/gateway/lb/vips/tcp/198.51.100.5/443/backends", "sdn:write"},
	{http.MethodGet, "/sdn/gateway/lb/status", "sdn:read"},
	{http.MethodGet, "/sdn/gateway/nat64/status", "sdn:read"},
	{http.MethodGet, "/sdn/gateway/perf/datapath", "sdn:read"},
	{http.MethodGet, "/sdn/gateway/perf/conntrack", "sdn:read"},
}

// scopedRouteBody is a body every route accepts: a VIP add and a backend
// replace both decode it, the reads ignore it.
var scopedRouteBody = rest.LBVIPRequest{
	Address:  "198.51.100.5",
	Port:     443,
	Protocol: "tcp",
	Backends: []rest.LBBackend{{Address: "192.0.2.10", Port: 8080, Weight: 1}},
}

// TestGatewayRoutes_RequireScope shows each route admits a caller holding
// its scope, and refuses with 403 a caller holding only the other two
// sdn scopes, without calling the backend: an admin token limited to
// sdn:read cannot add, change or remove a VIP.
func TestGatewayRoutes_RequireScope(t *testing.T) {
	all := []string{"sdn:read", "sdn:write", "sdn:delete"}
	for _, rt := range gatewayScopedRoutes {
		t.Run(rt.method+" "+rt.path, func(t *testing.T) {
			svc := &mockLBGatewayService{}
			mr := newScopedGatewayTestRouter(t, svc, admitAll, grantedScopes{rt.scope})
			rec := serveGateway(t, mr, rt.method, rt.path, scopedRouteBody)
			if rec.Code == http.StatusForbidden {
				t.Fatalf("with %s: status 403, want the route admitted (body=%s)", rt.scope, rec.Body.String())
			}
			if svc.calls != 1 {
				t.Fatalf("with %s: backend called %d times, want 1", rt.scope, svc.calls)
			}

			var others grantedScopes
			for _, s := range all {
				if s != rt.scope {
					others = append(others, s)
				}
			}
			svc = &mockLBGatewayService{}
			mr = newScopedGatewayTestRouter(t, svc, admitAll, others)
			rec = serveGateway(t, mr, rt.method, rt.path, scopedRouteBody)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("with %v only: status %d, want 403", others, rec.Code)
			}
			if svc.calls != 0 {
				t.Fatalf("with %v only: backend called %d times, want 0", others, svc.calls)
			}
		})
	}
}

// TestGatewayRoutes_ReadOnlyTokenRefusedMutations is the defect the scope
// check closes: a system tenant admin holding only sdn:read gets 403 on
// every mutation and the backend gets no call.
func TestGatewayRoutes_ReadOnlyTokenRefusedMutations(t *testing.T) {
	svc := &mockLBGatewayService{}
	mr := newScopedGatewayTestRouter(t, svc, admitAll, grantedScopes{"sdn:read"})
	for _, rt := range gatewayScopedRoutes {
		if rt.scope == "sdn:read" {
			continue
		}
		if rec := serveGateway(t, mr, rt.method, rt.path, scopedRouteBody); rec.Code != http.StatusForbidden {
			t.Fatalf("%s %s with sdn:read only = %d, want 403", rt.method, rt.path, rec.Code)
		}
	}
	if svc.calls != 0 {
		t.Fatalf("backend called %d times by a read-only token", svc.calls)
	}
}

// TestGatewayRoutes_NoScopeAuthorizerFailsClosed shows that without a scope
// authorizer (the legacy JWT handler, whose session carries no scopes)
// every route answers 403 and the backend gets no call, even when the
// system tenant guard admits the caller.
func TestGatewayRoutes_NoScopeAuthorizerFailsClosed(t *testing.T) {
	svc := &mockLBGatewayService{}
	mr := newScopedGatewayTestRouter(t, svc, admitAll, nil)
	for _, rt := range gatewayScopedRoutes {
		if rec := serveGateway(t, mr, rt.method, rt.path, scopedRouteBody); rec.Code != http.StatusForbidden {
			t.Fatalf("%s %s with no scope authorizer = %d, want 403", rt.method, rt.path, rec.Code)
		}
	}
	if svc.calls != 0 {
		t.Fatalf("backend called %d times with no scope authorizer", svc.calls)
	}
}
