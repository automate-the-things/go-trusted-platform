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
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// fakeSnapshotService answers the four snapshot and admitted VTEP reads
// and records the request each one received.
type fakeSnapshotService struct {
	platformv1.UnimplementedGatewayServiceServer

	err error

	getSnapshotReq   *platformv1.GetGatewaySnapshotRequest
	listSnapshotsReq *platformv1.ListGatewaySnapshotsRequest
	getVTEPReq       *platformv1.GetGatewayAdmittedVTEPRequest
	listVTEPsReq     *platformv1.ListGatewayAdmittedVTEPsRequest
}

func (f *fakeSnapshotService) GetGatewaySnapshot(_ context.Context, req *platformv1.GetGatewaySnapshotRequest) (*platformv1.GetGatewaySnapshotResponse, error) {
	f.getSnapshotReq = req
	if f.err != nil {
		return nil, f.err
	}
	return &platformv1.GetGatewaySnapshotResponse{
		Snapshot: &platformv1.GatewaySnapshot{GatewayId: req.GetGatewayId(), Hostname: "gw-host-a", Mode: "router"},
	}, nil
}

func (f *fakeSnapshotService) ListGatewaySnapshots(_ context.Context, req *platformv1.ListGatewaySnapshotsRequest) (*platformv1.ListGatewaySnapshotsResponse, error) {
	f.listSnapshotsReq = req
	if f.err != nil {
		return nil, f.err
	}
	return &platformv1.ListGatewaySnapshotsResponse{Snapshots: []*platformv1.GatewaySnapshot{
		{GatewayId: "gw-list-1", Hostname: "gw-host-a"},
		{GatewayId: "gw-list-2", Hostname: "gw-host-b"},
	}}, nil
}

func (f *fakeSnapshotService) GetGatewayAdmittedVTEP(_ context.Context, req *platformv1.GetGatewayAdmittedVTEPRequest) (*platformv1.GetGatewayAdmittedVTEPResponse, error) {
	f.getVTEPReq = req
	if f.err != nil {
		return nil, f.err
	}
	return &platformv1.GetGatewayAdmittedVTEPResponse{
		Vtep: &platformv1.GatewayAdmittedVTEP{Vtep: req.GetVtep(), Hostname: "vtep-host-a", Serial: "SER-1"},
	}, nil
}

func (f *fakeSnapshotService) ListGatewayAdmittedVTEPs(_ context.Context, req *platformv1.ListGatewayAdmittedVTEPsRequest) (*platformv1.ListGatewayAdmittedVTEPsResponse, error) {
	f.listVTEPsReq = req
	if f.err != nil {
		return nil, f.err
	}
	return &platformv1.ListGatewayAdmittedVTEPsResponse{Vteps: []*platformv1.GatewayAdmittedVTEP{
		{Vtep: "10.20.0.1", Hostname: "vtep-host-a"},
		{Vtep: "10.20.0.2", Hostname: "vtep-host-b"},
	}}, nil
}

func newSnapshotTestRouter(svc platformv1.GatewayServiceServer) *mux.Router {
	logger := logging.NewLogger(slog.LevelError, io.Discard)
	parent := mux.NewRouter()
	NewSnapshotRouter(logger, svc, response.NewResponseWriter(logger, nil)).
		RegisterRoutes(parent.PathPrefix("/api/v1").Subrouter())
	return parent
}

func serveSnapshotGET(router *mux.Router, target string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
	return rec
}

func TestSnapshotRouter_ListSnapshots(t *testing.T) {
	svc := &fakeSnapshotService{}
	rec := serveSnapshotGET(newSnapshotTestRouter(svc), "/api/v1/gateway/snapshots")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	if svc.listSnapshotsReq == nil {
		t.Fatal("ListGatewaySnapshots was never called")
	}
	body := rec.Body.String()
	for _, want := range []string{"gw-list-1", "gw-list-2"} {
		if !strings.Contains(body, want) {
			t.Fatalf("body lacks %q: %s", want, body)
		}
	}
}

func TestSnapshotRouter_GetSnapshot(t *testing.T) {
	svc := &fakeSnapshotService{}
	rec := serveSnapshotGET(newSnapshotTestRouter(svc), "/api/v1/gateway/snapshots/gw-7")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	if got := svc.getSnapshotReq.GetGatewayId(); got != "gw-7" {
		t.Fatalf("gateway_id = %q, want gw-7", got)
	}
	if !strings.Contains(rec.Body.String(), "gw-host-a") {
		t.Fatalf("body lacks the snapshot: %s", rec.Body.String())
	}
}

func TestSnapshotRouter_GetSnapshot_NotFound(t *testing.T) {
	svc := &fakeSnapshotService{err: status.Error(codes.NotFound, "gateway snapshot not found")}
	rec := serveSnapshotGET(newSnapshotTestRouter(svc), "/api/v1/gateway/snapshots/gw-missing")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404 (body=%s)", rec.Code, rec.Body.String())
	}
	if env := decodeIPAMEnvelope(t, rec); env.Success {
		t.Fatalf("envelope reports success for a failed call: %+v", env)
	}
}

func TestSnapshotRouter_ListAdmittedVTEPs(t *testing.T) {
	svc := &fakeSnapshotService{}
	rec := serveSnapshotGET(newSnapshotTestRouter(svc), "/api/v1/sdn/gateway/overlay/vteps?gateway_id=gw-3")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	if got := svc.listVTEPsReq.GetGatewayId(); got != "gw-3" {
		t.Fatalf("gateway_id = %q, want gw-3", got)
	}
	body := rec.Body.String()
	for _, want := range []string{"10.20.0.1", "10.20.0.2"} {
		if !strings.Contains(body, want) {
			t.Fatalf("body lacks %q: %s", want, body)
		}
	}
}

func TestSnapshotRouter_GetAdmittedVTEP(t *testing.T) {
	svc := &fakeSnapshotService{}
	rec := serveSnapshotGET(newSnapshotTestRouter(svc), "/api/v1/sdn/gateway/overlay/vteps/10.20.0.9?gateway_id=gw-3")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	if got := svc.getVTEPReq.GetVtep(); got != "10.20.0.9" {
		t.Fatalf("vtep = %q, want 10.20.0.9", got)
	}
	if got := svc.getVTEPReq.GetGatewayId(); got != "gw-3" {
		t.Fatalf("gateway_id = %q, want gw-3", got)
	}
	if !strings.Contains(rec.Body.String(), "SER-1") {
		t.Fatalf("body lacks the admitted VTEP: %s", rec.Body.String())
	}
}

func TestSnapshotRouter_GetAdmittedVTEP_InvalidAddress(t *testing.T) {
	svc := &fakeSnapshotService{}
	rec := serveSnapshotGET(newSnapshotTestRouter(svc), "/api/v1/sdn/gateway/overlay/vteps/not-an-ip")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 (body=%s)", rec.Code, rec.Body.String())
	}
	if svc.getVTEPReq != nil {
		t.Fatal("the service was called with an invalid VTEP address")
	}
}

func TestSnapshotRouter_ServiceNotConfigured(t *testing.T) {
	router := newSnapshotTestRouter(nil)
	for _, target := range []string{
		"/api/v1/gateway/snapshots",
		"/api/v1/gateway/snapshots/gw-1",
		"/api/v1/sdn/gateway/overlay/vteps",
		"/api/v1/sdn/gateway/overlay/vteps/10.20.0.1",
	} {
		t.Run(target, func(t *testing.T) {
			rec := serveSnapshotGET(router, target)
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("status = %d, want 503 (body=%s)", rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), "gateway service is not available") {
				t.Fatalf("body does not name the missing service: %s", rec.Body.String())
			}
		})
	}
}
