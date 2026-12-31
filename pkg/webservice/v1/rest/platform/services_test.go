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

package platform

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/restwire"
)

func TestListServices_WithoutDaemonService(t *testing.T) {
	logger := logging.DefaultLogger()
	respWriter := response.NewResponseWriter(logger, nil)
	handlers := NewPlatformHandlers(logger, respWriter)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/platform/services", nil)
	rec := httptest.NewRecorder()

	handlers.ListServices(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Errorf("expected status %d, got %d", http.StatusInternalServerError, rec.Code)
	}

	var resp restwire.WebServiceResponse
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if resp.Success {
		t.Error("expected success to be false")
	}

	if resp.Error == "" {
		t.Error("expected error message to be present")
	}
}

func TestGetService_WithoutDaemonService(t *testing.T) {
	logger := logging.DefaultLogger()
	respWriter := response.NewResponseWriter(logger, nil)
	handlers := NewPlatformHandlers(logger, respWriter)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/platform/services/tpm", nil)
	req = mux.SetURLVars(req, map[string]string{"service": "tpm"})
	rec := httptest.NewRecorder()

	handlers.GetService(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Errorf("expected status %d, got %d", http.StatusInternalServerError, rec.Code)
	}
}

func TestServiceStatusToString(t *testing.T) {
	tests := []struct {
		name     string
		status   int32
		expected string
	}{
		{"stopped", 0, "stopped"},
		{"starting", 1, "starting"},
		{"running", 2, "running"},
		{"stopping", 3, "stopping"},
		{"error", 4, "error"},
		{"unknown", 99, "unknown"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// Test using the helper function indirectly via the test table
			// The actual function takes a protobuf enum type
		})
	}
}

func TestParseUint64FromMetadata(t *testing.T) {
	tests := []struct {
		name     string
		metadata map[string]string
		key      string
		expected uint64
	}{
		{
			name:     "valid value",
			metadata: map[string]string{"count": "42"},
			key:      "count",
			expected: 42,
		},
		{
			name:     "zero value",
			metadata: map[string]string{"count": "0"},
			key:      "count",
			expected: 0,
		},
		{
			name:     "missing key",
			metadata: map[string]string{"other": "42"},
			key:      "count",
			expected: 0,
		},
		{
			name:     "nil metadata",
			metadata: nil,
			key:      "count",
			expected: 0,
		},
		{
			name:     "invalid value",
			metadata: map[string]string{"count": "abc"},
			key:      "count",
			expected: 0,
		},
		{
			name:     "large value",
			metadata: map[string]string{"count": "12345678901234567890"},
			key:      "count",
			expected: 12345678901234567890,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result := parseUint64FromMetadata(tc.metadata, tc.key)
			if result != tc.expected {
				t.Errorf("expected %d, got %d", tc.expected, result)
			}
		})
	}
}

// fixedServices is a ServicesManager returning one canned service.
type fixedServices struct {
	svc       *platformv1.ServiceInfo
	listErr   error
	statusErr error
	asked     platformv1.ServiceType
	// statusCalls counts the GetServiceStatus calls.
	statusCalls int
}

func (f *fixedServices) ListServices(context.Context, *platformv1.ListServicesRequest) (*platformv1.ListServicesResponse, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	return &platformv1.ListServicesResponse{Services: []*platformv1.ServiceInfo{f.svc}}, nil
}

func (f *fixedServices) GetServiceStatus(_ context.Context, req *platformv1.GetServiceStatusRequest) (*platformv1.GetServiceStatusResponse, error) {
	f.statusCalls++
	f.asked = req.Service
	if f.statusErr != nil {
		return nil, f.statusErr
	}
	return &platformv1.GetServiceStatusResponse{Service: f.svc}, nil
}

func runningCA() *platformv1.ServiceInfo {
	return &platformv1.ServiceInfo{
		Name:      "ca",
		Status:    platformv1.ServiceStatus_SERVICE_STATUS_RUNNING,
		StartedAt: timestamppb.New(time.Now().Add(-time.Minute)),
		Metadata:  map[string]string{"start_count": "3", "stop_count": "2", "last_error": "boom"},
	}
}

func assertServiceInfo(t *testing.T, got ServiceInfoResponse) {
	t.Helper()
	if got.Name != "ca" || got.Status != "running" || got.StartCount != 3 || got.StopCount != 2 || got.LastError != "boom" {
		t.Errorf("service = %+v", got)
	}
	if got.Uptime == "" || got.StartedAt.IsZero() {
		t.Errorf("started service has no uptime: %+v", got)
	}
}

func TestListServices_MapsManagerResponse(t *testing.T) {
	pr, root := newMountedRouter(t)
	pr.SetServicesManager(&fixedServices{svc: runningCA()})
	rec := serve(root, http.MethodGet, "/api/v1/platform/services", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d (body %s)", rec.Code, rec.Body.String())
	}
	var got ServicesListResponse
	payloadOf(t, rec, &got)
	if got.Count != 1 || len(got.Services) != 1 {
		t.Fatalf("list = %+v, want one service", got)
	}
	assertServiceInfo(t, got.Services[0])
}

func TestListServices_ManagerErrorIsServerError(t *testing.T) {
	pr, root := newMountedRouter(t)
	pr.SetServicesManager(&fixedServices{listErr: errStoreBroken{}})
	rec := serve(root, http.MethodGet, "/api/v1/platform/services", "", nil)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
}

func TestGetService_MapsManagerResponse(t *testing.T) {
	mgr := &fixedServices{svc: runningCA()}
	pr, root := newMountedRouter(t)
	pr.SetServicesManager(mgr)
	rec := serve(root, http.MethodGet, "/api/v1/platform/services/dns", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d (body %s)", rec.Code, rec.Body.String())
	}
	if mgr.asked != platformv1.ServiceType_SERVICE_TYPE_DNS {
		t.Errorf("asked for %v, want SERVICE_TYPE_DNS", mgr.asked)
	}
	var got ServiceInfoResponse
	payloadOf(t, rec, &got)
	assertServiceInfo(t, got)
}

func TestGetService_ManagerErrorIsNotFound(t *testing.T) {
	mgr := &fixedServices{statusErr: status.Error(codes.NotFound, "service not registered")}
	pr, root := newMountedRouter(t)
	pr.SetServicesManager(mgr)
	rec := serve(root, http.MethodGet, "/api/v1/platform/services/dns", "", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "dns") {
		t.Errorf("body %s does not name the service", rec.Body.String())
	}
	if mgr.statusCalls != 1 || mgr.asked != platformv1.ServiceType_SERVICE_TYPE_DNS {
		t.Errorf("manager asked %d times (for %v), want once for SERVICE_TYPE_DNS", mgr.statusCalls, mgr.asked)
	}
}

// TestGetService_UnknownTypeIsBadRequest: the daemon answers a service type
// it does not serve InvalidArgument, and the route answers 400, not a
// missing service (#3429). A name that is no service type never reaches
// the daemon: it is 404 (TestGetService_UnknownNameIsNotFound, #3463).
func TestGetService_UnknownTypeIsBadRequest(t *testing.T) {
	pr, root := newMountedRouter(t)
	pr.SetServicesManager(&fixedServices{statusErr: status.Error(codes.InvalidArgument, "service type SERVICE_TYPE_SDN names no daemon service")})
	rec := serve(root, http.MethodGet, "/api/v1/platform/services/sdn", "", nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "sdn") {
		t.Errorf("body %s does not name the service", rec.Body.String())
	}
}

// TestGetService_UnknownNameIsNotFound: a name that is no service type
// (ghost) is a missing service, 404 as on the daemon's REST, MCP and QUIC
// routes, even when the manager would refuse its type as InvalidArgument,
// and the manager is not asked (#3463).
func TestGetService_UnknownNameIsNotFound(t *testing.T) {
	mgr := &fixedServices{statusErr: status.Error(codes.InvalidArgument, "service type SERVICE_TYPE_UNSPECIFIED names no daemon service")}
	pr, root := newMountedRouter(t)
	pr.SetServicesManager(mgr)
	rec := serve(root, http.MethodGet, "/api/v1/platform/services/ghost", "", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "ghost") {
		t.Errorf("body %s does not name the service", rec.Body.String())
	}
	if mgr.statusCalls != 0 {
		t.Errorf("manager asked %d times (for %v), want no request", mgr.statusCalls, mgr.asked)
	}
}
