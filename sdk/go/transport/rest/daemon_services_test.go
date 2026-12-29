// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package rest

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/emptypb"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// daemonServicesRecorder records every request but the liveness probe and
// answers with a fixed body.
type daemonServicesRecorder struct {
	mu       sync.Mutex
	requests []string
	reply    string
}

func (r *daemonServicesRecorder) handle(w http.ResponseWriter, req *http.Request) {
	if req.URL.Path == "/health/live" {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = io.Copy(io.Discard, req.Body)
	r.mu.Lock()
	r.requests = append(r.requests, req.Method+" "+req.URL.Path)
	r.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, r.reply)
}

func (r *daemonServicesRecorder) recorded() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.requests...)
}

const daemonSDNStatusReply = `{"name":"sdn","status":"running","started_at":"2026-01-02T03:04:05Z",` +
	`"uptime":"1h0m0s","start_count":2,"stop_count":1,"last_error":"x"}`

func TestDaemonServices_PathCarriesServiceName(t *testing.T) {
	dns := platformv1.ServiceType_SERVICE_TYPE_DNS
	cases := []struct {
		name   string
		method string
		req    proto.Message
		reply  proto.Message
		body   string
		want   string
	}{
		{"status", platformv1.PlatformDaemon_GetServiceStatus_FullMethodName,
			&platformv1.GetServiceStatusRequest{Service: dns}, &platformv1.GetServiceStatusResponse{},
			`{"name":"dns","status":"running"}`, "GET /api/v1/services/dns"},
		{"list", platformv1.PlatformDaemon_ListServices_FullMethodName,
			&platformv1.ListServicesRequest{}, &platformv1.ListServicesResponse{},
			`{"services":[],"count":0}`, "GET /api/v1/services"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := &daemonServicesRecorder{reply: tc.body}
			a, _ := adapterAgainst(t, rec.handle)
			if err := a.Connection().Invoke(context.Background(), tc.method, tc.req, tc.reply); err != nil {
				t.Fatalf("Invoke: %v", err)
			}
			got := rec.recorded()
			if len(got) != 1 || got[0] != tc.want {
				t.Fatalf("requests = %v, want [%s]", got, tc.want)
			}
		})
	}
}

func TestDaemonServices_StatusReplyFillsServiceInfo(t *testing.T) {
	rec := &daemonServicesRecorder{reply: daemonSDNStatusReply}
	a, _ := adapterAgainst(t, rec.handle)

	reply := &platformv1.GetServiceStatusResponse{}
	req := &platformv1.GetServiceStatusRequest{Service: platformv1.ServiceType_SERVICE_TYPE_SDN}
	if err := a.Connection().Invoke(context.Background(),
		platformv1.PlatformDaemon_GetServiceStatus_FullMethodName, req, reply); err != nil {
		t.Fatalf("Invoke: %v", err)
	}
	info := reply.GetService()
	if info.GetType() != platformv1.ServiceType_SERVICE_TYPE_SDN {
		t.Errorf("type = %v, want SDN", info.GetType())
	}
	if info.GetName() != "sdn" {
		t.Errorf("name = %q, want sdn", info.GetName())
	}
	if info.GetStatus() != platformv1.ServiceStatus_SERVICE_STATUS_RUNNING {
		t.Errorf("status = %v, want RUNNING", info.GetStatus())
	}
	if info.GetHealth() != platformv1.HealthStatus_HEALTH_STATUS_HEALTHY {
		t.Errorf("health = %v, want HEALTHY", info.GetHealth())
	}
	wantStart := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if !info.GetStartedAt().AsTime().Equal(wantStart) {
		t.Errorf("started_at = %v, want %v", info.GetStartedAt().AsTime(), wantStart)
	}
	if info.GetUptimeSeconds() != 3600 {
		t.Errorf("uptime_seconds = %d, want 3600", info.GetUptimeSeconds())
	}
	md := info.GetMetadata()
	if md["start_count"] != "2" || md["stop_count"] != "1" || md["last_error"] != "x" {
		t.Errorf("metadata = %v", md)
	}
}

func TestDaemonServices_StatusReplyUnknownStatusAndBadUptime(t *testing.T) {
	rec := &daemonServicesRecorder{reply: `{"name":"dns","status":"sleeping"}`}
	a, _ := adapterAgainst(t, rec.handle)
	req := &platformv1.GetServiceStatusRequest{Service: platformv1.ServiceType_SERVICE_TYPE_DNS}

	reply := &platformv1.GetServiceStatusResponse{}
	if err := a.Connection().Invoke(context.Background(),
		platformv1.PlatformDaemon_GetServiceStatus_FullMethodName, req, reply); err != nil {
		t.Fatalf("Invoke: %v", err)
	}
	if got := reply.GetService().GetStatus(); got != platformv1.ServiceStatus_SERVICE_STATUS_UNSPECIFIED {
		t.Errorf("status = %v, want UNSPECIFIED", got)
	}
	if reply.GetService().GetStartedAt() != nil {
		t.Errorf("started_at = %v, want unset", reply.GetService().GetStartedAt())
	}

	rec.reply = `{"name":"dns","status":"running","uptime":"forever"}`
	err := a.Connection().Invoke(context.Background(),
		platformv1.PlatformDaemon_GetServiceStatus_FullMethodName, req, &platformv1.GetServiceStatusResponse{})
	if status.Code(err) != codes.Internal {
		t.Fatalf("bad uptime: code = %v (%v), want Internal", status.Code(err), err)
	}
}

func TestDaemonServices_ListDecodesEveryService(t *testing.T) {
	rec := &daemonServicesRecorder{reply: `{"services":[` + daemonSDNStatusReply +
		`,{"name":"dns","status":"stopped","start_count":0,"stop_count":3}],"count":2,` +
		`"timestamp":"2026-01-02T03:04:05Z"}`}
	a, _ := adapterAgainst(t, rec.handle)

	reply := &platformv1.ListServicesResponse{}
	if err := a.Connection().Invoke(context.Background(),
		platformv1.PlatformDaemon_ListServices_FullMethodName, &platformv1.ListServicesRequest{}, reply); err != nil {
		t.Fatalf("Invoke: %v", err)
	}
	got := reply.GetServices()
	if len(got) != 2 {
		t.Fatalf("services = %d, want 2", len(got))
	}
	if got[0].GetType() != platformv1.ServiceType_SERVICE_TYPE_SDN ||
		got[0].GetStatus() != platformv1.ServiceStatus_SERVICE_STATUS_RUNNING {
		t.Errorf("services[0] = %v", got[0])
	}
	if got[1].GetType() != platformv1.ServiceType_SERVICE_TYPE_DNS ||
		got[1].GetStatus() != platformv1.ServiceStatus_SERVICE_STATUS_STOPPED ||
		got[1].GetMetadata()["stop_count"] != "3" {
		t.Errorf("services[1] = %v", got[1])
	}
	if got[0].GetHealth() != platformv1.HealthStatus_HEALTH_STATUS_HEALTHY {
		t.Errorf("services[0] health = %v, want HEALTHY", got[0].GetHealth())
	}
	if got[1].GetHealth() != platformv1.HealthStatus_HEALTH_STATUS_UNSPECIFIED {
		t.Errorf("services[1] health = %v, want UNSPECIFIED", got[1].GetHealth())
	}
}

// TestDaemonServices_HealthFollowsStatus: the decoder derives ServiceInfo.Health
// from the decoded status as the gRPC handlers do (healthStatusFromServiceStatus).
func TestDaemonServices_HealthFollowsStatus(t *testing.T) {
	for _, tc := range []struct {
		status string
		want   platformv1.HealthStatus
	}{
		{"running", platformv1.HealthStatus_HEALTH_STATUS_HEALTHY},
		{"error", platformv1.HealthStatus_HEALTH_STATUS_UNHEALTHY},
		{"starting", platformv1.HealthStatus_HEALTH_STATUS_DEGRADED},
		{"stopping", platformv1.HealthStatus_HEALTH_STATUS_DEGRADED},
		{"stopped", platformv1.HealthStatus_HEALTH_STATUS_UNSPECIFIED},
		{"sleeping", platformv1.HealthStatus_HEALTH_STATUS_UNSPECIFIED},
	} {
		t.Run(tc.status, func(t *testing.T) {
			rec := &daemonServicesRecorder{reply: `{"name":"sdn","status":"` + tc.status + `","start_count":0,"stop_count":0}`}
			a, _ := adapterAgainst(t, rec.handle)
			reply := &platformv1.GetServiceStatusResponse{}
			req := &platformv1.GetServiceStatusRequest{Service: platformv1.ServiceType_SERVICE_TYPE_SDN}
			if err := a.Connection().Invoke(context.Background(),
				platformv1.PlatformDaemon_GetServiceStatus_FullMethodName, req, reply); err != nil {
				t.Fatalf("Invoke: %v", err)
			}
			if got := reply.GetService().GetHealth(); got != tc.want {
				t.Errorf("health = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestDeviceAttest_ConflictIsFailedPrecondition reads a 409 from the attest
// route as the challenge refusing (FailedPrecondition, #2136), not the
// generic POST-409-is-AlreadyExists.
func TestDeviceAttest_ConflictIsFailedPrecondition(t *testing.T) {
	a, _ := adapterAgainst(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			_, _ = io.WriteString(w, `{"status":"ok"}`)
			return
		}
		w.WriteHeader(http.StatusConflict)
		_, _ = io.WriteString(w, `{"error":"attestation challenge expired"}`)
	})
	err := a.Connection().Invoke(context.Background(), platformv1.DeviceService_AttestDevice_FullMethodName,
		&platformv1.AttestDeviceRequest{DeviceId: "1", Evidence: []byte("{}"), ChallengeId: "c"},
		&platformv1.AttestDeviceResponse{})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("code = %s (%v), want FailedPrecondition", status.Code(err), err)
	}
	if msg := status.Convert(err).Message(); msg == "" || msg[0] == '{' {
		t.Errorf("message = %q, want the envelope's error", msg)
	}
}

func TestPXEService_ConflictIsFailedPrecondition(t *testing.T) {
	tests := []struct {
		name   string
		method string
		req    any
		resp   any
		body   string
	}{
		{
			name:   "start while running",
			method: platformv1.PXEService_StartService_FullMethodName,
			req:    &platformv1.StartPXEServiceRequest{},
			resp:   &platformv1.StartPXEServiceResponse{},
			body:   `{"error":"PXE service already running"}`,
		},
		{
			name:   "stop while stopped",
			method: platformv1.PXEService_StopService_FullMethodName,
			req:    &platformv1.StopPXEServiceRequest{},
			resp:   &platformv1.StopPXEServiceResponse{},
			body:   `{"error":"PXE service is not running"}`,
		},
		{
			name:   "authorize a device not in authorizing",
			method: platformv1.PXEService_Authorize_FullMethodName,
			req:    &platformv1.AuthorizePXEDeviceRequest{DeviceId: "dev-1", TargetVlan: 20},
			resp:   &platformv1.AuthorizePXEDeviceResponse{},
			body:   `{"error":"invalid state transition from enrolled to authorized: device must be in authorizing"}`,
		},
		{
			name:   "update state to a refused transition",
			method: platformv1.PXEService_UpdateState_FullMethodName,
			req:    &platformv1.UpdatePXEStateRequest{DeviceId: "dev-1", State: platformv1.ProvisioningState_PROVISIONING_STATE_AUTHORIZING},
			resp:   &platformv1.UpdatePXEStateResponse{},
			body:   `{"error":"invalid state transition from discovered to authorizing"}`,
		},
		{
			name:   "quarantine a device whose state refuses it",
			method: platformv1.PXEService_Quarantine_FullMethodName,
			req:    &platformv1.QuarantinePXEDeviceRequest{DeviceId: "dev-1", Reason: "test"},
			resp:   &platformv1.QuarantinePXEDeviceResponse{},
			body:   `{"error":"invalid state transition from quarantined to quarantined"}`,
		},
		{
			name:   "retry a device not in failed",
			method: platformv1.PXEService_Retry_FullMethodName,
			req:    &platformv1.RetryPXEDeviceRequest{DeviceId: "dev-1"},
			resp:   &platformv1.RetryPXEDeviceResponse{},
			body:   `{"error":"invalid state transition from booting to discovered"}`,
		},
		{
			name:   "set enrolled on a device not in enrolling",
			method: platformv1.PXEService_SetDeviceEnrolled_FullMethodName,
			req:    &platformv1.SetPXEDeviceEnrolledRequest{DeviceId: "dev-1"},
			resp:   &platformv1.SetPXEDeviceEnrolledResponse{},
			body:   `{"error":"invalid state transition from discovered to enrolled"}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, _ := adapterAgainst(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.Method == http.MethodGet {
					_, _ = io.WriteString(w, `{"status":"ok"}`)
					return
				}
				w.WriteHeader(http.StatusConflict)
				_, _ = io.WriteString(w, tt.body)
			})
			err := a.Connection().Invoke(context.Background(), tt.method, tt.req, tt.resp)
			if status.Code(err) != codes.FailedPrecondition {
				t.Fatalf("code = %s (%v), want FailedPrecondition", status.Code(err), err)
			}
			if msg := status.Convert(err).Message(); msg == "" || msg[0] == '{' {
				t.Errorf("message = %q, want the envelope's error", msg)
			}
		})
	}
}

// TestPXEService_RegisterConflictIsAlreadyExists pins that a 409 from PXE
// RegisterDevice is a duplicate device, AlreadyExists as over gRPC, and not
// a state refusal.
func TestPXEService_RegisterConflictIsAlreadyExists(t *testing.T) {
	a, _ := adapterAgainst(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, `{"status":"ok"}`)
			return
		}
		w.WriteHeader(http.StatusConflict)
		_, _ = io.WriteString(w, `{"error":"device already registered"}`)
	})
	err := a.Connection().Invoke(context.Background(), platformv1.PXEService_RegisterDevice_FullMethodName,
		&platformv1.RegisterPXEDeviceRequest{MacAddress: "aa:bb:cc:dd:ee:ff"}, &platformv1.RegisterPXEDeviceResponse{})
	if status.Code(err) != codes.AlreadyExists {
		t.Fatalf("code = %s (%v), want AlreadyExists", status.Code(err), err)
	}
}

func TestDaemonServices_RefusedBeforeTheWire(t *testing.T) {
	cases := []struct {
		name   string
		method string
		req    proto.Message
		reply  proto.Message
	}{
		{"status unknown type", platformv1.PlatformDaemon_GetServiceStatus_FullMethodName,
			&platformv1.GetServiceStatusRequest{Service: platformv1.ServiceType(99)}, &platformv1.GetServiceStatusResponse{}},
		{"list with another request type", platformv1.PlatformDaemon_ListServices_FullMethodName,
			&emptypb.Empty{}, &platformv1.ListServicesResponse{}},
		{"list unspecified type", platformv1.PlatformDaemon_ListServices_FullMethodName,
			&platformv1.ListServicesRequest{Types: []platformv1.ServiceType{platformv1.ServiceType_SERVICE_TYPE_UNSPECIFIED}}, &platformv1.ListServicesResponse{}},
		{"list unknown type", platformv1.PlatformDaemon_ListServices_FullMethodName,
			&platformv1.ListServicesRequest{Types: []platformv1.ServiceType{platformv1.ServiceType_SERVICE_TYPE_TPM, platformv1.ServiceType(99)}}, &platformv1.ListServicesResponse{}},
		{"list unspecified status", platformv1.PlatformDaemon_ListServices_FullMethodName,
			&platformv1.ListServicesRequest{Statuses: []platformv1.ServiceStatus{platformv1.ServiceStatus_SERVICE_STATUS_UNSPECIFIED}}, &platformv1.ListServicesResponse{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := &daemonServicesRecorder{reply: `{"services":[],"count":0}`}
			a, _ := adapterAgainst(t, rec.handle)
			err := a.Connection().Invoke(context.Background(), tc.method, tc.req, tc.reply)
			if status.Code(err) != codes.InvalidArgument {
				t.Fatalf("code = %v (%v), want InvalidArgument", status.Code(err), err)
			}
			if got := rec.recorded(); len(got) != 0 {
				t.Fatalf("requests = %v, want none", got)
			}
		})
	}
}

// TestDaemonServices_ListReadsATypedNilRequestAsEmpty requires a typed nil
// ListServicesRequest to list every service, as the empty request does (#3577).
func TestDaemonServices_ListReadsATypedNilRequestAsEmpty(t *testing.T) {
	rec := &daemonServicesRecorder{reply: `{"services":[{"name":"tpm","status":"running"},{"name":"dns","status":"stopped"}],"count":2}`}
	a, _ := adapterAgainst(t, rec.handle)
	reply := &platformv1.ListServicesResponse{}
	var req *platformv1.ListServicesRequest
	if err := a.Connection().Invoke(context.Background(),
		platformv1.PlatformDaemon_ListServices_FullMethodName, req, reply); err != nil {
		t.Fatalf("Invoke: %v", err)
	}
	if got := rec.recorded(); len(got) != 1 || got[0] != "GET /api/v1/services" {
		t.Fatalf("requests = %v, want one unfiltered list", got)
	}
	if got := len(reply.GetServices()); got != 2 {
		t.Fatalf("services = %d, want 2", got)
	}
}

// TestDaemonServices_ListFilterHoldsAgainstADaemonThatIgnoresIt requires a
// filtered ListServices to return only the matching services from a daemon
// that ignores the query and answers every service, as v0.2.1-alpha does (#3577).
func TestDaemonServices_ListFilterHoldsAgainstADaemonThatIgnoresIt(t *testing.T) {
	tpm, dns := platformv1.ServiceType_SERVICE_TYPE_TPM, platformv1.ServiceType_SERVICE_TYPE_DNS
	running, stopped := platformv1.ServiceStatus_SERVICE_STATUS_RUNNING, platformv1.ServiceStatus_SERVICE_STATUS_STOPPED
	cases := []struct {
		name string
		req  *platformv1.ListServicesRequest
		want string
	}{
		{"no filter", &platformv1.ListServicesRequest{}, "tpm,dns"},
		{"type", &platformv1.ListServicesRequest{Types: []platformv1.ServiceType{tpm}}, "tpm"},
		{"status", &platformv1.ListServicesRequest{Statuses: []platformv1.ServiceStatus{stopped}}, "dns"},
		{"both types", &platformv1.ListServicesRequest{Types: []platformv1.ServiceType{tpm, dns}}, "tpm,dns"},
		{"type and status", &platformv1.ListServicesRequest{
			Types: []platformv1.ServiceType{dns}, Statuses: []platformv1.ServiceStatus{running}}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := &daemonServicesRecorder{reply: `{"services":[{"name":"tpm","status":"running"},{"name":"dns","status":"stopped"}],"count":2}`}
			a, _ := adapterAgainst(t, rec.handle)
			reply := &platformv1.ListServicesResponse{}
			if err := a.Connection().Invoke(context.Background(),
				platformv1.PlatformDaemon_ListServices_FullMethodName, tc.req, reply); err != nil {
				t.Fatalf("Invoke: %v", err)
			}
			var names []string
			for _, svc := range reply.GetServices() {
				names = append(names, svc.GetName())
			}
			if got := strings.Join(names, ","); got != tc.want {
				t.Fatalf("services = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestDaemonServices_ListFilterTravelsAsQuery requires a filtered
// ListServices to carry its filter as the daemon's comma-separated types
// and statuses query parameters (#3463).
func TestDaemonServices_ListFilterTravelsAsQuery(t *testing.T) {
	cases := []struct {
		name string
		req  *platformv1.ListServicesRequest
		want string
	}{
		{"none", &platformv1.ListServicesRequest{}, ""},
		{"types", &platformv1.ListServicesRequest{Types: []platformv1.ServiceType{
			platformv1.ServiceType_SERVICE_TYPE_TPM, platformv1.ServiceType_SERVICE_TYPE_DNS}}, "types=tpm%2Cdns"},
		{"statuses", &platformv1.ListServicesRequest{Statuses: []platformv1.ServiceStatus{
			platformv1.ServiceStatus_SERVICE_STATUS_RUNNING}}, "statuses=running"},
		{"both", &platformv1.ListServicesRequest{
			Types:    []platformv1.ServiceType{platformv1.ServiceType_SERVICE_TYPE_SDN},
			Statuses: []platformv1.ServiceStatus{platformv1.ServiceStatus_SERVICE_STATUS_STOPPED}},
			"statuses=stopped&types=sdn"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var got []string
			a, _ := adapterAgainst(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/health/live" {
					w.WriteHeader(http.StatusOK)
					return
				}
				mu.Lock()
				got = append(got, r.Method+" "+r.URL.Path+" "+r.URL.RawQuery)
				mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"services":[],"count":0}`)
			})
			err := a.Connection().Invoke(context.Background(),
				platformv1.PlatformDaemon_ListServices_FullMethodName, tc.req, &platformv1.ListServicesResponse{})
			if err != nil {
				t.Fatalf("Invoke: %v", err)
			}
			mu.Lock()
			defer mu.Unlock()
			want := "GET /api/v1/services " + tc.want
			if len(got) != 1 || got[0] != want {
				t.Fatalf("requests = %q, want [%q]", got, want)
			}
		})
	}
}
