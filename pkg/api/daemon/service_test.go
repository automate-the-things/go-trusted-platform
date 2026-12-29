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

package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/wireversion"
	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/spf13/viper"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestNewService(t *testing.T) {
	tests := []struct {
		name    string
		config  *Config
		wantErr bool
	}{
		{
			name:    "nil config uses defaults",
			config:  nil,
			wantErr: false,
		},
		{
			name:    "valid config",
			config:  DefaultConfig(),
			wantErr: false,
		},
		{
			name: "custom config",
			config: &Config{
				SocketPath:      "/tmp/test.sock",
				SocketGroup:     "test",
				SocketMode:      0600,
				ShutdownTimeout: 10 * time.Second,
				EnableMetrics:   false,
				EnableEvents:    false,
				Services:        make(map[string]ServiceConfig),
			},
			wantErr: false,
		},
		{
			name: "invalid config",
			config: &Config{
				SocketPath:      "",
				ShutdownTimeout: 10 * time.Second,
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, err := NewService(tt.config)

			if tt.wantErr {
				if err == nil {
					t.Error("NewService() expected error but got nil")
				}
				return
			}

			if err != nil {
				t.Errorf("NewService() unexpected error: %v", err)
				return
			}

			if svc == nil {
				t.Fatal("NewService() returned nil service")
			}

			// Verify initial state
			if svc.services == nil {
				t.Error("services map should not be nil")
			}

			if svc.eventSubs == nil {
				t.Error("eventSubs map should not be nil")
			}

			if svc.logSubs == nil {
				t.Error("logSubs map should not be nil")
			}

			if svc.metricSubs == nil {
				t.Error("metricSubs map should not be nil")
			}

			// Verify system status is initializing
			status := platformv1.SystemStatus(svc.systemStatus.Load())
			if status != platformv1.SystemStatus_SYSTEM_STATUS_INITIALIZING {
				t.Errorf("initial status = %v, want INITIALIZING", status)
			}
		})
	}
}

func TestService_RegisterService(t *testing.T) {
	t.Run("successful registration", func(t *testing.T) {
		svc, err := NewService(DefaultConfig())
		if err != nil {
			t.Fatalf("NewService() error: %v", err)
		}

		mock := newMockService("test")
		err = svc.RegisterService(mock)
		if err != nil {
			t.Errorf("RegisterService() error: %v", err)
		}

		// Verify service is registered
		if _, exists := svc.services["test"]; !exists {
			t.Error("service should be registered")
		}
	})

	t.Run("duplicate registration returns error", func(t *testing.T) {
		svc, err := NewService(DefaultConfig())
		if err != nil {
			t.Fatalf("NewService() error: %v", err)
		}

		mock1 := newMockService("duplicate")
		err = svc.RegisterService(mock1)
		if err != nil {
			t.Fatalf("first RegisterService() error: %v", err)
		}

		mock2 := newMockService("duplicate")
		err = svc.RegisterService(mock2)
		if err == nil {
			t.Error("RegisterService() with duplicate name should return error")
		}

		if _, ok := err.(ErrServiceAlreadyRunning); !ok {
			t.Errorf("expected ErrServiceAlreadyRunning, got %T", err)
		}
	})

	t.Run("registered service has correct initial state", func(t *testing.T) {
		svc, err := NewService(DefaultConfig())
		if err != nil {
			t.Fatalf("NewService() error: %v", err)
		}

		mock := newMockService("test")
		err = svc.RegisterService(mock)
		if err != nil {
			t.Fatalf("RegisterService() error: %v", err)
		}

		state := svc.services["test"]
		status := platformv1.ServiceStatus(state.status.Load())
		if status != platformv1.ServiceStatus_SERVICE_STATUS_STOPPED {
			t.Errorf("initial service status = %v, want STOPPED", status)
		}

		if state.startCount.Load() != 0 {
			t.Error("initial start count should be 0")
		}

		if state.stopCount.Load() != 0 {
			t.Error("initial stop count should be 0")
		}
	})
}

func TestService_SetShutdownHandler(t *testing.T) {
	svc, err := NewService(DefaultConfig())
	if err != nil {
		t.Fatalf("NewService() error: %v", err)
	}

	called := false
	handler := func() error {
		called = true
		return nil
	}

	svc.SetShutdownHandler(handler)

	// Trigger shutdown to test handler
	ctx := context.Background()
	_, _ = svc.Shutdown(ctx, &platformv1.ShutdownRequest{
		Graceful:       true,
		TimeoutSeconds: 1,
	})

	if !called {
		t.Error("shutdown handler should have been called")
	}
}

// With a shutdown policy set, the Shutdown RPC refuses what the policy
// refuses with InvalidArgument and changes nothing, and hands an accepted
// request to the policy's start instead of stopping in place. The
// in-service stop that Daemon.Stop and ForceStop use is not validated.
func TestService_ShutdownPolicy(t *testing.T) {
	svc, err := NewService(DefaultConfig())
	if err != nil {
		t.Fatalf("NewService() error: %v", err)
	}
	handlerCalls := 0
	svc.SetShutdownHandler(func() error {
		handlerCalls++
		return nil
	})
	startCalls := 0
	svc.SetShutdownPolicy(
		func(req *platformv1.ShutdownRequest) error {
			if !req.GetGraceful() {
				return fmt.Errorf("graceful=false is not supported")
			}
			return nil
		},
		func(context.Context, *platformv1.ShutdownRequest) (*platformv1.ShutdownResponse, error) {
			startCalls++
			return &platformv1.ShutdownResponse{Status: &platformv1.Status{Success: true, Message: "shutdown started"}}, nil
		},
	)
	ctx := context.Background()
	before := svc.systemStatus.Load()

	_, err = svc.Shutdown(ctx, &platformv1.ShutdownRequest{Graceful: false})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("Shutdown(graceful=false) code = %v (%v), want InvalidArgument", status.Code(err), err)
	}
	if got := svc.systemStatus.Load(); got != before {
		t.Fatalf("system status = %v after a refused Shutdown, want it unchanged (%v)", got, before)
	}
	select {
	case <-svc.shutdownCh:
		t.Fatal("a refused Shutdown closed the shutdown channel")
	default:
	}
	if startCalls != 0 || handlerCalls != 0 {
		t.Fatalf("a refused Shutdown ran start %d / handler %d times, want 0", startCalls, handlerCalls)
	}

	resp, err := svc.Shutdown(ctx, &platformv1.ShutdownRequest{Graceful: true})
	if err != nil || !resp.GetStatus().GetSuccess() {
		t.Fatalf("Shutdown(graceful=true) = %v, %v; want success", resp, err)
	}
	if startCalls != 1 || handlerCalls != 0 {
		t.Fatalf("an accepted Shutdown ran start %d / handler %d times, want start once and no in-service stop", startCalls, handlerCalls)
	}

	if _, err := svc.shutdown(ctx, &platformv1.ShutdownRequest{Graceful: false, TimeoutSeconds: 1}); err != nil {
		t.Fatalf("shutdown (the Stop/ForceStop path) error: %v", err)
	}
	if handlerCalls != 1 {
		t.Fatalf("the Stop/ForceStop path ran the handler %d times, want 1 (not subject to the policy)", handlerCalls)
	}
}

func TestService_MarkReady(t *testing.T) {
	svc, err := NewService(DefaultConfig())
	if err != nil {
		t.Fatalf("NewService() error: %v", err)
	}

	svc.MarkReady()

	status := platformv1.SystemStatus(svc.systemStatus.Load())
	if status != platformv1.SystemStatus_SYSTEM_STATUS_READY {
		t.Errorf("status after MarkReady() = %v, want READY", status)
	}
}

func TestService_GetStatus(t *testing.T) {
	t.Run("returns system status", func(t *testing.T) {
		svc, err := NewService(DefaultConfig())
		if err != nil {
			t.Fatalf("NewService() error: %v", err)
		}

		svc.MarkReady()

		ctx := context.Background()
		resp, err := svc.GetStatus(ctx, &platformv1.GetStatusRequest{})
		if err != nil {
			t.Errorf("GetStatus() error: %v", err)
		}

		if resp == nil {
			t.Fatal("GetStatus() returned nil response")
		}

		if resp.Status != platformv1.SystemStatus_SYSTEM_STATUS_READY {
			t.Errorf("status = %v, want READY", resp.Status)
		}

		if resp.Info == nil {
			t.Error("platform info should not be nil")
		}

		if resp.Timestamp == nil {
			t.Error("timestamp should not be nil")
		}
	})

	t.Run("includes registered services", func(t *testing.T) {
		svc, err := NewService(DefaultConfig())
		if err != nil {
			t.Fatalf("NewService() error: %v", err)
		}

		// Register test services
		mock1 := newMockService("tpm")
		_ = svc.RegisterService(mock1)

		mock2 := newMockService("dns")
		_ = svc.RegisterService(mock2)

		ctx := context.Background()
		resp, err := svc.GetStatus(ctx, &platformv1.GetStatusRequest{})
		if err != nil {
			t.Errorf("GetStatus() error: %v", err)
		}

		if len(resp.Services) != 2 {
			t.Errorf("service count = %d, want 2", len(resp.Services))
		}
	})

	t.Run("includes system info", func(t *testing.T) {
		svc, err := NewService(DefaultConfig())
		if err != nil {
			t.Fatalf("NewService() error: %v", err)
		}

		ctx := context.Background()
		resp, err := svc.GetStatus(ctx, &platformv1.GetStatusRequest{})
		if err != nil {
			t.Errorf("GetStatus() error: %v", err)
		}

		if resp.Info.SystemInfo == nil {
			t.Fatal("system info should not be nil")
		}

		sysInfo := resp.Info.SystemInfo
		if sysInfo.Os == "" {
			t.Error("OS should not be empty")
		}

		if sysInfo.Arch == "" {
			t.Error("Arch should not be empty")
		}

		if sysInfo.NumCpus == 0 {
			t.Error("NumCpus should not be zero")
		}
	})
}

func TestService_GetHealth(t *testing.T) {
	t.Run("healthy when no services", func(t *testing.T) {
		svc, err := NewService(DefaultConfig())
		if err != nil {
			t.Fatalf("NewService() error: %v", err)
		}

		ctx := context.Background()
		resp, err := svc.GetHealth(ctx, &platformv1.GetHealthRequest{})
		if err != nil {
			t.Errorf("GetHealth() error: %v", err)
		}

		if resp == nil {
			t.Fatal("GetHealth() returned nil response")
		}

		if resp.Status != platformv1.HealthStatus_HEALTH_STATUS_HEALTHY {
			t.Errorf("health status = %v, want HEALTHY", resp.Status)
		}
	})

	t.Run("includes component health", func(t *testing.T) {
		svc, err := NewService(DefaultConfig())
		if err != nil {
			t.Fatalf("NewService() error: %v", err)
		}

		mock := newMockService("tpm")
		_ = svc.RegisterService(mock)

		ctx := context.Background()
		resp, err := svc.GetHealth(ctx, &platformv1.GetHealthRequest{})
		if err != nil {
			t.Errorf("GetHealth() error: %v", err)
		}

		if len(resp.Components) != 1 {
			t.Errorf("component count = %d, want 1", len(resp.Components))
		}

		if resp.Components[0].Name != "tpm" {
			t.Errorf("component name = %q, want %q", resp.Components[0].Name, "tpm")
		}
	})

	t.Run("degraded when service has error", func(t *testing.T) {
		svc, err := NewService(DefaultConfig())
		if err != nil {
			t.Fatalf("NewService() error: %v", err)
		}

		mock := newMockService("tpm")
		_ = svc.RegisterService(mock)

		// Set service to error state
		state := svc.services["tpm"]
		state.status.Store(int32(platformv1.ServiceStatus_SERVICE_STATUS_ERROR))
		state.lastError = "test error"

		ctx := context.Background()
		resp, err := svc.GetHealth(ctx, &platformv1.GetHealthRequest{})
		if err != nil {
			t.Errorf("GetHealth() error: %v", err)
		}

		if resp.Status != platformv1.HealthStatus_HEALTH_STATUS_DEGRADED {
			t.Errorf("overall health = %v, want DEGRADED", resp.Status)
		}

		if resp.Components[0].Status != platformv1.HealthStatus_HEALTH_STATUS_UNHEALTHY {
			t.Errorf("component health = %v, want UNHEALTHY", resp.Components[0].Status)
		}

		if resp.Components[0].Message != "test error" {
			t.Errorf("health message = %q, want %q", resp.Components[0].Message, "test error")
		}
	})
}

func TestService_GetVersion(t *testing.T) {
	svc, err := NewService(DefaultConfig())
	if err != nil {
		t.Fatalf("NewService() error: %v", err)
	}

	ctx := context.Background()
	resp, err := svc.GetVersion(ctx, &platformv1.GetVersionRequest{})
	if err != nil {
		t.Errorf("GetVersion() error: %v", err)
	}

	if resp == nil {
		t.Fatal("GetVersion() returned nil response")
	}

	// Version may be empty in unit tests (set at build time)
	// Just verify the response is valid

	if resp.GoVersion == "" {
		t.Error("Go version should not be empty")
	}

	if resp.Components == nil {
		t.Error("components map should not be nil")
	}

	if resp.WireVersion != wireversion.WireVersion {
		t.Errorf("wire version = %d, want %d", resp.WireVersion, wireversion.WireVersion)
	}
}

func TestService_ListServices(t *testing.T) {
	t.Run("filters by types and statuses", func(t *testing.T) {
		svc, err := NewService(DefaultConfig())
		if err != nil {
			t.Fatalf("NewService() error: %v", err)
		}
		_ = svc.RegisterService(newMockService("tpm"))
		_ = svc.RegisterService(newMockService("dns"))

		names := func(req *platformv1.ListServicesRequest) []string {
			t.Helper()
			resp, err := svc.ListServices(context.Background(), req)
			if err != nil {
				t.Fatalf("ListServices(%v) error = %v", req, err)
			}
			var out []string
			for _, s := range resp.GetServices() {
				out = append(out, s.GetName())
			}
			sort.Strings(out)
			return out
		}
		tpm, sdn := platformv1.ServiceType_SERVICE_TYPE_TPM, platformv1.ServiceType_SERVICE_TYPE_SDN
		stopped, running := platformv1.ServiceStatus_SERVICE_STATUS_STOPPED, platformv1.ServiceStatus_SERVICE_STATUS_RUNNING
		if got := names(&platformv1.ListServicesRequest{Types: []platformv1.ServiceType{tpm, sdn}}); fmt.Sprint(got) != "[tpm]" {
			t.Errorf("types tpm,sdn = %v; want [tpm]", got)
		}
		if got := names(&platformv1.ListServicesRequest{Statuses: []platformv1.ServiceStatus{stopped}}); fmt.Sprint(got) != "[dns tpm]" {
			t.Errorf("status stopped = %v; want [dns tpm]", got)
		}
		if got := names(&platformv1.ListServicesRequest{Types: []platformv1.ServiceType{tpm}, Statuses: []platformv1.ServiceStatus{running}}); len(got) != 0 {
			t.Errorf("tpm running = %v; want none", got)
		}

		for _, req := range []*platformv1.ListServicesRequest{
			{Types: []platformv1.ServiceType{platformv1.ServiceType_SERVICE_TYPE_UNSPECIFIED}},
			{Types: []platformv1.ServiceType{platformv1.ServiceType(99)}},
			{Statuses: []platformv1.ServiceStatus{platformv1.ServiceStatus_SERVICE_STATUS_UNSPECIFIED}},
		} {
			resp, err := svc.ListServices(context.Background(), req)
			if status.Code(err) != codes.InvalidArgument || resp != nil {
				t.Errorf("ListServices(%v) = %v, %v; want InvalidArgument", req, resp, err)
			}
		}
	})

	t.Run("empty list when no services", func(t *testing.T) {
		svc, err := NewService(DefaultConfig())
		if err != nil {
			t.Fatalf("NewService() error: %v", err)
		}

		ctx := context.Background()
		resp, err := svc.ListServices(ctx, &platformv1.ListServicesRequest{})
		if err != nil {
			t.Errorf("ListServices() error: %v", err)
		}

		if resp == nil {
			t.Fatal("ListServices() returned nil response")
		}

		if len(resp.Services) != 0 {
			t.Errorf("service count = %d, want 0", len(resp.Services))
		}
	})

	t.Run("lists all registered services", func(t *testing.T) {
		svc, err := NewService(DefaultConfig())
		if err != nil {
			t.Fatalf("NewService() error: %v", err)
		}

		// Register multiple services
		services := []string{"tpm", "dns", "acme"}
		for _, name := range services {
			mock := newMockService(name)
			_ = svc.RegisterService(mock)
		}

		ctx := context.Background()
		resp, err := svc.ListServices(ctx, &platformv1.ListServicesRequest{})
		if err != nil {
			t.Errorf("ListServices() error: %v", err)
		}

		if len(resp.Services) != 3 {
			t.Errorf("service count = %d, want 3", len(resp.Services))
		}

		// Verify all services are in response
		foundServices := make(map[string]bool)
		for _, svcInfo := range resp.Services {
			foundServices[svcInfo.Name] = true
		}

		for _, name := range services {
			if !foundServices[name] {
				t.Errorf("service %q not found in response", name)
			}
		}
	})

	t.Run("includes service metadata", func(t *testing.T) {
		svc, err := NewService(DefaultConfig())
		if err != nil {
			t.Fatalf("NewService() error: %v", err)
		}

		mock := newMockService("tpm")
		_ = svc.RegisterService(mock)

		ctx := context.Background()
		resp, err := svc.ListServices(ctx, &platformv1.ListServicesRequest{})
		if err != nil {
			t.Errorf("ListServices() error: %v", err)
		}

		if len(resp.Services) != 1 {
			t.Fatalf("service count = %d, want 1", len(resp.Services))
		}

		svcInfo := resp.Services[0]
		if svcInfo.Metadata == nil {
			t.Error("metadata should not be nil")
		}

		if svcInfo.Metadata["start_count"] == "" {
			t.Error("start_count should be in metadata")
		}

		if svcInfo.Metadata["stop_count"] == "" {
			t.Error("stop_count should be in metadata")
		}
	})
}

func TestService_GetServiceStatus(t *testing.T) {
	t.Run("returns service status", func(t *testing.T) {
		svc, err := NewService(DefaultConfig())
		if err != nil {
			t.Fatalf("NewService() error: %v", err)
		}

		mock := newMockService("tpm")
		_ = svc.RegisterService(mock)

		ctx := context.Background()
		resp, err := svc.GetServiceStatus(ctx, &platformv1.GetServiceStatusRequest{
			Service: platformv1.ServiceType_SERVICE_TYPE_TPM,
		})
		if err != nil {
			t.Errorf("GetServiceStatus() error: %v", err)
		}

		if resp == nil {
			t.Fatal("GetServiceStatus() returned nil response")
		}

		if resp.Service.Name != "tpm" {
			t.Errorf("service name = %q, want %q", resp.Service.Name, "tpm")
		}

		if resp.Service.Status != platformv1.ServiceStatus_SERVICE_STATUS_STOPPED {
			t.Errorf("service status = %v, want STOPPED", resp.Service.Status)
		}
	})

	t.Run("service not found", func(t *testing.T) {
		svc, err := NewService(DefaultConfig())
		if err != nil {
			t.Fatalf("NewService() error: %v", err)
		}

		ctx := context.Background()
		_, err = svc.GetServiceStatus(ctx, &platformv1.GetServiceStatusRequest{
			Service: platformv1.ServiceType_SERVICE_TYPE_TPM,
		})

		if err == nil {
			t.Error("GetServiceStatus() should return error for non-existent service")
		}

		st, ok := status.FromError(err)
		if !ok {
			t.Fatalf("expected gRPC status error, got %T", err)
		}

		if st.Code() != codes.NotFound {
			t.Errorf("error code = %v, want NotFound", st.Code())
		}
	})

	t.Run("includes uptime when running", func(t *testing.T) {
		svc, err := NewService(DefaultConfig())
		if err != nil {
			t.Fatalf("NewService() error: %v", err)
		}

		startedAt := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		current := startedAt
		svc.now = func() time.Time { return current }

		mock := newMockService("tpm")
		_ = svc.RegisterService(mock)

		ctx := context.Background()
		startForTest(t, svc, "tpm")

		current = current.Add(90 * time.Second)

		resp, err := svc.GetServiceStatus(ctx, &platformv1.GetServiceStatusRequest{
			Service: platformv1.ServiceType_SERVICE_TYPE_TPM,
		})
		if err != nil {
			t.Fatalf("GetServiceStatus() error: %v", err)
		}

		if resp.Service.StartedAt == nil {
			t.Fatal("StartedAt should not be nil for running service")
		}
		if got := resp.Service.StartedAt.AsTime(); !got.Equal(startedAt) {
			t.Errorf("StartedAt = %v, want %v", got, startedAt)
		}

		if resp.Service.UptimeSeconds != 90 {
			t.Errorf("UptimeSeconds = %d, want 90", resp.Service.UptimeSeconds)
		}
	})
}

func TestService_CurrentTime(t *testing.T) {
	t.Run("uses the injected clock", func(t *testing.T) {
		fixed := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		svc := &Service{now: func() time.Time { return fixed }}

		if got := svc.currentTime(); !got.Equal(fixed) {
			t.Errorf("currentTime() = %v, want %v", got, fixed)
		}
	})

	t.Run("falls back to the wall clock when unset", func(t *testing.T) {
		svc := &Service{}

		before := time.Now()
		got := svc.currentTime()
		after := time.Now()

		if got.Before(before) || got.After(after) {
			t.Errorf("currentTime() = %v, want between %v and %v", got, before, after)
		}
	})
}

// startForTest starts a registered service the way autoStartServices does.
// No API verb starts a service any more (row daemon, #3329), so tests that
// need a running service, for uptime or for Shutdown to stop, start it here.
func startForTest(t *testing.T, svc *Service, name string) {
	t.Helper()
	svc.mu.RLock()
	state, ok := svc.services[name]
	svc.mu.RUnlock()
	if !ok {
		t.Fatalf("service %q is not registered", name)
	}
	if err := state.service.Start(context.Background()); err != nil {
		t.Fatalf("start %s: %v", name, err)
	}
	state.mu.Lock()
	state.status.Store(int32(platformv1.ServiceStatus_SERVICE_STATUS_RUNNING))
	state.startedAt = svc.currentTime()
	state.startCount.Add(1)
	state.mu.Unlock()
}

// TestRESTListServices_Filter lists through the daemon's REST route with the
// types and statuses query: a valid filter answers the filtered list, read
// as the QUIC and MCP handlers read theirs, and a value naming no type or
// status is 400 rather than the whole list (#3429).
func TestRESTListServices_Filter(t *testing.T) {
	server := newTestRESTServerForPhase35(t)
	for _, name := range []string{"tpm", "dns", "sdn"} {
		if err := server.service.RegisterService(&recordingManagedService{name: name}); err != nil {
			t.Fatalf("register %s: %v", name, err)
		}
	}
	startForTest(t, server.service, "tpm")
	allowServiceRoutes(t, server)

	list := func(query string) (int, []string) {
		t.Helper()
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, servicesRequest(http.MethodGet, "/api/v1/services"+query, nil))
		if rec.Code != http.StatusOK {
			return rec.Code, nil
		}
		var resp ServicesListResponse
		if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
			t.Fatalf("decode %q: %v", query, err)
		}
		names := make([]string, 0, len(resp.Services))
		for _, svc := range resp.Services {
			names = append(names, svc.Name)
		}
		sort.Strings(names)
		if resp.Count != len(names) {
			t.Errorf("%q: count = %d, want %d", query, resp.Count, len(names))
		}
		return rec.Code, names
	}

	for query, want := range map[string][]string{
		"":                                 {"dns", "sdn", "tpm"},
		"?types=tpm,dns&statuses=stopped":  {"dns"},
		"?types=tpm&types=sdn":             {"sdn", "tpm"},
		"?statuses=running":                {"tpm"},
		"?types=dns&statuses=running":      {},
		"?statuses=stopped&statuses=error": {"dns", "sdn"},
	} {
		code, got := list(query)
		if code != http.StatusOK {
			t.Errorf("%q: status = %d, want 200", query, code)
			continue
		}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("%q: services = %v, want %v", query, got, want)
		}
	}

	for _, query := range []string{"?types=bogus", "?types=tpm,", "?types=", "?statuses=unknown", "?statuses=running&types=tpm&types=nope"} {
		if code, got := list(query); code != http.StatusBadRequest {
			t.Errorf("%q: status = %d (%v), want 400", query, code, got)
		}
	}
}

func TestService_Shutdown(t *testing.T) {
	t.Run("graceful shutdown", func(t *testing.T) {
		svc, err := NewService(DefaultConfig())
		if err != nil {
			t.Fatalf("NewService() error: %v", err)
		}

		ctx := context.Background()
		resp, err := svc.Shutdown(ctx, &platformv1.ShutdownRequest{
			Graceful:       true,
			TimeoutSeconds: 5,
		})

		if err != nil {
			t.Errorf("Shutdown() error: %v", err)
		}

		if resp == nil {
			t.Fatal("Shutdown() returned nil response")
		}

		if !resp.Status.Success {
			t.Error("shutdown should succeed")
		}

		// Verify system status changed
		status := platformv1.SystemStatus(svc.systemStatus.Load())
		if status != platformv1.SystemStatus_SYSTEM_STATUS_SHUTTING_DOWN {
			t.Errorf("system status = %v, want SHUTTING_DOWN", status)
		}
	})

	t.Run("a stopped service is not a shutdown error", func(t *testing.T) {
		svc, err := NewService(DefaultConfig())
		if err != nil {
			t.Fatalf("NewService() error: %v", err)
		}
		if err := svc.RegisterService(newMockService("tpm")); err != nil {
			t.Fatalf("RegisterService() error: %v", err)
		}

		resp, err := svc.Shutdown(context.Background(), &platformv1.ShutdownRequest{
			Graceful:       true,
			TimeoutSeconds: 5,
		})
		if err != nil {
			t.Fatalf("Shutdown() error: %v", err)
		}
		if !resp.GetStatus().GetSuccess() {
			t.Errorf("shutdown status = %v, want success", resp.GetStatus())
		}
	})

	t.Run("shutdown stops all services", func(t *testing.T) {
		svc, err := NewService(DefaultConfig())
		if err != nil {
			t.Fatalf("NewService() error: %v", err)
		}

		// Register and start multiple services

		serviceTests := []struct {
			name    string
			svcType platformv1.ServiceType
		}{
			{"tpm", platformv1.ServiceType_SERVICE_TYPE_TPM},
			{"dns", platformv1.ServiceType_SERVICE_TYPE_DNS},
			{"acme", platformv1.ServiceType_SERVICE_TYPE_ACME},
		}

		mocks := make([]*mockManagedService, 0, len(serviceTests))
		ctx := context.Background()

		for _, st := range serviceTests {
			mock := newMockService(st.name)
			mocks = append(mocks, mock)
			_ = svc.RegisterService(mock)
			startForTest(t, svc, st.name)
		}

		// Shutdown
		_, err = svc.Shutdown(ctx, &platformv1.ShutdownRequest{
			Graceful:       true,
			TimeoutSeconds: 5,
		})
		if err != nil {
			t.Errorf("Shutdown() error: %v", err)
		}

		// Verify all services were stopped
		for _, mock := range mocks {
			if mock.stopCount.Load() < 1 {
				t.Errorf("service %q should have been stopped", mock.Name())
			}
		}
	})

	t.Run("force shutdown", func(t *testing.T) {
		// The bubble's fake clock runs the timeout and the stop delay, so
		// the elapsed time is exact and costs nothing (#284).
		synctest.Test(t, func(t *testing.T) {
			svc, err := NewService(DefaultConfig())
			if err != nil {
				t.Fatalf("NewService() error: %v", err)
			}

			mock := newMockService("tpm")
			mock.stopDelay = 10 * time.Second // Long delay
			_ = svc.RegisterService(mock)

			ctx := context.Background()
			startForTest(t, svc, "tpm")

			start := time.Now()
			resp, err := svc.Shutdown(ctx, &platformv1.ShutdownRequest{
				Graceful:       false,
				TimeoutSeconds: 1,
			})
			elapsed := time.Since(start)

			if err != nil {
				t.Errorf("Shutdown() error: %v", err)
			}

			// A forced shutdown ends at the request's timeout, not after the
			// service's stop delay.
			if elapsed != time.Second {
				t.Errorf("force shutdown took %v, want the 1s timeout", elapsed)
			}
			if resp == nil {
				t.Fatal("Shutdown() returned a nil response")
			}
			if !resp.GetStatus().GetSuccess() {
				t.Errorf("force shutdown should report success, got status %v", resp.GetStatus())
			}
		})
	})

	t.Run("calls shutdown handler", func(t *testing.T) {
		svc, err := NewService(DefaultConfig())
		if err != nil {
			t.Fatalf("NewService() error: %v", err)
		}

		handlerCalled := false
		svc.SetShutdownHandler(func() error {
			handlerCalled = true
			return nil
		})

		ctx := context.Background()
		_, err = svc.Shutdown(ctx, &platformv1.ShutdownRequest{
			Graceful:       true,
			TimeoutSeconds: 1,
		})

		if err != nil {
			t.Errorf("Shutdown() error: %v", err)
		}

		if !handlerCalled {
			t.Error("shutdown handler should have been called")
		}
	})
}

func TestService_GetConfig(t *testing.T) {
	t.Run("returns configuration", func(t *testing.T) {
		svc, err := NewService(DefaultConfig())
		if err != nil {
			t.Fatalf("NewService() error: %v", err)
		}

		ctx := context.Background()
		resp, err := svc.GetConfig(ctx, &platformv1.GetConfigRequest{})

		if err != nil {
			t.Errorf("GetConfig() error: %v", err)
		}

		if resp == nil {
			t.Fatal("GetConfig() returned nil response")
		}

		if len(resp.Sections) == 0 {
			t.Error("should return at least one config section")
		}
	})

	t.Run("returns specific section", func(t *testing.T) {
		svc, err := NewService(DefaultConfig())
		if err != nil {
			t.Fatalf("NewService() error: %v", err)
		}

		ctx := context.Background()
		resp, err := svc.GetConfig(ctx, &platformv1.GetConfigRequest{
			Section: "daemon",
		})

		if err != nil {
			t.Errorf("GetConfig() error: %v", err)
		}

		if len(resp.Sections) != 1 {
			t.Errorf("section count = %d, want 1", len(resp.Sections))
		}

		if resp.Sections[0].Section != "daemon" {
			t.Errorf("section name = %q, want %q", resp.Sections[0].Section, "daemon")
		}
	})

	t.Run("section not found", func(t *testing.T) {
		svc, err := NewService(DefaultConfig())
		if err != nil {
			t.Fatalf("NewService() error: %v", err)
		}

		ctx := context.Background()
		_, err = svc.GetConfig(ctx, &platformv1.GetConfigRequest{
			Section: "nonexistent",
		})

		if err == nil {
			t.Error("GetConfig() should return error for non-existent section")
		}

		st, ok := status.FromError(err)
		if !ok {
			t.Fatalf("expected gRPC status error, got %T", err)
		}

		if st.Code() != codes.NotFound {
			t.Errorf("error code = %v, want NotFound", st.Code())
		}
	})
}

func TestService_UpdateConfig(t *testing.T) {
	svc, err := NewService(DefaultConfig())
	if err != nil {
		t.Fatalf("NewService() error: %v", err)
	}
	ctx := context.Background()

	// A request with no section is a client error.
	if _, err := svc.UpdateConfig(ctx, &platformv1.UpdateConfigRequest{}); err == nil {
		t.Fatal("UpdateConfig() should reject a nil section")
	} else if st, ok := status.FromError(err); !ok || st.Code() != codes.InvalidArgument {
		t.Fatalf("error code = %v, want InvalidArgument", status.Code(err))
	}

	// An in-memory (non-persisted) section override succeeds and is
	// visible in the live viper state.
	resp, err := svc.UpdateConfig(ctx, &platformv1.UpdateConfigRequest{
		Section: &platformv1.ConfigSection{
			Section: "daemon",
			Values:  map[string]string{"socket_group": "trusted"},
		},
		Persist: false,
	})
	if err != nil {
		t.Fatalf("UpdateConfig() unexpected error: %v", err)
	}
	if resp == nil || resp.GetStatus() == nil || !resp.GetStatus().GetSuccess() {
		t.Fatalf("UpdateConfig() success response expected, got %+v", resp)
	}
	if got := viper.GetString("daemon.socket_group"); got != "trusted" {
		t.Fatalf("viper daemon.socket_group = %q, want %q", got, "trusted")
	}
}

func TestService_UpdateConfig_UndecodableValueIsInvalidArgument(t *testing.T) {
	viper.Reset()
	defer viper.Reset()

	const badValue = "not-a-number-7f3a"
	cfg := DefaultConfig()
	cfg.App = &app.App{}
	svc, err := NewService(cfg)
	if err != nil {
		t.Fatalf("NewService() error: %v", err)
	}

	_, err = svc.UpdateConfig(context.Background(), &platformv1.UpdateConfigRequest{
		Section: &platformv1.ConfigSection{
			Section: "dns",
			Values:  map[string]string{"default-ttl": badValue},
		},
		Persist: false,
	})
	if err == nil {
		t.Fatal("UpdateConfig() accepted a value that does not decode")
	}
	st, ok := status.FromError(err)
	if !ok || st.Code() != codes.InvalidArgument {
		t.Fatalf("error code = %v, want InvalidArgument", status.Code(err))
	}
	if strings.Contains(st.Message(), badValue) {
		t.Fatalf("error message leaks the value: %q", st.Message())
	}
}

// TestService_UpdateConfig_RefusesKeysStartupRefuses: a persisted update must
// not leave a config file that platformd refuses at its next start.
func TestService_UpdateConfig_RefusesKeysStartupRefuses(t *testing.T) {
	const (
		fileBody = "network:\n  ip-forward: false\n"
		value    = "value-7f3a"
	)
	tests := []struct {
		name    string
		section string
		key     string
		value   string
		want    codes.Code
	}{
		{"misspelt key", "network", "ip-forwarding", value, codes.InvalidArgument},
		{"key inside a list element", "network", "bridges.0.name", value, codes.InvalidArgument},
		{"retired key", "certificate-authority", "platform-ca", value, codes.InvalidArgument},
		{"value of the wrong type", "network", "ip-forward", value, codes.InvalidArgument},
		{"known key", "network", "ip-forward", "true", codes.OK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			viper.Reset()
			defer viper.Reset()
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, []byte(fileBody), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			viper.SetConfigFile(path)
			if err := viper.ReadInConfig(); err != nil {
				t.Fatalf("read config: %v", err)
			}
			cfg := DefaultConfig()
			cfg.App = &app.App{}
			svc, err := NewService(cfg)
			if err != nil {
				t.Fatalf("NewService() error: %v", err)
			}

			_, err = svc.UpdateConfig(context.Background(), &platformv1.UpdateConfigRequest{
				Section: &platformv1.ConfigSection{
					Section: tt.section,
					Values:  map[string]string{tt.key: tt.value},
				},
				Persist: true,
			})
			if got := status.Code(err); got != tt.want {
				t.Fatalf("UpdateConfig() code = %v, want %v (error %v)", got, tt.want, err)
			}
			if tt.want != codes.OK {
				if strings.Contains(err.Error(), value) {
					t.Fatalf("error message leaks the value: %q", err)
				}
				body, readErr := os.ReadFile(path)
				if readErr != nil {
					t.Fatalf("read config: %v", readErr)
				}
				if string(body) != fileBody {
					t.Fatalf("a refused update changed the config file:\n%s", body)
				}
			}

			// What the next start reads must pass the startup check.
			next := viper.New()
			next.SetConfigFile(path)
			if err := next.ReadInConfig(); err != nil {
				t.Fatalf("read config: %v", err)
			}
			if err := app.CheckPlatformConfigViper(next); err != nil {
				t.Fatalf("the config file is refused at the next start: %v", err)
			}
		})
	}
}

func TestService_ReloadConfig(t *testing.T) {
	// With no Viper config file set, ReloadConfig should fail with
	// Internal (the underlying ConfigFileNotFoundError) rather than
	// Unimplemented. The behavior is now wired to real viper.
	svc, err := NewService(DefaultConfig())
	if err != nil {
		t.Fatalf("NewService() error: %v", err)
	}

	ctx := context.Background()
	_, err = svc.ReloadConfig(ctx, &platformv1.ReloadConfigRequest{})

	if err == nil {
		// In environments where a viper config exists from a previous
		// test, ReloadConfig will succeed. That's also an acceptable
		// outcome — we only assert the call no longer panics or
		// returns Unimplemented.
		return
	}

	st, ok := status.FromError(err)
	if !ok {
		t.Fatalf("expected gRPC status error, got %T", err)
	}
	if st.Code() == codes.Unimplemented {
		t.Errorf("ReloadConfig is no longer unimplemented; got %v", err)
	}
}

func TestHelperFunctions(t *testing.T) {
	t.Run("serviceTypeFromName", func(t *testing.T) {
		tests := []struct {
			name     string
			expected platformv1.ServiceType
		}{
			{"tpm", platformv1.ServiceType_SERVICE_TYPE_TPM},
			{"sdn", platformv1.ServiceType_SERVICE_TYPE_SDN},
			{"compute", platformv1.ServiceType_SERVICE_TYPE_COMPUTE},
			{"dns", platformv1.ServiceType_SERVICE_TYPE_DNS},
			{"acme", platformv1.ServiceType_SERVICE_TYPE_ACME},
			{"webservice", platformv1.ServiceType_SERVICE_TYPE_WEBSERVICE},
			{"attestation", platformv1.ServiceType_SERVICE_TYPE_ATTESTATION},
			{"unknown", platformv1.ServiceType_SERVICE_TYPE_UNSPECIFIED},
		}

		for _, tt := range tests {
			got := serviceTypeFromName(tt.name)
			if got != tt.expected {
				t.Errorf("serviceTypeFromName(%q) = %v, want %v", tt.name, got, tt.expected)
			}
		}
	})

	t.Run("serviceNameFromType", func(t *testing.T) {
		tests := []struct {
			svcType  platformv1.ServiceType
			expected string
		}{
			{platformv1.ServiceType_SERVICE_TYPE_TPM, "tpm"},
			{platformv1.ServiceType_SERVICE_TYPE_SDN, "sdn"},
			{platformv1.ServiceType_SERVICE_TYPE_COMPUTE, "compute"},
			{platformv1.ServiceType_SERVICE_TYPE_DNS, "dns"},
			{platformv1.ServiceType_SERVICE_TYPE_ACME, "acme"},
			{platformv1.ServiceType_SERVICE_TYPE_WEBSERVICE, "webservice"},
			{platformv1.ServiceType_SERVICE_TYPE_ATTESTATION, "attestation"},
			{platformv1.ServiceType_SERVICE_TYPE_UNSPECIFIED, "unknown"},
		}

		for _, tt := range tests {
			got := serviceNameFromType(tt.svcType)
			if got != tt.expected {
				t.Errorf("serviceNameFromType(%v) = %q, want %q", tt.svcType, got, tt.expected)
			}
		}
	})

	t.Run("healthStatusFromServiceStatus", func(t *testing.T) {
		tests := []struct {
			svcStatus platformv1.ServiceStatus
			expected  platformv1.HealthStatus
		}{
			{platformv1.ServiceStatus_SERVICE_STATUS_RUNNING, platformv1.HealthStatus_HEALTH_STATUS_HEALTHY},
			{platformv1.ServiceStatus_SERVICE_STATUS_ERROR, platformv1.HealthStatus_HEALTH_STATUS_UNHEALTHY},
			{platformv1.ServiceStatus_SERVICE_STATUS_STARTING, platformv1.HealthStatus_HEALTH_STATUS_DEGRADED},
			{platformv1.ServiceStatus_SERVICE_STATUS_STOPPING, platformv1.HealthStatus_HEALTH_STATUS_DEGRADED},
			{platformv1.ServiceStatus_SERVICE_STATUS_STOPPED, platformv1.HealthStatus_HEALTH_STATUS_UNSPECIFIED},
		}

		for _, tt := range tests {
			got := healthStatusFromServiceStatus(tt.svcStatus)
			if got != tt.expected {
				t.Errorf("healthStatusFromServiceStatus(%v) = %v, want %v", tt.svcStatus, got, tt.expected)
			}
		}
	})

	t.Run("formatUint64", func(t *testing.T) {
		tests := []struct {
			input    uint64
			expected string
		}{
			{0, "0"},
			{1, "1"},
			{123, "123"},
			{999999999, "999999999"},
		}

		for _, tt := range tests {
			got := formatUint64(tt.input)
			if got != tt.expected {
				t.Errorf("formatUint64(%d) = %q, want %q", tt.input, got, tt.expected)
			}
		}
	})

	t.Run("formatErrors", func(t *testing.T) {
		tests := []struct {
			name     string
			errors   []string
			expected string
		}{
			{
				name:     "empty",
				errors:   []string{},
				expected: "",
			},
			{
				name:     "single error",
				errors:   []string{"error1"},
				expected: "error1",
			},
			{
				name:     "multiple errors",
				errors:   []string{"error1", "error2", "error3"},
				expected: "error1; error2; error3",
			},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				got := formatErrors(tt.errors)
				if got != tt.expected {
					t.Errorf("formatErrors() = %q, want %q", got, tt.expected)
				}
			})
		}
	})

	t.Run("getHostname", func(t *testing.T) {
		hostname := getHostname()
		if hostname == "" {
			t.Error("getHostname() should not return empty string")
		}
	})
}
