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
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

func TestWriteJSON_Success(t *testing.T) {
	config := DefaultConfig()
	service, err := NewService(config)
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	server, err := NewRESTServer(config, service, logger)
	if err != nil {
		t.Fatalf("NewRESTServer failed: %v", err)
	}

	w := httptest.NewRecorder()

	data := map[string]string{"message": "success"}
	server.writeJSON(w, http.StatusOK, data)

	if w.Code != http.StatusOK {
		t.Errorf("expected status 200, got %d", w.Code)
	}
	if w.Header().Get("Content-Type") != "application/json" {
		t.Errorf("expected application/json content type")
	}

	var result map[string]string
	if err := json.NewDecoder(w.Body).Decode(&result); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if result["message"] != "success" {
		t.Errorf("expected message 'success', got '%s'", result["message"])
	}
}

func TestWriteJSON_DifferentStatusCodes(t *testing.T) {
	config := DefaultConfig()
	service, err := NewService(config)
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	server, err := NewRESTServer(config, service, logger)
	if err != nil {
		t.Fatalf("NewRESTServer failed: %v", err)
	}

	tests := []struct {
		name       string
		statusCode int
		data       interface{}
	}{
		{"created", http.StatusCreated, map[string]string{"id": "123"}},
		{"accepted", http.StatusAccepted, map[string]bool{"processing": true}},
		{"bad_request", http.StatusBadRequest, map[string]string{"error": "invalid input"}},
		{"internal_error", http.StatusInternalServerError, map[string]string{"error": "fail"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			server.writeJSON(w, tt.statusCode, tt.data)
			if w.Code != tt.statusCode {
				t.Errorf("expected status %d, got %d", tt.statusCode, w.Code)
			}
		})
	}
}

func TestHandleGetService_NotFound(t *testing.T) {
	config := DefaultConfig()
	service, err := NewService(config)
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	server, err := NewRESTServer(config, service, logger)
	if err != nil {
		t.Fatalf("NewRESTServer failed: %v", err)
	}
	allowServiceRoutes(t, server)

	req := servicesRequest(http.MethodGet, "/api/v1/services/nonexistent-service", nil)
	w := httptest.NewRecorder()

	server.router.ServeHTTP(w, req)

	resp := w.Result()
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("expected status 404, got %d", resp.StatusCode)
	}
}

func TestHandleGetService_AllStatuses(t *testing.T) {
	// The reported status is the service's observed state: running when it
	// says it runs, a recorded transition or error otherwise, else stopped.
	tests := []struct {
		name           string
		statusValue    int32
		running        bool
		expectedStatus string
	}{
		{"unspecified", int32(platformv1.ServiceStatus_SERVICE_STATUS_UNSPECIFIED), false, "stopped"},
		{"stopped", int32(platformv1.ServiceStatus_SERVICE_STATUS_STOPPED), false, "stopped"},
		{"starting", int32(platformv1.ServiceStatus_SERVICE_STATUS_STARTING), false, "starting"},
		{"running", int32(platformv1.ServiceStatus_SERVICE_STATUS_RUNNING), true, "running"},
		{"recorded running but not running", int32(platformv1.ServiceStatus_SERVICE_STATUS_RUNNING), false, "stopped"},
		{"stopping", int32(platformv1.ServiceStatus_SERVICE_STATUS_STOPPING), false, "stopping"},
		{"error", int32(platformv1.ServiceStatus_SERVICE_STATUS_ERROR), false, "error"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := DefaultConfig()
			service, err := NewService(config)
			if err != nil {
				t.Fatalf("NewService failed: %v", err)
			}

			mockSvc := newMockService("test-service")
			mockSvc.running.Store(tt.running)
			if err := service.RegisterService(mockSvc); err != nil {
				t.Fatalf("RegisterService failed: %v", err)
			}

			service.mu.Lock()
			if state, ok := service.services["test-service"]; ok {
				state.status.Store(tt.statusValue)
			}
			service.mu.Unlock()

			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			server, err := NewRESTServer(config, service, logger)
			if err != nil {
				t.Fatalf("NewRESTServer failed: %v", err)
			}
			allowServiceRoutes(t, server)

			req := servicesRequest(http.MethodGet, "/api/v1/services/test-service", nil)
			w := httptest.NewRecorder()

			server.router.ServeHTTP(w, req)

			resp := w.Result()
			defer resp.Body.Close()

			if resp.StatusCode != http.StatusOK {
				t.Errorf("expected status 200, got %d", resp.StatusCode)
			}

			var svcResp ServiceInfoResponse
			if err := json.NewDecoder(resp.Body).Decode(&svcResp); err != nil {
				t.Fatalf("failed to decode response: %v", err)
			}
			if svcResp.Status != tt.expectedStatus {
				t.Errorf("expected status '%s', got '%s'", tt.expectedStatus, svcResp.Status)
			}
		})
	}
}

func TestExtractPort(t *testing.T) {
	tests := []struct {
		addr     string
		expected int
	}{
		{"0.0.0.0:8443", 8443},
		{"127.0.0.1:9443", 9443},
		{":8080", 8080},
		{"localhost:3000", 3000},
		{"invalid", 0},
		{"no-port-here", 0},
	}

	for _, tt := range tests {
		t.Run(tt.addr, func(t *testing.T) {
			result := extractPort(tt.addr)
			if result != tt.expected {
				t.Errorf("extractPort(%q) = %d, want %d", tt.addr, result, tt.expected)
			}
		})
	}
}

func TestBoolToStatus(t *testing.T) {
	if boolToStatus(true) != "running" {
		t.Errorf("boolToStatus(true) should return 'running'")
	}
	if boolToStatus(false) != "stopped" {
		t.Errorf("boolToStatus(false) should return 'stopped'")
	}
}

func TestGenerateRequestID(t *testing.T) {
	id1 := generateRequestID(1)
	id2 := generateRequestID(2)

	if id1 == "" || id2 == "" {
		t.Error("generateRequestID should not return empty string")
	}
	if id1 == id2 {
		t.Error("generateRequestID should return unique IDs")
	}
}

func TestGetMCPAddress(t *testing.T) {
	t.Run("nil config", func(t *testing.T) {
		config := &Config{MCPConfig: nil}
		if getMCPAddress(config) != "" {
			t.Error("expected empty string for nil MCPConfig")
		}
	})

	t.Run("with config", func(t *testing.T) {
		config := &Config{
			MCPConfig: &MCPConfig{
				HTTPAddr: "127.0.0.1:9445",
			},
		}
		if getMCPAddress(config) != "127.0.0.1:9445" {
			t.Error("expected correct HTTP address")
		}
	})
}
