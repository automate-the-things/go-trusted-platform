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
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/health"
)

// mockHealthRegistry implements health.Registry for testing
type mockHealthRegistry struct {
	checkFunc          func(ctx context.Context) health.SystemHealth
	checkComponentFunc func(ctx context.Context, name string) (health.ComponentHealth, error)
	registerFunc       func(checker health.HealthChecker) error
	unregisterFunc     func(name string) error
	listFunc           func() []string
	countFunc          func() int
	closeFunc          func() error
}

func (m *mockHealthRegistry) Check(ctx context.Context) health.SystemHealth {
	if m.checkFunc != nil {
		return m.checkFunc(ctx)
	}
	return health.SystemHealth{
		Status:    health.StatusHealthy,
		Timestamp: time.Now().UTC(),
	}
}

func (m *mockHealthRegistry) CheckComponent(ctx context.Context, name string) (health.ComponentHealth, error) {
	if m.checkComponentFunc != nil {
		return m.checkComponentFunc(ctx, name)
	}
	return health.ComponentHealth{}, nil
}

func (m *mockHealthRegistry) Register(checker health.HealthChecker) error {
	if m.registerFunc != nil {
		return m.registerFunc(checker)
	}
	return nil
}

func (m *mockHealthRegistry) Unregister(name string) error {
	if m.unregisterFunc != nil {
		return m.unregisterFunc(name)
	}
	return nil
}

func (m *mockHealthRegistry) List() []string {
	if m.listFunc != nil {
		return m.listFunc()
	}
	return nil
}

func (m *mockHealthRegistry) Count() int {
	if m.countFunc != nil {
		return m.countFunc()
	}
	return 0
}

func (m *mockHealthRegistry) Close() error {
	if m.closeFunc != nil {
		return m.closeFunc()
	}
	return nil
}

var _ health.Registry = (*mockHealthRegistry)(nil)

func TestHandleHealth_WithHealthRegistry_Healthy(t *testing.T) {
	config := DefaultConfig()
	service, err := NewService(config)
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	mockRegistry := &mockHealthRegistry{
		checkFunc: func(ctx context.Context) health.SystemHealth {
			return health.SystemHealth{
				Status:    health.StatusHealthy,
				Timestamp: time.Now().UTC(),
				Components: []health.ComponentHealth{
					{
						Name:        "database",
						Status:      health.StatusHealthy,
						Message:     "connected",
						LastChecked: time.Now().UTC(),
					},
				},
			}
		},
	}
	service.SetHealthRegistry(mockRegistry)

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	server, err := NewRESTServer(config, service, logger)
	if err != nil {
		t.Fatalf("NewRESTServer failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	w := httptest.NewRecorder()

	server.router.ServeHTTP(w, req)

	resp := w.Result()
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected status 200, got %d", resp.StatusCode)
	}

	var healthResp HealthResponse
	if err := json.NewDecoder(resp.Body).Decode(&healthResp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if healthResp.Status != "healthy" {
		t.Errorf("expected status 'healthy', got '%s'", healthResp.Status)
	}
}

func TestHandleHealth_WithHealthRegistry_Degraded(t *testing.T) {
	config := DefaultConfig()
	service, err := NewService(config)
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	mockRegistry := &mockHealthRegistry{
		checkFunc: func(ctx context.Context) health.SystemHealth {
			return health.SystemHealth{
				Status:    health.StatusDegraded,
				Timestamp: time.Now().UTC(),
			}
		},
	}
	service.SetHealthRegistry(mockRegistry)

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	server, err := NewRESTServer(config, service, logger)
	if err != nil {
		t.Fatalf("NewRESTServer failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	w := httptest.NewRecorder()

	server.router.ServeHTTP(w, req)

	resp := w.Result()
	defer resp.Body.Close()

	var healthResp HealthResponse
	if err := json.NewDecoder(resp.Body).Decode(&healthResp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if healthResp.Status != "degraded" {
		t.Errorf("expected status 'degraded', got '%s'", healthResp.Status)
	}
}

func TestHandleHealth_WithHealthRegistry_Unhealthy(t *testing.T) {
	config := DefaultConfig()
	service, err := NewService(config)
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	mockRegistry := &mockHealthRegistry{
		checkFunc: func(ctx context.Context) health.SystemHealth {
			return health.SystemHealth{
				Status:    health.StatusUnhealthy,
				Timestamp: time.Now().UTC(),
			}
		},
	}
	service.SetHealthRegistry(mockRegistry)

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	server, err := NewRESTServer(config, service, logger)
	if err != nil {
		t.Fatalf("NewRESTServer failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	w := httptest.NewRecorder()

	server.router.ServeHTTP(w, req)

	resp := w.Result()
	defer resp.Body.Close()

	var healthResp HealthResponse
	if err := json.NewDecoder(resp.Body).Decode(&healthResp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if healthResp.Status != "unhealthy" {
		t.Errorf("expected status 'unhealthy', got '%s'", healthResp.Status)
	}
}

func TestHandleHealth_WithHealthRegistry_Unknown(t *testing.T) {
	config := DefaultConfig()
	service, err := NewService(config)
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	mockRegistry := &mockHealthRegistry{
		checkFunc: func(ctx context.Context) health.SystemHealth {
			return health.SystemHealth{
				Status:    health.StatusUnknown,
				Timestamp: time.Now().UTC(),
			}
		},
	}
	service.SetHealthRegistry(mockRegistry)

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	server, err := NewRESTServer(config, service, logger)
	if err != nil {
		t.Fatalf("NewRESTServer failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	w := httptest.NewRecorder()

	server.router.ServeHTTP(w, req)

	resp := w.Result()
	defer resp.Body.Close()

	var healthResp HealthResponse
	if err := json.NewDecoder(resp.Body).Decode(&healthResp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if healthResp.Status != "unknown" {
		t.Errorf("expected status 'unknown', got '%s'", healthResp.Status)
	}
}
