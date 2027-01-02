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

package rest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant/quota"
)

// =============================================================================
// Mock Tenant Manager
// =============================================================================

// mockTenantManager implements TenantManagerInterface for testing.
type mockTenantManager struct {
	tenants           map[string]*tenant.TenantEntity
	quotas            map[string]*tenant.TenantQuotas
	usage             map[string]*quota.TenantUsage
	createErr         error
	getErr            error
	getByNameErr      error
	listErr           error
	updateErr         error
	deleteErr         error
	suspendErr        error
	resumeErr         error
	getQuotasErr      error
	updateQuotasErr   error
	usageErr          error
	checkQuotaErr     error
	syncErr           error
	rotateDEKErr      error
	getDEKStatusErr   error
	createdTenant     *tenant.TenantEntity
	updatedTenant     *tenant.TenantEntity
	lastQuotasUpdated *tenant.TenantQuotas
	dekRotationResult *tenant.DEKRotationResult
	dekStatus         *tenant.DEKStatus
	lastRotateBack    bool
	initBarrierErr    error
	unsealBarrierErr  error
	sealBarrierErr    error
	barrierStatusErr  error
	barrierStates     map[string]*tenant.TenantBarrierState
	lastUnsealKey     []byte
	// lastInitPassphrase is a copy: the handler wipes the slice it passes.
	lastInitPassphrase []byte
}

func newMockTenantManager() *mockTenantManager {
	return &mockTenantManager{
		tenants: make(map[string]*tenant.TenantEntity),
		quotas:  make(map[string]*tenant.TenantQuotas),
		usage:   make(map[string]*quota.TenantUsage),
	}
}

func (m *mockTenantManager) addTenant(e *tenant.TenantEntity) {
	m.tenants[e.ID] = e
	m.quotas[e.ID] = &tenant.TenantQuotas{
		Compute: e.ComputeQuota,
		Network: e.NetworkQuota,
		Storage: e.StorageQuota,
	}
	m.usage[e.ID] = &quota.TenantUsage{
		TenantID:      e.ID,
		VMs:           5,
		Containers:    10,
		VCPUs:         16,
		MemoryMB:      32768,
		DiskGB:        512,
		Bridges:       2,
		Ports:         20,
		BandwidthMbps: 1000,
		Volumes:       5,
		Snapshots:     10,
		Timestamp:     time.Now(),
	}
}

func (m *mockTenantManager) CreateTenant(ctx context.Context, req *tenant.CreateTenantRequest) (*tenant.TenantEntity, error) {
	if m.createErr != nil {
		return nil, m.createErr
	}
	if m.createdTenant != nil {
		return m.createdTenant, nil
	}
	entity := &tenant.TenantEntity{
		ID:          "tenant-" + req.Name,
		Name:        req.Name,
		DisplayName: req.DisplayName,
		State:       tenant.StateActive,
		Labels:      req.Labels,
		Annotations: req.Annotations,
		CreatedAt:   time.Now(),
		UpdatedAt:   time.Now(),
	}
	m.tenants[entity.ID] = entity
	return entity, nil
}

func (m *mockTenantManager) GetTenant(ctx context.Context, id string) (*tenant.TenantEntity, error) {
	if m.getErr != nil {
		return nil, m.getErr
	}
	entity, ok := m.tenants[id]
	if !ok {
		return nil, tenant.ErrTenantNotFound{ID: id}
	}
	return entity, nil
}

func (m *mockTenantManager) GetTenantByName(ctx context.Context, name string) (*tenant.TenantEntity, error) {
	if m.getByNameErr != nil {
		return nil, m.getByNameErr
	}
	for _, e := range m.tenants {
		if e.Name == name {
			return e, nil
		}
	}
	return nil, tenant.ErrTenantNotFound{Name: name}
}

func (m *mockTenantManager) ListTenants(ctx context.Context, limit, offset int) ([]*tenant.TenantEntity, int, error) {
	if m.listErr != nil {
		return nil, 0, m.listErr
	}
	tenants := make([]*tenant.TenantEntity, 0, len(m.tenants))
	for _, t := range m.tenants {
		tenants = append(tenants, t)
	}

	total := len(tenants)
	if offset >= len(tenants) {
		return []*tenant.TenantEntity{}, total, nil
	}
	end := offset + limit
	if end > len(tenants) {
		end = len(tenants)
	}
	return tenants[offset:end], total, nil
}

func (m *mockTenantManager) UpdateTenant(ctx context.Context, id string, req *tenant.UpdateTenantRequest) (*tenant.TenantEntity, error) {
	if m.updateErr != nil {
		return nil, m.updateErr
	}
	if m.updatedTenant != nil {
		return m.updatedTenant, nil
	}
	entity, ok := m.tenants[id]
	if !ok {
		return nil, tenant.ErrTenantNotFound{ID: id}
	}
	if req.DisplayName != nil {
		entity.DisplayName = *req.DisplayName
	}
	if req.Labels != nil {
		entity.Labels = req.Labels
	}
	if req.Annotations != nil {
		entity.Annotations = req.Annotations
	}
	entity.UpdatedAt = time.Now()
	return entity, nil
}

func (m *mockTenantManager) DeleteTenant(ctx context.Context, id string) error {
	if m.deleteErr != nil {
		return m.deleteErr
	}
	if _, ok := m.tenants[id]; !ok {
		return tenant.ErrTenantNotFound{ID: id}
	}
	delete(m.tenants, id)
	delete(m.quotas, id)
	delete(m.usage, id)
	return nil
}

func (m *mockTenantManager) SuspendTenant(ctx context.Context, id string) error {
	if m.suspendErr != nil {
		return m.suspendErr
	}
	entity, ok := m.tenants[id]
	if !ok {
		return tenant.ErrTenantNotFound{ID: id}
	}
	entity.State = tenant.StateSuspended
	return nil
}

func (m *mockTenantManager) ResumeTenant(ctx context.Context, id string) error {
	if m.resumeErr != nil {
		return m.resumeErr
	}
	entity, ok := m.tenants[id]
	if !ok {
		return tenant.ErrTenantNotFound{ID: id}
	}
	entity.State = tenant.StateActive
	return nil
}

func (m *mockTenantManager) GetQuotas(ctx context.Context, tenantID string) (*tenant.TenantQuotas, error) {
	if m.getQuotasErr != nil {
		return nil, m.getQuotasErr
	}
	q, ok := m.quotas[tenantID]
	if !ok {
		return nil, tenant.ErrTenantNotFound{ID: tenantID}
	}
	return q, nil
}

func (m *mockTenantManager) UpdateQuotas(ctx context.Context, tenantID string, quotas *tenant.TenantQuotas) error {
	m.lastQuotasUpdated = quotas
	if m.updateQuotasErr != nil {
		return m.updateQuotasErr
	}
	if _, ok := m.quotas[tenantID]; !ok {
		return tenant.ErrTenantNotFound{ID: tenantID}
	}
	m.quotas[tenantID] = quotas
	return nil
}

func (m *mockTenantManager) GetUsage(ctx context.Context, tenantID string) (*quota.TenantUsage, error) {
	if m.usageErr != nil {
		return nil, m.usageErr
	}
	u, ok := m.usage[tenantID]
	if !ok {
		return nil, tenant.ErrTenantNotFound{ID: tenantID}
	}
	return u, nil
}

func (m *mockTenantManager) CheckQuota(ctx context.Context, tenantID string, resource quota.ResourceType, amount int64) error {
	if m.checkQuotaErr != nil {
		return m.checkQuotaErr
	}
	return nil
}

func (m *mockTenantManager) Sync(ctx context.Context) error {
	if m.syncErr != nil {
		return m.syncErr
	}
	return nil
}

func (m *mockTenantManager) RotateTenantDEKWithOptions(ctx context.Context, tenantID string, background bool) (*tenant.DEKRotationResult, error) {
	m.lastRotateBack = background
	if m.rotateDEKErr != nil {
		return nil, m.rotateDEKErr
	}
	if _, ok := m.tenants[tenantID]; !ok {
		return nil, tenant.ErrTenantNotFound{ID: tenantID}
	}
	if m.dekRotationResult != nil {
		return m.dekRotationResult, nil
	}
	return &tenant.DEKRotationResult{
		OldVersion: 1,
		NewVersion: 2,
	}, nil
}

func (m *mockTenantManager) GetTenantDEKStatus(ctx context.Context, tenantID string) (*tenant.DEKStatus, error) {
	if m.getDEKStatusErr != nil {
		return nil, m.getDEKStatusErr
	}
	if _, ok := m.tenants[tenantID]; !ok {
		return nil, tenant.ErrTenantNotFound{ID: tenantID}
	}
	if m.dekStatus != nil {
		return m.dekStatus, nil
	}
	return &tenant.DEKStatus{
		Path:           "/keys/" + tenantID + "/dek",
		Algorithm:      "AES-256-GCM",
		Version:        1,
		Status:         "active",
		IsDefault:      true,
		CreatedAt:      time.Now().Add(-24 * time.Hour),
		RotatedAt:      time.Now().Add(-1 * time.Hour),
		UsageCount:     1000,
		BytesUsed:      1024 * 1024,
		MaxUsageCount:  100000,
		MaxBytesUsed:   1024 * 1024 * 1024,
		WarningPercent: 80,
		UsagePercent:   1.0,
		NeedsRotation:  false,
	}, nil
}

// Per-tenant barrier mock methods
func (m *mockTenantManager) InitTenantBarrier(ctx context.Context, tenantID string, passphrase []byte) error {
	m.lastInitPassphrase = bytes.Clone(passphrase)
	if m.initBarrierErr != nil {
		return m.initBarrierErr
	}
	if _, ok := m.tenants[tenantID]; !ok {
		return tenant.ErrTenantNotFound{ID: tenantID}
	}
	if m.barrierStates == nil {
		m.barrierStates = make(map[string]*tenant.TenantBarrierState)
	}
	m.barrierStates[tenantID] = &tenant.TenantBarrierState{
		TenantID:    tenantID,
		Sealed:      false,
		Initialized: true,
		Strategy:    "software",
	}
	return nil
}

func (m *mockTenantManager) UnsealTenantBarrier(ctx context.Context, tenantID string, key []byte) error {
	if m.unsealBarrierErr != nil {
		return m.unsealBarrierErr
	}
	if _, ok := m.tenants[tenantID]; !ok {
		return tenant.ErrTenantNotFound{ID: tenantID}
	}
	if m.barrierStates == nil {
		m.barrierStates = make(map[string]*tenant.TenantBarrierState)
	}
	m.lastUnsealKey = append([]byte(nil), key...)
	st, ok := m.barrierStates[tenantID]
	if !ok {
		st = &tenant.TenantBarrierState{TenantID: tenantID, Initialized: true, Strategy: "software"}
		m.barrierStates[tenantID] = st
	}
	st.Sealed = false
	return nil
}

func (m *mockTenantManager) SealTenantBarrier(ctx context.Context, tenantID string) error {
	if m.sealBarrierErr != nil {
		return m.sealBarrierErr
	}
	if m.barrierStates == nil {
		m.barrierStates = make(map[string]*tenant.TenantBarrierState)
	}
	st, ok := m.barrierStates[tenantID]
	if !ok {
		st = &tenant.TenantBarrierState{TenantID: tenantID, Initialized: true, Strategy: "software"}
		m.barrierStates[tenantID] = st
	}
	st.Sealed = true
	return nil
}

func (m *mockTenantManager) TenantBarrierStatus(ctx context.Context, tenantID string) (*tenant.TenantBarrierState, error) {
	if m.barrierStatusErr != nil {
		return nil, m.barrierStatusErr
	}
	if st, ok := m.barrierStates[tenantID]; ok {
		return st, nil
	}
	return &tenant.TenantBarrierState{
		TenantID:    tenantID,
		Sealed:      true,
		Initialized: false,
	}, nil
}

// =============================================================================
// Test Helpers
// =============================================================================

func newTestTenantHandlersWithMock(mgr *mockTenantManager) *TenantHandlers {
	return NewTenantHandlers(
		WithTenantManager(mgr),
		WithTenantLogger(slog.Default()),
		WithTenantGuard(tenantTestGuard()),
		WithTenantSystemTenant(tenantSystemID),
	)
}

func createTestTenantEntity(id, name string) *tenant.TenantEntity {
	return &tenant.TenantEntity{
		ID:          id,
		Name:        name,
		DisplayName: name,
		State:       tenant.StateActive,
		ComputeQuota: tenant.ComputeQuota{
			MaxVMs:        10,
			MaxContainers: 50,
			MaxVCPUs:      32,
			MaxMemoryMB:   65536,
			MaxDiskGB:     1024,
		},
		NetworkQuota: tenant.NetworkQuota{
			MaxBridges:       5,
			MaxPorts:         100,
			MaxBandwidthMbps: 10000,
		},
		StorageQuota: tenant.StorageQuota{
			MaxVolumesGB: 2048,
			MaxSnapshots: 100,
		},
		Labels:      map[string]string{"env": "test"},
		Annotations: map[string]string{"note": "test tenant"},
		CreatedAt:   time.Now().Add(-time.Hour),
		UpdatedAt:   time.Now(),
	}
}

func executeTenantRequest(router *mux.Router, method, path string, body interface{}) *httptest.ResponseRecorder {
	var reqBody *bytes.Buffer
	if body != nil {
		data, _ := json.Marshal(body)
		reqBody = bytes.NewBuffer(data)
	} else {
		reqBody = bytes.NewBuffer(nil)
	}

	req, _ := http.NewRequest(method, path, reqBody)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tenantSystemToken)

	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)
	return rr
}

// =============================================================================
// Error Type Tests
// =============================================================================

func TestErrTenantManagerNotAvailable(t *testing.T) {
	err := ErrTenantManagerNotAvailable{}
	expected := "tenant manager not available"
	if err.Error() != expected {
		t.Errorf("Expected %q, got %q", expected, err.Error())
	}
}

func TestErrInvalidTenantID(t *testing.T) {
	tests := []struct {
		name     string
		id       string
		expected string
	}{
		{
			name:     "empty ID",
			id:       "",
			expected: "tenant ID is required",
		},
		{
			name:     "invalid ID",
			id:       "bad-id",
			expected: "invalid tenant ID: bad-id",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ErrInvalidTenantID{ID: tt.id}
			if err.Error() != tt.expected {
				t.Errorf("Expected %q, got %q", tt.expected, err.Error())
			}
		})
	}
}

func TestErrInvalidTenantName(t *testing.T) {
	tests := []struct {
		name       string
		tenantName string
		expected   string
	}{
		{
			name:       "empty name",
			tenantName: "",
			expected:   "tenant name is required",
		},
		{
			name:       "invalid name",
			tenantName: "bad-name",
			expected:   "invalid tenant name: bad-name",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ErrInvalidTenantName{Name: tt.tenantName}
			if err.Error() != tt.expected {
				t.Errorf("Expected %q, got %q", tt.expected, err.Error())
			}
		})
	}
}

func TestErrTenantOperationFailed(t *testing.T) {
	cause := tenant.ErrTenantNotFound{ID: "test-id"}
	err := ErrTenantOperationFailed{
		Operation: "get_tenant",
		Cause:     cause,
	}

	expectedMsg := "tenant operation get_tenant failed: tenant not found: id=test-id"
	if err.Error() != expectedMsg {
		t.Errorf("Expected %q, got %q", expectedMsg, err.Error())
	}

	if err.Unwrap() != cause {
		t.Errorf("Expected Unwrap to return cause error")
	}
}

func TestErrInvalidResourceType(t *testing.T) {
	err := ErrInvalidResourceType{Resource: "invalid"}
	expected := "invalid resource type: invalid"
	if err.Error() != expected {
		t.Errorf("Expected %q, got %q", expected, err.Error())
	}
}

// =============================================================================
// Constructor Tests
// =============================================================================

func TestNewTenantHandlers(t *testing.T) {
	t.Run("default options", func(t *testing.T) {
		h := NewTenantHandlers()
		if h == nil {
			t.Fatal("Expected non-nil handler")
		}
		if h.manager != nil {
			t.Error("Expected nil manager")
		}
		if h.logger == nil {
			t.Error("Expected non-nil logger")
		}
	})

	t.Run("with logger", func(t *testing.T) {
		logger := slog.Default()
		h := NewTenantHandlers(WithTenantLogger(logger))
		if h.logger != logger {
			t.Error("Expected custom logger")
		}
	})

	t.Run("with manager", func(t *testing.T) {
		mgr := newMockTenantManager()
		h := NewTenantHandlers(WithTenantManager(mgr))
		if h.manager != mgr {
			t.Error("Expected custom manager")
		}
	})
}

// =============================================================================
// Handler Tests - Service Unavailable
// =============================================================================

func TestHandlersWithNilManager(t *testing.T) {
	h := NewTenantHandlers(WithTenantGuard(tenantTestGuard()), WithTenantSystemTenant(tenantSystemID))
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	tests := []struct {
		name   string
		method string
		path   string
		body   interface{}
	}{
		{"list", http.MethodGet, "/api/v1/tenants", nil},
		{"create", http.MethodPost, "/api/v1/tenants", CreateTenantRequest{Name: "test"}},
		{"get", http.MethodGet, "/api/v1/tenants/test-id", nil},
		{"getByName", http.MethodGet, "/api/v1/tenants/name/test-name", nil},
		{"update", http.MethodPut, "/api/v1/tenants/test-id", UpdateTenantRequest{}},
		{"delete", http.MethodDelete, "/api/v1/tenants/test-id", nil},
		{"suspend", http.MethodPost, "/api/v1/tenants/test-id/suspend", nil},
		{"resume", http.MethodPost, "/api/v1/tenants/test-id/resume", nil},
		{"getQuotas", http.MethodGet, "/api/v1/tenants/test-id/quotas", nil},
		{"updateQuotas", http.MethodPut, "/api/v1/tenants/test-id/quotas", UpdateQuotasRequest{}},
		{"getUsage", http.MethodGet, "/api/v1/tenants/test-id/usage", nil},
		{"checkQuota", http.MethodPost, "/api/v1/tenants/test-id/check-quota", CheckQuotaRequest{Resource: "vms", Amount: 1}},
		{"sync", http.MethodPost, "/api/v1/tenants/sync", nil},
		{"rotateDEK", http.MethodPost, "/api/v1/tenants/test-id/dek/rotate", RotateDEKRequest{Background: false}},
		{"getDEKStatus", http.MethodGet, "/api/v1/tenants/test-id/dek/status", nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rr := executeTenantRequest(router, tt.method, tt.path, tt.body)
			if rr.Code != http.StatusServiceUnavailable {
				t.Errorf("Expected status %d, got %d", http.StatusServiceUnavailable, rr.Code)
			}
		})
	}
}

// =============================================================================
// List Tenants Handler Tests
// =============================================================================

func TestHandleListTenants_Success(t *testing.T) {
	mgr := newMockTenantManager()
	mgr.addTenant(createTestTenantEntity("tenant-1", "test-tenant-1"))
	mgr.addTenant(createTestTenantEntity("tenant-2", "test-tenant-2"))

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	rr := executeTenantRequest(router, http.MethodGet, "/api/v1/tenants", nil)

	if rr.Code != http.StatusOK {
		t.Errorf("Expected status %d, got %d", http.StatusOK, rr.Code)
	}

	var resp TenantListResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}

	if len(resp.Tenants) != 2 {
		t.Errorf("Expected 2 tenants, got %d", len(resp.Tenants))
	}

	if resp.Total != 2 {
		t.Errorf("Expected total 2, got %d", resp.Total)
	}
}

func TestHandleListTenants_WithPagination(t *testing.T) {
	mgr := newMockTenantManager()
	for i := 0; i < 5; i++ {
		mgr.addTenant(createTestTenantEntity("tenant-"+string(rune('a'+i)), "test-tenant"))
	}

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	rr := executeTenantRequest(router, http.MethodGet, "/api/v1/tenants?limit=2&offset=0", nil)

	if rr.Code != http.StatusOK {
		t.Errorf("Expected status %d, got %d", http.StatusOK, rr.Code)
	}

	var resp TenantListResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}

	if len(resp.Tenants) > 2 {
		t.Errorf("Expected at most 2 tenants, got %d", len(resp.Tenants))
	}
}

func TestHandleListTenants_NegativePagination(t *testing.T) {
	mgr := newMockTenantManager()
	mgr.addTenant(createTestTenantEntity("tenant-a", "test-tenant"))

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	rr := executeTenantRequest(router, http.MethodGet, "/api/v1/tenants?limit=-5&offset=-1", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rr.Code, http.StatusOK)
	}
	var resp TenantListResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}
	if resp.Limit != 100 || resp.Offset != 0 {
		t.Errorf("limit, offset = %d, %d, want 100, 0", resp.Limit, resp.Offset)
	}
	if len(resp.Tenants) != 1 {
		t.Errorf("got %d tenants, want 1", len(resp.Tenants))
	}
}

func TestHandleListTenants_Error(t *testing.T) {
	mgr := newMockTenantManager()
	mgr.listErr = errors.New("database error")

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	rr := executeTenantRequest(router, http.MethodGet, "/api/v1/tenants", nil)

	if rr.Code != http.StatusInternalServerError {
		t.Errorf("Expected status %d, got %d", http.StatusInternalServerError, rr.Code)
	}
}

// =============================================================================
// Create Tenant Handler Tests
// =============================================================================

func TestHandleCreateTenant_Success(t *testing.T) {
	mgr := newMockTenantManager()

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	req := CreateTenantRequest{
		Name:        "new-tenant",
		DisplayName: "New Tenant",
		Labels:      map[string]string{"env": "prod"},
	}

	rr := executeTenantRequest(router, http.MethodPost, "/api/v1/tenants", req)

	if rr.Code != http.StatusCreated {
		t.Errorf("Expected status %d, got %d", http.StatusCreated, rr.Code)
	}

	var resp TenantResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}

	if resp.Name != "new-tenant" {
		t.Errorf("Expected name %q, got %q", "new-tenant", resp.Name)
	}
}

func TestHandleCreateTenant_MissingName(t *testing.T) {
	mgr := newMockTenantManager()

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	req := CreateTenantRequest{
		DisplayName: "New Tenant",
	}

	rr := executeTenantRequest(router, http.MethodPost, "/api/v1/tenants", req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("Expected status %d, got %d", http.StatusBadRequest, rr.Code)
	}
}

func TestHandleCreateTenant_InvalidBody(t *testing.T) {
	mgr := newMockTenantManager()

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	req, _ := http.NewRequest(http.MethodPost, "/api/v1/tenants", bytes.NewBufferString("{invalid"))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tenantSystemToken)

	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("Expected status %d, got %d", http.StatusBadRequest, rr.Code)
	}
}

func TestHandleCreateTenant_ManagerError(t *testing.T) {
	mgr := newMockTenantManager()
	mgr.createErr = tenant.ErrTenantExists{Name: "existing"}

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	req := CreateTenantRequest{
		Name: "existing",
	}

	rr := executeTenantRequest(router, http.MethodPost, "/api/v1/tenants", req)

	if rr.Code != http.StatusConflict {
		t.Errorf("Expected status %d, got %d", http.StatusConflict, rr.Code)
	}
}

// classRecordingTenantManager records the class of each creation it is asked
// for, and answers as the mock does.
type classRecordingTenantManager struct {
	*mockTenantManager
	classes []tenant.IsolationClass
}

func (m *classRecordingTenantManager) CreateTenant(ctx context.Context, req *tenant.CreateTenantRequest) (*tenant.TenantEntity, error) {
	m.classes = append(m.classes, req.IsolationClass)
	return m.mockTenantManager.CreateTenant(ctx, req)
}

// TestHandleCreateTenant_PassesIsolationClass checks that the class of the body
// reaches the manager, as its word or as its enum name, and that a word that
// names no class reaches it too, to be refused there.
func TestHandleCreateTenant_PassesIsolationClass(t *testing.T) {
	tests := []struct {
		name string
		body string
		want tenant.IsolationClass
	}{
		{"no class", `{"name":"classed"}`, ""},
		{"shared-network", `{"name":"classed","isolation_class":"shared-network"}`, tenant.IsolationClassSharedNetwork},
		{"dedicated-cluster", `{"name":"classed","isolation_class":"dedicated-cluster"}`, tenant.IsolationClassDedicatedCluster},
		{"enum name of shared-network", `{"name":"classed","isolation_class":"TENANT_ISOLATION_CLASS_SHARED_NETWORK"}`, tenant.IsolationClassSharedNetwork},
		{"enum name of dedicated-cluster", `{"name":"classed","isolation_class":"TENANT_ISOLATION_CLASS_DEDICATED_CLUSTER"}`, tenant.IsolationClassDedicatedCluster},
		{"enum name of no class", `{"name":"classed","isolation_class":"TENANT_ISOLATION_CLASS_UNSPECIFIED"}`, ""},
		{"unknown word", `{"name":"classed","isolation_class":"shared"}`, tenant.IsolationClass("shared")},
		{"key of the web service", `{"name":"classed","isolationClass":"TENANT_ISOLATION_CLASS_DEDICATED_CLUSTER"}`, tenant.IsolationClassDedicatedCluster},
		{"unknown word, key of the web service", `{"name":"classed","isolationClass":"shared"}`, tenant.IsolationClass("shared")},
		{"both keys, one class", `{"name":"classed","isolation_class":"shared-network","isolationClass":"shared-network"}`, tenant.IsolationClassSharedNetwork},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mgr := &classRecordingTenantManager{mockTenantManager: newMockTenantManager()}
			router := mux.NewRouter()
			NewTenantHandlers(
				WithTenantManager(mgr),
				WithTenantLogger(slog.Default()),
				WithTenantGuard(tenantTestGuard()),
				WithTenantSystemTenant(tenantSystemID),
			).RegisterRoutes(router)

			rr := executeTenantRequest(router, http.MethodPost, "/api/v1/tenants", json.RawMessage(tt.body))
			if rr.Code != http.StatusCreated {
				t.Fatalf("status = %d, want %d: %s", rr.Code, http.StatusCreated, rr.Body)
			}
			if len(mgr.classes) != 1 || mgr.classes[0] != tt.want {
				t.Errorf("classes asked of the manager = %q, want one %q", mgr.classes, tt.want)
			}
		})
	}
}

// TestHandleCreateTenant_IsolationClassRefused checks the status and the
// message of the refusals of a class.
// TestHandleCreateTenant_ClassRefusedBeforeManager checks the refusals that do
// not reach the manager. An unknown class is named before a missing name, which
// is how a client learns that the server reads the class.
func TestHandleCreateTenant_ClassRefusedBeforeManager(t *testing.T) {
	tests := []struct{ name, body, want string }{
		{"two classes", `{"name":"classed","isolation_class":"shared-network","isolationClass":"dedicated-cluster"}`, "name different classes"},
		{"unknown class and no name", `{"isolation_class":"-1"}`, "invalid tenant isolation class"},
		{"known class and no name", `{"isolation_class":"shared-network"}`, "name"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mgr := &classRecordingTenantManager{mockTenantManager: newMockTenantManager()}
			router := mux.NewRouter()
			NewTenantHandlers(
				WithTenantManager(mgr),
				WithTenantLogger(slog.Default()),
				WithTenantGuard(tenantTestGuard()),
				WithTenantSystemTenant(tenantSystemID),
			).RegisterRoutes(router)

			rr := executeTenantRequest(router, http.MethodPost, "/api/v1/tenants", json.RawMessage(tt.body))
			if rr.Code != http.StatusBadRequest {
				t.Errorf("status = %d, want %d", rr.Code, http.StatusBadRequest)
			}
			if !strings.Contains(rr.Body.String(), tt.want) {
				t.Errorf("reply = %s, want it to say %q", rr.Body, tt.want)
			}
			if len(mgr.classes) != 0 {
				t.Errorf("the manager was asked for %q", mgr.classes)
			}
		})
	}
}

func TestHandleCreateTenant_IsolationClassRefused(t *testing.T) {
	tests := []struct {
		name   string
		err    error
		status int
	}{
		{"unknown word", tenant.ErrInvalidIsolationClass{Value: "shared"}, http.StatusBadRequest},
		{"class not given", tenant.ErrIsolationClassUnavailable{Class: tenant.IsolationClassSharedNetwork}, http.StatusConflict},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mgr := newMockTenantManager()
			mgr.createErr = tt.err
			router := mux.NewRouter()
			newTestTenantHandlersWithMock(mgr).RegisterRoutes(router)

			rr := executeTenantRequest(router, http.MethodPost, "/api/v1/tenants",
				CreateTenantRequest{Name: "classed", IsolationClass: "shared"})
			if rr.Code != tt.status {
				t.Errorf("status = %d, want %d", rr.Code, tt.status)
			}
			var reply TenantErrorResponse
			if err := json.Unmarshal(rr.Body.Bytes(), &reply); err != nil {
				t.Fatalf("decode the reply %s: %v", rr.Body, err)
			}
			if !strings.Contains(reply.Error, tt.err.Error()) {
				t.Errorf("error = %q, want it to name %q", reply.Error, tt.err)
			}
		})
	}
}

// =============================================================================
// Get Tenant Handler Tests
// =============================================================================

func TestHandleGetTenant_Success(t *testing.T) {
	mgr := newMockTenantManager()
	mgr.addTenant(createTestTenantEntity("tenant-123", "test-tenant"))

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	rr := executeTenantRequest(router, http.MethodGet, "/api/v1/tenants/tenant-123", nil)

	if rr.Code != http.StatusOK {
		t.Errorf("Expected status %d, got %d", http.StatusOK, rr.Code)
	}

	var resp TenantResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}

	if resp.ID != "tenant-123" {
		t.Errorf("Expected ID %q, got %q", "tenant-123", resp.ID)
	}
}

// isolationClassWords are classes the manager can return and the value of
// isolation_class each is shown with; nil means the field is left out.
var isolationClassWords = []struct {
	name  string
	class tenant.IsolationClass
	want  interface{}
}{
	{"shared-network", tenant.IsolationClassSharedNetwork, "shared-network"},
	{"dedicated-cluster", tenant.IsolationClassDedicatedCluster, "dedicated-cluster"},
	{"no class", "", nil},
	{"unknown word", tenant.IsolationClass("shared"), nil},
}

// assertIsolationClassField checks isolation_class in a tenant's JSON object.
func assertIsolationClassField(t *testing.T, got map[string]interface{}, want interface{}) {
	t.Helper()
	value, present := got["isolation_class"]
	if present != (want != nil) {
		t.Fatalf("isolation_class present = %v (value %v), want value %v", present, value, want)
	}
	if value != want {
		t.Errorf("isolation_class = %v, want %v", value, want)
	}
}

func TestHandleGetTenant_ShowsIsolationClass(t *testing.T) {
	for _, tt := range isolationClassWords {
		t.Run(tt.name, func(t *testing.T) {
			entity := createTestTenantEntity("tenant-123", "test-tenant")
			entity.IsolationClass = tt.class
			mgr := newMockTenantManager()
			mgr.addTenant(entity)
			router := mux.NewRouter()
			newTestTenantHandlersWithMock(mgr).RegisterRoutes(router)

			rr := executeTenantRequest(router, http.MethodGet, "/api/v1/tenants/tenant-123", nil)
			if rr.Code != http.StatusOK {
				t.Fatalf("Expected status %d, got %d", http.StatusOK, rr.Code)
			}

			var resp map[string]interface{}
			if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
				t.Fatalf("Failed to decode response: %v", err)
			}
			assertIsolationClassField(t, resp, tt.want)
		})
	}
}

func TestHandleListTenants_ShowsIsolationClass(t *testing.T) {
	for _, tt := range isolationClassWords {
		t.Run(tt.name, func(t *testing.T) {
			entity := createTestTenantEntity("tenant-1", "test-tenant-1")
			entity.IsolationClass = tt.class
			mgr := newMockTenantManager()
			mgr.addTenant(entity)
			router := mux.NewRouter()
			newTestTenantHandlersWithMock(mgr).RegisterRoutes(router)

			rr := executeTenantRequest(router, http.MethodGet, "/api/v1/tenants", nil)
			if rr.Code != http.StatusOK {
				t.Fatalf("Expected status %d, got %d", http.StatusOK, rr.Code)
			}

			var resp struct {
				Tenants []map[string]interface{} `json:"tenants"`
			}
			if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
				t.Fatalf("Failed to decode response: %v", err)
			}
			if len(resp.Tenants) != 1 {
				t.Fatalf("Expected 1 tenant, got %d", len(resp.Tenants))
			}
			assertIsolationClassField(t, resp.Tenants[0], tt.want)
		})
	}
}

// TestTenantHandlers_Get_CarriesVRF checks the vrf object of each tenant read,
// and that a tenant without a VRF is shown with no vrf key.
func TestTenantHandlers_Get_CarriesVRF(t *testing.T) {
	tests := []struct {
		name string
		vrf  *tenant.VRFInfo
		want string // empty means the key is left out
	}{
		{"with VRF", &tenant.VRFInfo{Name: "vrf-acme", L3VNI: 50001}, `{"name":"vrf-acme","l3vni":50001}`},
		{"no VRF", nil, ""},
	}
	for _, path := range []string{"/api/v1/tenants/tenant-123", "/api/v1/tenants"} {
		for _, tt := range tests {
			t.Run(path+" "+tt.name, func(t *testing.T) {
				entity := createTestTenantEntity("tenant-123", "test-tenant")
				entity.VRF = tt.vrf
				mgr := newMockTenantManager()
				mgr.addTenant(entity)
				router := mux.NewRouter()
				newTestTenantHandlersWithMock(mgr).RegisterRoutes(router)

				rr := executeTenantRequest(router, http.MethodGet, path, nil)
				if rr.Code != http.StatusOK {
					t.Fatalf("Expected status %d, got %d", http.StatusOK, rr.Code)
				}
				var got map[string]json.RawMessage
				if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
					t.Fatalf("Failed to decode response: %v", err)
				}
				if raw, isList := got["tenants"]; isList {
					var tenants []map[string]json.RawMessage
					if err := json.Unmarshal(raw, &tenants); err != nil || len(tenants) != 1 {
						t.Fatalf("tenants = %s (err %v), want one", raw, err)
					}
					got = tenants[0]
				}
				if string(got["id"]) != `"tenant-123"` {
					t.Fatalf("id = %s, want tenant-123", got["id"])
				}
				if vrf, present := got["vrf"]; string(vrf) != tt.want || present != (tt.want != "") {
					t.Errorf("vrf = %s (present %v), want %q", vrf, present, tt.want)
				}
			})
		}
	}
}

func TestHandleGetTenant_NotFound(t *testing.T) {
	mgr := newMockTenantManager()

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	rr := executeTenantRequest(router, http.MethodGet, "/api/v1/tenants/nonexistent", nil)

	if rr.Code != http.StatusNotFound {
		t.Errorf("Expected status %d, got %d", http.StatusNotFound, rr.Code)
	}
}

// =============================================================================
// Get Tenant By Name Handler Tests
// =============================================================================

func TestHandleGetTenantByName_Success(t *testing.T) {
	mgr := newMockTenantManager()
	mgr.addTenant(createTestTenantEntity("tenant-123", "my-tenant"))

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	rr := executeTenantRequest(router, http.MethodGet, "/api/v1/tenants/name/my-tenant", nil)

	if rr.Code != http.StatusOK {
		t.Errorf("Expected status %d, got %d", http.StatusOK, rr.Code)
	}

	var resp TenantResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}

	if resp.Name != "my-tenant" {
		t.Errorf("Expected name %q, got %q", "my-tenant", resp.Name)
	}
}

func TestHandleGetTenantByName_NotFound(t *testing.T) {
	mgr := newMockTenantManager()

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	rr := executeTenantRequest(router, http.MethodGet, "/api/v1/tenants/name/nonexistent", nil)

	if rr.Code != http.StatusNotFound {
		t.Errorf("Expected status %d, got %d", http.StatusNotFound, rr.Code)
	}
}

// The SDK's GetTenantByName routes to /by-name/{name}; it must answer as
// /name/{name} does, not fall through to GET /{id} with id "by-name".
func TestHandleGetTenantByName_ByNameRoute(t *testing.T) {
	mgr := newMockTenantManager()
	mgr.addTenant(createTestTenantEntity("tenant-123", "my-tenant"))

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	rr := executeTenantRequest(router, http.MethodGet, "/api/v1/tenants/by-name/my-tenant", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("Expected status %d, got %d", http.StatusOK, rr.Code)
	}
	var resp TenantResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}
	if resp.ID != "tenant-123" || resp.Name != "my-tenant" {
		t.Errorf("Expected tenant-123/my-tenant, got %q/%q", resp.ID, resp.Name)
	}

	rr = executeTenantRequest(router, http.MethodGet, "/api/v1/tenants/by-name/nonexistent", nil)
	if rr.Code != http.StatusNotFound {
		t.Errorf("Expected status %d for an unknown name, got %d", http.StatusNotFound, rr.Code)
	}
}

// =============================================================================
// Update Tenant Handler Tests
// =============================================================================

func TestHandleUpdateTenant_Success(t *testing.T) {
	mgr := newMockTenantManager()
	mgr.addTenant(createTestTenantEntity("tenant-123", "test-tenant"))

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	displayName := "Updated Name"
	req := UpdateTenantRequest{
		DisplayName: &displayName,
		Labels:      map[string]string{"updated": "true"},
	}

	rr := executeTenantRequest(router, http.MethodPut, "/api/v1/tenants/tenant-123", req)

	if rr.Code != http.StatusOK {
		t.Errorf("Expected status %d, got %d", http.StatusOK, rr.Code)
	}
}

func TestHandleUpdateTenant_NotFound(t *testing.T) {
	mgr := newMockTenantManager()

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	req := UpdateTenantRequest{}

	rr := executeTenantRequest(router, http.MethodPut, "/api/v1/tenants/nonexistent", req)

	if rr.Code != http.StatusNotFound {
		t.Errorf("Expected status %d, got %d", http.StatusNotFound, rr.Code)
	}
}

func TestHandleUpdateTenant_InvalidBody(t *testing.T) {
	mgr := newMockTenantManager()
	mgr.addTenant(createTestTenantEntity("tenant-123", "test-tenant"))

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	req, _ := http.NewRequest(http.MethodPut, "/api/v1/tenants/tenant-123", bytes.NewBufferString("{invalid"))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tenantSystemToken)

	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("Expected status %d, got %d", http.StatusBadRequest, rr.Code)
	}
}

// =============================================================================
// Delete Tenant Handler Tests
// =============================================================================

func TestHandleDeleteTenant_Success(t *testing.T) {
	mgr := newMockTenantManager()
	mgr.addTenant(createTestTenantEntity("tenant-123", "test-tenant"))

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	rr := executeTenantRequest(router, http.MethodDelete, "/api/v1/tenants/tenant-123", nil)

	if rr.Code != http.StatusOK {
		t.Errorf("Expected status %d, got %d", http.StatusOK, rr.Code)
	}

	var resp TenantActionResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}

	if !resp.Success {
		t.Error("Expected success true")
	}

	if resp.Action != "delete" {
		t.Errorf("Expected action 'delete', got %q", resp.Action)
	}
}

func TestHandleDeleteTenant_NotFound(t *testing.T) {
	mgr := newMockTenantManager()

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	rr := executeTenantRequest(router, http.MethodDelete, "/api/v1/tenants/nonexistent", nil)

	if rr.Code != http.StatusNotFound {
		t.Errorf("Expected status %d, got %d", http.StatusNotFound, rr.Code)
	}
}

// =============================================================================
// Suspend Tenant Handler Tests
// =============================================================================

func TestHandleSuspendTenant_Success(t *testing.T) {
	mgr := newMockTenantManager()
	mgr.addTenant(createTestTenantEntity("tenant-123", "test-tenant"))

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	rr := executeTenantRequest(router, http.MethodPost, "/api/v1/tenants/tenant-123/suspend", nil)

	if rr.Code != http.StatusOK {
		t.Errorf("Expected status %d, got %d", http.StatusOK, rr.Code)
	}

	var resp TenantActionResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}

	if resp.Action != "suspend" {
		t.Errorf("Expected action 'suspend', got %q", resp.Action)
	}
}

func TestHandleSuspendTenant_NotFound(t *testing.T) {
	mgr := newMockTenantManager()

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	rr := executeTenantRequest(router, http.MethodPost, "/api/v1/tenants/nonexistent/suspend", nil)

	if rr.Code != http.StatusNotFound {
		t.Errorf("Expected status %d, got %d", http.StatusNotFound, rr.Code)
	}
}

func TestHandleSuspendTenant_Error(t *testing.T) {
	mgr := newMockTenantManager()
	mgr.addTenant(createTestTenantEntity("tenant-123", "test-tenant"))
	mgr.suspendErr = tenant.ErrInvalidTransition{From: "suspended", To: "suspended"}

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	rr := executeTenantRequest(router, http.MethodPost, "/api/v1/tenants/tenant-123/suspend", nil)

	if rr.Code != http.StatusConflict {
		t.Errorf("Expected status %d, got %d", http.StatusConflict, rr.Code)
	}
}

// =============================================================================
// Resume Tenant Handler Tests
// =============================================================================

func TestHandleResumeTenant_Success(t *testing.T) {
	mgr := newMockTenantManager()
	entity := createTestTenantEntity("tenant-123", "test-tenant")
	entity.State = tenant.StateSuspended
	mgr.addTenant(entity)

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	rr := executeTenantRequest(router, http.MethodPost, "/api/v1/tenants/tenant-123/resume", nil)

	if rr.Code != http.StatusOK {
		t.Errorf("Expected status %d, got %d", http.StatusOK, rr.Code)
	}

	var resp TenantActionResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}

	if resp.Action != "resume" {
		t.Errorf("Expected action 'resume', got %q", resp.Action)
	}
}

func TestHandleResumeTenant_NotFound(t *testing.T) {
	mgr := newMockTenantManager()

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	rr := executeTenantRequest(router, http.MethodPost, "/api/v1/tenants/nonexistent/resume", nil)

	if rr.Code != http.StatusNotFound {
		t.Errorf("Expected status %d, got %d", http.StatusNotFound, rr.Code)
	}
}

// =============================================================================
// Get Quotas Handler Tests
// =============================================================================

func TestHandleGetQuotas_Success(t *testing.T) {
	mgr := newMockTenantManager()
	mgr.addTenant(createTestTenantEntity("tenant-123", "test-tenant"))

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	rr := executeTenantRequest(router, http.MethodGet, "/api/v1/tenants/tenant-123/quotas", nil)

	if rr.Code != http.StatusOK {
		t.Errorf("Expected status %d, got %d", http.StatusOK, rr.Code)
	}

	var resp TenantQuotasResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}

	if resp.Compute == nil {
		t.Fatal("Expected compute quotas")
	}

	if resp.Compute.MaxVMs != 10 {
		t.Errorf("Expected MaxVMs 10, got %d", resp.Compute.MaxVMs)
	}
}

func TestHandleGetQuotas_NotFound(t *testing.T) {
	mgr := newMockTenantManager()

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	rr := executeTenantRequest(router, http.MethodGet, "/api/v1/tenants/nonexistent/quotas", nil)

	if rr.Code != http.StatusNotFound {
		t.Errorf("Expected status %d, got %d", http.StatusNotFound, rr.Code)
	}
}

// =============================================================================
// Update Quotas Handler Tests
// =============================================================================

func TestHandleUpdateQuotas_Success(t *testing.T) {
	mgr := newMockTenantManager()
	mgr.addTenant(createTestTenantEntity("tenant-123", "test-tenant"))

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	maxVMs, maxContainers, maxBridges, maxVolumesGB := int64(20), int64(100), int64(10), int64(4096)
	req := UpdateQuotasRequest{
		Compute: &ComputeQuotaRequest{
			MaxVMs:        &maxVMs,
			MaxContainers: &maxContainers,
		},
		Network: &NetworkQuotaRequest{
			MaxBridges: &maxBridges,
		},
		Storage: &StorageQuotaRequest{
			MaxVolumesGB: &maxVolumesGB,
		},
	}

	rr := executeTenantRequest(router, http.MethodPut, "/api/v1/tenants/tenant-123/quotas", req)

	if rr.Code != http.StatusOK {
		t.Errorf("Expected status %d, got %d", http.StatusOK, rr.Code)
	}

	var resp TenantQuotasResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}

	if resp.Compute.MaxVMs != 20 {
		t.Errorf("Expected MaxVMs 20, got %d", resp.Compute.MaxVMs)
	}

	stored := mgr.lastQuotasUpdated
	if stored == nil {
		t.Fatal("the merged quotas were never handed to UpdateQuotas")
	}
	if stored.Compute.MaxVMs != 20 || stored.Network.MaxBridges != 10 || stored.Storage.MaxVolumesGB != 4096 {
		t.Errorf("persisted quotas lack the requested values: %+v", stored)
	}
	if stored.Compute.MaxVCPUs != 32 {
		t.Errorf("a quota the request omits must keep its existing value 32, got %d", stored.Compute.MaxVCPUs)
	}
}

func TestHandleUpdateQuotas_NotFound(t *testing.T) {
	mgr := newMockTenantManager()

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	req := UpdateQuotasRequest{}

	rr := executeTenantRequest(router, http.MethodPut, "/api/v1/tenants/nonexistent/quotas", req)

	if rr.Code != http.StatusNotFound {
		t.Errorf("Expected status %d, got %d", http.StatusNotFound, rr.Code)
	}
}

func TestHandleUpdateQuotas_InvalidBody(t *testing.T) {
	mgr := newMockTenantManager()
	mgr.addTenant(createTestTenantEntity("tenant-123", "test-tenant"))

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	req, _ := http.NewRequest(http.MethodPut, "/api/v1/tenants/tenant-123/quotas", bytes.NewBufferString("{invalid"))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tenantSystemToken)

	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("Expected status %d, got %d", http.StatusBadRequest, rr.Code)
	}
}

func TestHandleUpdateQuotas_UpdateError(t *testing.T) {
	mgr := newMockTenantManager()
	mgr.addTenant(createTestTenantEntity("tenant-123", "test-tenant"))
	mgr.updateQuotasErr = errors.New("quota update failed")

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	maxVMs := int64(20)
	req := UpdateQuotasRequest{
		Compute: &ComputeQuotaRequest{
			MaxVMs: &maxVMs,
		},
	}

	rr := executeTenantRequest(router, http.MethodPut, "/api/v1/tenants/tenant-123/quotas", req)

	if rr.Code != http.StatusInternalServerError {
		t.Errorf("Expected status %d, got %d", http.StatusInternalServerError, rr.Code)
	}
}

// TestHandleUpdateQuotas_ZeroLimit: a limit of zero is stored, on every
// section, and the limits the request leaves out keep their values.
func TestHandleUpdateQuotas_ZeroLimit(t *testing.T) {
	mgr := newMockTenantManager()
	mgr.addTenant(createTestTenantEntity("tenant-123", "test-tenant"))

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	rr := executeTenantRequest(router, http.MethodPut, "/api/v1/tenants/tenant-123/quotas", map[string]any{
		"compute": map[string]any{"max_vms": 0},
		"network": map[string]any{"max_bridges": 0},
		"storage": map[string]any{"max_volumes_gb": 0},
	})

	if rr.Code != http.StatusOK {
		t.Fatalf("Expected status %d, got %d: %s", http.StatusOK, rr.Code, rr.Body.String())
	}
	stored := mgr.lastQuotasUpdated
	if stored == nil {
		t.Fatal("the merged quotas were never handed to UpdateQuotas")
	}
	if stored.Compute.MaxVMs != 0 || stored.Network.MaxBridges != 0 || stored.Storage.MaxVolumesGB != 0 {
		t.Errorf("a requested limit of zero was not stored: %+v", stored)
	}
	if stored.Compute.MaxVCPUs != 32 {
		t.Errorf("a quota the request omits must keep its existing value 32, got %d", stored.Compute.MaxVCPUs)
	}
}

// TestHandleUpdateQuotas_NegativeLimit: a negative limit is refused and
// nothing is stored.
func TestHandleUpdateQuotas_NegativeLimit(t *testing.T) {
	mgr := newMockTenantManager()
	mgr.addTenant(createTestTenantEntity("tenant-123", "test-tenant"))

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	rr := executeTenantRequest(router, http.MethodPut, "/api/v1/tenants/tenant-123/quotas", map[string]any{
		"compute": map[string]any{"max_vms": -1},
	})

	if rr.Code != http.StatusBadRequest {
		t.Errorf("Expected status %d, got %d", http.StatusBadRequest, rr.Code)
	}
	if mgr.lastQuotasUpdated != nil {
		t.Errorf("a refused update reached UpdateQuotas: %+v", mgr.lastQuotasUpdated)
	}
}

// TestHandleUnsealTenantBarrier_PassesKey: the key in the request body is the
// one the tenant barrier is unsealed with.
func TestHandleUnsealTenantBarrier_PassesKey(t *testing.T) {
	mgr := newMockTenantManager()
	mgr.addTenant(createTestTenantEntity("tenant-123", "test-tenant"))

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	key := []byte("tenant-unseal-key")
	rr := executeTenantRequest(router, http.MethodPost, "/api/v1/tenants/tenant-123/barrier/unseal", UnsealTenantBarrierRequest{Key: key})

	if rr.Code != http.StatusOK {
		t.Fatalf("Expected status %d, got %d: %s", http.StatusOK, rr.Code, rr.Body.String())
	}
	if !bytes.Equal(mgr.lastUnsealKey, key) {
		t.Errorf("barrier unsealed with key %q, want %q", mgr.lastUnsealKey, key)
	}
}

// =============================================================================
// Get Usage Handler Tests
// =============================================================================

func TestHandleGetUsage_Success(t *testing.T) {
	mgr := newMockTenantManager()
	mgr.addTenant(createTestTenantEntity("tenant-123", "test-tenant"))

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	rr := executeTenantRequest(router, http.MethodGet, "/api/v1/tenants/tenant-123/usage", nil)

	if rr.Code != http.StatusOK {
		t.Errorf("Expected status %d, got %d", http.StatusOK, rr.Code)
	}

	var resp TenantUsageResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}

	if resp.TenantID != "tenant-123" {
		t.Errorf("Expected tenant ID 'tenant-123', got %q", resp.TenantID)
	}

	if resp.VMs != 5 {
		t.Errorf("Expected VMs 5, got %d", resp.VMs)
	}
}

func TestHandleGetUsage_NotFound(t *testing.T) {
	mgr := newMockTenantManager()

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	rr := executeTenantRequest(router, http.MethodGet, "/api/v1/tenants/nonexistent/usage", nil)

	if rr.Code != http.StatusNotFound {
		t.Errorf("Expected status %d, got %d", http.StatusNotFound, rr.Code)
	}
}

// =============================================================================
// Check Quota Handler Tests
// =============================================================================

func TestHandleCheckQuota_Success(t *testing.T) {
	mgr := newMockTenantManager()
	mgr.addTenant(createTestTenantEntity("tenant-123", "test-tenant"))

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	req := CheckQuotaRequest{
		Resource: "vms",
		Amount:   5,
	}

	rr := executeTenantRequest(router, http.MethodPost, "/api/v1/tenants/tenant-123/check-quota", req)

	if rr.Code != http.StatusOK {
		t.Errorf("Expected status %d, got %d", http.StatusOK, rr.Code)
	}

	var resp CheckQuotaResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}

	if !resp.Allowed {
		t.Error("Expected Allowed true")
	}
}

func TestHandleCheckQuota_Exceeded(t *testing.T) {
	mgr := newMockTenantManager()
	mgr.addTenant(createTestTenantEntity("tenant-123", "test-tenant"))
	mgr.checkQuotaErr = tenant.ErrQuotaExceeded{Resource: "vms"}

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	req := CheckQuotaRequest{
		Resource: "vms",
		Amount:   100,
	}

	rr := executeTenantRequest(router, http.MethodPost, "/api/v1/tenants/tenant-123/check-quota", req)

	if rr.Code != http.StatusOK {
		t.Errorf("Expected status %d, got %d", http.StatusOK, rr.Code)
	}

	var resp CheckQuotaResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}

	if resp.Allowed {
		t.Error("Expected Allowed false")
	}
}

func TestHandleCheckQuota_TenantNotFound(t *testing.T) {
	mgr := newMockTenantManager()
	mgr.checkQuotaErr = tenant.ErrTenantNotFound{ID: "missing"}

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	req := CheckQuotaRequest{
		Resource: "vms",
		Amount:   1,
	}

	rr := executeTenantRequest(router, http.MethodPost, "/api/v1/tenants/missing/check-quota", req)

	if rr.Code != http.StatusNotFound {
		t.Errorf("Expected status %d, got %d", http.StatusNotFound, rr.Code)
	}
}

func TestHandleCheckQuota_MissingResource(t *testing.T) {
	mgr := newMockTenantManager()
	mgr.addTenant(createTestTenantEntity("tenant-123", "test-tenant"))

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	req := CheckQuotaRequest{
		Amount: 5,
	}

	rr := executeTenantRequest(router, http.MethodPost, "/api/v1/tenants/tenant-123/check-quota", req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("Expected status %d, got %d", http.StatusBadRequest, rr.Code)
	}
}

func TestHandleCheckQuota_InvalidResource(t *testing.T) {
	mgr := newMockTenantManager()
	mgr.addTenant(createTestTenantEntity("tenant-123", "test-tenant"))

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	req := CheckQuotaRequest{
		Resource: "invalid-resource",
		Amount:   5,
	}

	rr := executeTenantRequest(router, http.MethodPost, "/api/v1/tenants/tenant-123/check-quota", req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("Expected status %d, got %d", http.StatusBadRequest, rr.Code)
	}
}

// TestHandleCheckQuota_AmountNotPositive: an amount that is missing, zero or
// negative is refused, never answered as available.
func TestHandleCheckQuota_AmountNotPositive(t *testing.T) {
	bodies := map[string]map[string]any{
		"missing":  {"resource": "vms"},
		"zero":     {"resource": "vms", "amount": 0},
		"negative": {"resource": "vms", "amount": -5},
	}
	for name, body := range bodies {
		t.Run(name, func(t *testing.T) {
			mgr := newMockTenantManager()
			mgr.addTenant(createTestTenantEntity("tenant-123", "test-tenant"))

			h := newTestTenantHandlersWithMock(mgr)
			router := mux.NewRouter()
			h.RegisterRoutes(router)

			rr := executeTenantRequest(router, http.MethodPost, "/api/v1/tenants/tenant-123/check-quota", body)

			if rr.Code != http.StatusBadRequest {
				t.Errorf("Expected status %d, got %d", http.StatusBadRequest, rr.Code)
			}
		})
	}
}

func TestHandleCheckQuota_InvalidBody(t *testing.T) {
	mgr := newMockTenantManager()
	mgr.addTenant(createTestTenantEntity("tenant-123", "test-tenant"))

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	req, _ := http.NewRequest(http.MethodPost, "/api/v1/tenants/tenant-123/check-quota", bytes.NewBufferString("{invalid"))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tenantSystemToken)

	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("Expected status %d, got %d", http.StatusBadRequest, rr.Code)
	}
}

func TestHandleSync_Success(t *testing.T) {
	mgr := newMockTenantManager()

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	rr := executeTenantRequest(router, http.MethodPost, "/api/v1/tenants/sync", nil)

	if rr.Code != http.StatusOK {
		t.Errorf("Expected status %d, got %d", http.StatusOK, rr.Code)
	}

	var resp TenantActionResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}

	if resp.Action != "sync" {
		t.Errorf("Expected action 'sync', got %q", resp.Action)
	}

	if !resp.Success {
		t.Error("Expected success true")
	}
}

func TestHandleSync_Error(t *testing.T) {
	mgr := newMockTenantManager()
	mgr.syncErr = errors.New("sync failed")

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	rr := executeTenantRequest(router, http.MethodPost, "/api/v1/tenants/sync", nil)

	if rr.Code != http.StatusInternalServerError {
		t.Errorf("Expected status %d, got %d", http.StatusInternalServerError, rr.Code)
	}
}

// =============================================================================
// Rotate Tenant DEK Handler Tests
// =============================================================================

func TestHandleRotateTenantDEK_Success(t *testing.T) {
	mgr := newMockTenantManager()
	mgr.addTenant(createTestTenantEntity("tenant-123", "test-tenant"))
	mgr.dekRotationResult = &tenant.DEKRotationResult{
		OldVersion: 1,
		NewVersion: 2,
	}

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	req := RotateDEKRequest{
		Background: false,
	}

	rr := executeTenantRequest(router, http.MethodPost, "/api/v1/tenants/tenant-123/dek/rotate", req)

	if rr.Code != http.StatusOK {
		t.Errorf("Expected status %d, got %d", http.StatusOK, rr.Code)
	}

	var resp RotateDEKResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}

	if resp.TenantID != "tenant-123" {
		t.Errorf("Expected tenant ID 'tenant-123', got %q", resp.TenantID)
	}

	if resp.OldVersion != 1 {
		t.Errorf("Expected OldVersion 1, got %d", resp.OldVersion)
	}

	if resp.NewVersion != 2 {
		t.Errorf("Expected NewVersion 2, got %d", resp.NewVersion)
	}

	if mgr.lastRotateBack != false {
		t.Error("Expected background=false to be passed to manager")
	}
}

func TestHandleRotateTenantDEK_Background(t *testing.T) {
	mgr := newMockTenantManager()
	mgr.addTenant(createTestTenantEntity("tenant-123", "test-tenant"))

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	req := RotateDEKRequest{
		Background: true,
	}

	rr := executeTenantRequest(router, http.MethodPost, "/api/v1/tenants/tenant-123/dek/rotate", req)

	if rr.Code != http.StatusOK {
		t.Errorf("Expected status %d, got %d", http.StatusOK, rr.Code)
	}

	if mgr.lastRotateBack != true {
		t.Error("Expected background=true to be passed to manager")
	}
}

func TestHandleRotateTenantDEK_NotFound(t *testing.T) {
	mgr := newMockTenantManager()

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	req := RotateDEKRequest{
		Background: false,
	}

	rr := executeTenantRequest(router, http.MethodPost, "/api/v1/tenants/nonexistent/dek/rotate", req)

	if rr.Code != http.StatusNotFound {
		t.Errorf("Expected status %d, got %d", http.StatusNotFound, rr.Code)
	}
}

func TestHandleRotateTenantDEK_Error(t *testing.T) {
	mgr := newMockTenantManager()
	mgr.addTenant(createTestTenantEntity("tenant-123", "test-tenant"))
	mgr.rotateDEKErr = tenant.ErrDEKOperationFailed{Operation: "rotate", Err: errors.New("rotation failed")}

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	req := RotateDEKRequest{
		Background: false,
	}

	rr := executeTenantRequest(router, http.MethodPost, "/api/v1/tenants/tenant-123/dek/rotate", req)

	if rr.Code != http.StatusInternalServerError {
		t.Errorf("Expected status %d, got %d", http.StatusInternalServerError, rr.Code)
	}
}

func TestHandleRotateTenantDEK_InvalidBody(t *testing.T) {
	mgr := newMockTenantManager()
	mgr.addTenant(createTestTenantEntity("tenant-123", "test-tenant"))

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	req, _ := http.NewRequest(http.MethodPost, "/api/v1/tenants/tenant-123/dek/rotate", bytes.NewBufferString("{invalid"))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tenantSystemToken)

	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("Expected status %d, got %d", http.StatusBadRequest, rr.Code)
	}
}

// =============================================================================
// Get Tenant DEK Status Handler Tests
// =============================================================================

func TestHandleGetTenantDEKStatus_Success(t *testing.T) {
	mgr := newMockTenantManager()
	mgr.addTenant(createTestTenantEntity("tenant-123", "test-tenant"))
	mgr.dekStatus = &tenant.DEKStatus{
		Path:           "/keys/tenant-123/dek",
		Algorithm:      "AES-256-GCM",
		Version:        3,
		Status:         "active",
		IsDefault:      true,
		CreatedAt:      time.Now().Add(-48 * time.Hour),
		RotatedAt:      time.Now().Add(-1 * time.Hour),
		UsageCount:     5000,
		BytesUsed:      1024 * 1024 * 10,
		MaxUsageCount:  100000,
		MaxBytesUsed:   1024 * 1024 * 1024,
		WarningPercent: 80,
		UsagePercent:   5.0,
		NeedsRotation:  false,
	}

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	rr := executeTenantRequest(router, http.MethodGet, "/api/v1/tenants/tenant-123/dek/status", nil)

	if rr.Code != http.StatusOK {
		t.Errorf("Expected status %d, got %d", http.StatusOK, rr.Code)
	}

	var resp DEKStatusResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}

	if resp.TenantID != "tenant-123" {
		t.Errorf("Expected tenant ID 'tenant-123', got %q", resp.TenantID)
	}

	if resp.Path != "/keys/tenant-123/dek" {
		t.Errorf("Expected path '/keys/tenant-123/dek', got %q", resp.Path)
	}

	if resp.Algorithm != "AES-256-GCM" {
		t.Errorf("Expected algorithm 'AES-256-GCM', got %q", resp.Algorithm)
	}

	if resp.Version != 3 {
		t.Errorf("Expected version 3, got %d", resp.Version)
	}

	if resp.Status != "active" {
		t.Errorf("Expected status 'active', got %q", resp.Status)
	}

	if !resp.IsDefault {
		t.Error("Expected IsDefault true")
	}

	if resp.UsageCount != 5000 {
		t.Errorf("Expected UsageCount 5000, got %d", resp.UsageCount)
	}

	if resp.NeedsRotation {
		t.Error("Expected NeedsRotation false")
	}
}

func TestHandleGetTenantDEKStatus_WithReencryptionProgress(t *testing.T) {
	mgr := newMockTenantManager()
	mgr.addTenant(createTestTenantEntity("tenant-123", "test-tenant"))
	startedAt := time.Now().Add(-5 * time.Minute)
	estimatedCompletion := time.Now().Add(10 * time.Minute)
	mgr.dekStatus = &tenant.DEKStatus{
		Path:           "/keys/tenant-123/dek",
		Algorithm:      "AES-256-GCM",
		Version:        3,
		Status:         "rotating",
		IsDefault:      true,
		CreatedAt:      time.Now().Add(-48 * time.Hour),
		RotatedAt:      time.Now().Add(-1 * time.Hour),
		UsageCount:     5000,
		BytesUsed:      1024 * 1024 * 10,
		MaxUsageCount:  100000,
		MaxBytesUsed:   1024 * 1024 * 1024,
		WarningPercent: 80,
		UsagePercent:   5.0,
		NeedsRotation:  false,
		ReencryptProgress: &tenant.ReencryptionProgress{
			InProgress:          true,
			TotalKeys:           1000,
			ProcessedKeys:       500,
			FailedKeys:          2,
			StartedAt:           startedAt,
			EstimatedCompletion: estimatedCompletion,
		},
	}

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	rr := executeTenantRequest(router, http.MethodGet, "/api/v1/tenants/tenant-123/dek/status", nil)

	if rr.Code != http.StatusOK {
		t.Errorf("Expected status %d, got %d", http.StatusOK, rr.Code)
	}

	var resp DEKStatusResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}

	if resp.ReencryptionProgress == nil {
		t.Fatal("Expected ReencryptionProgress to be present")
	}

	if !resp.ReencryptionProgress.InProgress {
		t.Error("Expected InProgress true")
	}

	if resp.ReencryptionProgress.TotalKeys != 1000 {
		t.Errorf("Expected TotalKeys 1000, got %d", resp.ReencryptionProgress.TotalKeys)
	}

	if resp.ReencryptionProgress.ProcessedKeys != 500 {
		t.Errorf("Expected ProcessedKeys 500, got %d", resp.ReencryptionProgress.ProcessedKeys)
	}

	if resp.ReencryptionProgress.FailedKeys != 2 {
		t.Errorf("Expected FailedKeys 2, got %d", resp.ReencryptionProgress.FailedKeys)
	}
}

func TestHandleGetTenantDEKStatus_NotFound(t *testing.T) {
	mgr := newMockTenantManager()

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	rr := executeTenantRequest(router, http.MethodGet, "/api/v1/tenants/nonexistent/dek/status", nil)

	if rr.Code != http.StatusNotFound {
		t.Errorf("Expected status %d, got %d", http.StatusNotFound, rr.Code)
	}
}

func TestHandleGetTenantDEKStatus_Error(t *testing.T) {
	mgr := newMockTenantManager()
	mgr.addTenant(createTestTenantEntity("tenant-123", "test-tenant"))
	mgr.getDEKStatusErr = tenant.ErrDEKOperationFailed{Operation: "get_status", Err: errors.New("status retrieval failed")}

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	rr := executeTenantRequest(router, http.MethodGet, "/api/v1/tenants/tenant-123/dek/status", nil)

	if rr.Code != http.StatusInternalServerError {
		t.Errorf("Expected status %d, got %d", http.StatusInternalServerError, rr.Code)
	}
}

// =============================================================================
// TenantToResponse Tests
// =============================================================================

func TestTenantToResponse(t *testing.T) {
	mgr := newMockTenantManager()
	h := newTestTenantHandlersWithMock(mgr)

	entity := createTestTenantEntity("tenant-123", "test-tenant")
	resp := h.tenantToResponse(entity)

	if resp.ID != entity.ID {
		t.Errorf("Expected ID %q, got %q", entity.ID, resp.ID)
	}

	if resp.Name != entity.Name {
		t.Errorf("Expected name %q, got %q", entity.Name, resp.Name)
	}

	if resp.State != string(entity.State) {
		t.Errorf("Expected state %q, got %q", entity.State, resp.State)
	}

	if resp.ComputeQuota == nil {
		t.Fatal("Expected compute quota")
	}

	if resp.ComputeQuota.MaxVMs != entity.ComputeQuota.MaxVMs {
		t.Errorf("Expected MaxVMs %d, got %d", entity.ComputeQuota.MaxVMs, resp.ComputeQuota.MaxVMs)
	}
}

func TestWriteTenantError_ErrorMapping(t *testing.T) {
	tests := []struct {
		name           string
		err            error
		expectedStatus int
	}{
		{"TenantNotFound", tenant.ErrTenantNotFound{ID: "test"}, http.StatusNotFound},
		{"TenantExists", tenant.ErrTenantExists{Name: "test"}, http.StatusConflict},
		{"InvalidRequest", tenant.ErrInvalidRequest{Reason: "test"}, http.StatusBadRequest},
		{"InvalidState", tenant.ErrInvalidState{Current: tenant.StateActive}, http.StatusBadRequest},
		{"InvalidTransition", tenant.ErrInvalidTransition{From: "a", To: "b"}, http.StatusConflict},
		{"QuotaExceeded", tenant.ErrQuotaExceeded{Resource: "vms"}, http.StatusForbidden},
		{"ResourceLimitReached", tenant.ErrResourceLimitReached{Resource: "vms"}, http.StatusForbidden},
		{"DEKOperationFailed", tenant.ErrDEKOperationFailed{Operation: "test"}, http.StatusInternalServerError},
		{"StorageFailed", tenant.ErrStorageFailed{Operation: "test"}, http.StatusInternalServerError},
		{"Unknown", errors.New("unknown error"), http.StatusInternalServerError},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mgr := newMockTenantManager()
			mgr.addTenant(createTestTenantEntity("tenant-123", "test-tenant"))

			switch tt.name {
			case "TenantNotFound":
				mgr.getErr = tt.err
			case "TenantExists":
				mgr.createErr = tt.err
			default:
				mgr.listErr = tt.err
			}

			h := newTestTenantHandlersWithMock(mgr)
			router := mux.NewRouter()
			h.RegisterRoutes(router)

			var rr *httptest.ResponseRecorder
			switch tt.name {
			case "TenantNotFound":
				rr = executeTenantRequest(router, http.MethodGet, "/api/v1/tenants/tenant-123", nil)
			case "TenantExists":
				rr = executeTenantRequest(router, http.MethodPost, "/api/v1/tenants", CreateTenantRequest{Name: "test"})
			default:
				rr = executeTenantRequest(router, http.MethodGet, "/api/v1/tenants", nil)
			}

			if rr.Code != tt.expectedStatus {
				t.Errorf("Expected status %d, got %d", tt.expectedStatus, rr.Code)
			}
		})
	}
}

// =============================================================================
// Route Registration Tests
// =============================================================================

func TestTenantHandlers_RegisterRoutes(t *testing.T) {
	h := NewTenantHandlers()
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	routes := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/tenants"},
		{http.MethodPost, "/api/v1/tenants"},
		{http.MethodPost, "/api/v1/tenants/sync"},
		{http.MethodGet, "/api/v1/tenants/name/{name}"},
		{http.MethodGet, "/api/v1/tenants/{id}"},
		{http.MethodPut, "/api/v1/tenants/{id}"},
		{http.MethodDelete, "/api/v1/tenants/{id}"},
		{http.MethodPost, "/api/v1/tenants/{id}/suspend"},
		{http.MethodPost, "/api/v1/tenants/{id}/resume"},
		{http.MethodGet, "/api/v1/tenants/{id}/quotas"},
		{http.MethodPut, "/api/v1/tenants/{id}/quotas"},
		{http.MethodGet, "/api/v1/tenants/{id}/usage"},
		{http.MethodPost, "/api/v1/tenants/{id}/check-quota"},
		{http.MethodPost, "/api/v1/tenants/{id}/dek/rotate"},
		{http.MethodGet, "/api/v1/tenants/{id}/dek/status"},
	}

	for _, rt := range routes {
		t.Run(rt.method+" "+rt.path, func(t *testing.T) {
			match := &mux.RouteMatch{}
			req, _ := http.NewRequest(rt.method, rt.path, nil)
			if !router.Match(req, match) {
				t.Errorf("Route %s %s not registered", rt.method, rt.path)
			}
		})
	}
}

// =============================================================================
// Content-Type Header Tests
// =============================================================================

func TestContentTypeHeaders(t *testing.T) {
	mgr := newMockTenantManager()
	mgr.addTenant(createTestTenantEntity("tenant-123", "test-tenant"))

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	rr := executeTenantRequest(router, http.MethodGet, "/api/v1/tenants", nil)

	contentType := rr.Header().Get("Content-Type")
	if contentType != "application/json" {
		t.Errorf("Expected Content-Type 'application/json', got %q", contentType)
	}
}

// =============================================================================
// Request/Response Type Tests
// =============================================================================

func TestCreateTenantRequestSerialization(t *testing.T) {
	req := CreateTenantRequest{
		Name:        "test-tenant",
		DisplayName: "Test Tenant",
		Labels:      map[string]string{"env": "prod"},
		Annotations: map[string]string{"note": "test"},
	}

	data, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("Failed to marshal: %v", err)
	}

	var decoded CreateTenantRequest
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("Failed to unmarshal: %v", err)
	}

	if decoded.Name != req.Name {
		t.Errorf("Expected name %q, got %q", req.Name, decoded.Name)
	}

}

func TestTenantResponseSerialization(t *testing.T) {
	now := time.Now().UTC()
	resp := TenantResponse{
		ID:          "tenant-123",
		Name:        "test-tenant",
		DisplayName: "Test Tenant",
		State:       "active",
		ComputeQuota: &ComputeQuotaResp{
			MaxVMs: 10,
		},
		NetworkQuota: &NetworkQuotaResp{
			MaxBridges: 5,
		},
		StorageQuota: &StorageQuotaResp{
			MaxVolumesGB: 2048,
		},
		Labels:    map[string]string{"env": "test"},
		CreatedAt: now,
		UpdatedAt: now,
	}

	data, err := json.Marshal(resp)
	if err != nil {
		t.Fatalf("Failed to marshal: %v", err)
	}

	var decoded TenantResponse
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("Failed to unmarshal: %v", err)
	}

	if decoded.ID != resp.ID {
		t.Errorf("Expected ID %q, got %q", resp.ID, decoded.ID)
	}

	if decoded.State != "active" {
		t.Errorf("Expected state 'active', got %q", decoded.State)
	}

	// The per-tenant VLAN range and OVS bridge were retired (#708); the
	// response must not carry them.
	for _, retired := range []string{`"vlan_range"`, `"ovs_bridge"`} {
		if bytes.Contains(data, []byte(retired)) {
			t.Errorf("tenant response still carries %s: %s", retired, data)
		}
	}
}

// TestRetiredTenantNetworkRoutes verifies the VLAN-validation and bridge
// routes are no longer registered.
func TestRetiredTenantNetworkRoutes(t *testing.T) {
	mgr := newMockTenantManager()
	mgr.addTenant(createTestTenantEntity("tenant-123", "test-tenant"))
	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, "/api/v1/tenants/tenant-123/validate-vlan"},
		{http.MethodGet, "/api/v1/tenants/tenant-123/bridge"},
	} {
		rr := executeTenantRequest(router, tc.method, tc.path, nil)
		if rr.Code != http.StatusNotFound && rr.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s %s = %d, want 404 or 405", tc.method, tc.path, rr.Code)
		}
	}
}

func TestRotateDEKRequestSerialization(t *testing.T) {
	req := RotateDEKRequest{
		Background: true,
	}

	data, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("Failed to marshal: %v", err)
	}

	var decoded RotateDEKRequest
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("Failed to unmarshal: %v", err)
	}

	if decoded.Background != true {
		t.Errorf("Expected Background true, got %v", decoded.Background)
	}
}

func TestRotateDEKResponseSerialization(t *testing.T) {
	now := time.Now().UTC()
	resp := RotateDEKResponse{
		TenantID:   "tenant-123",
		OldVersion: 1,
		NewVersion: 2,
		Timestamp:  now,
	}

	data, err := json.Marshal(resp)
	if err != nil {
		t.Fatalf("Failed to marshal: %v", err)
	}

	var decoded RotateDEKResponse
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("Failed to unmarshal: %v", err)
	}

	if decoded.TenantID != "tenant-123" {
		t.Errorf("Expected TenantID 'tenant-123', got %q", decoded.TenantID)
	}

	if decoded.OldVersion != 1 {
		t.Errorf("Expected OldVersion 1, got %d", decoded.OldVersion)
	}

	if decoded.NewVersion != 2 {
		t.Errorf("Expected NewVersion 2, got %d", decoded.NewVersion)
	}
}

func TestDEKStatusResponseSerialization(t *testing.T) {
	now := time.Now().UTC()
	resp := DEKStatusResponse{
		TenantID:       "tenant-123",
		Path:           "/keys/tenant-123/dek",
		Algorithm:      "AES-256-GCM",
		Version:        3,
		Status:         "active",
		IsDefault:      true,
		CreatedAt:      now.Add(-48 * time.Hour),
		RotatedAt:      now.Add(-1 * time.Hour),
		UsageCount:     5000,
		BytesUsed:      1024 * 1024 * 10,
		MaxUsageCount:  100000,
		MaxBytesUsed:   1024 * 1024 * 1024,
		WarningPercent: 80,
		UsagePercent:   5.0,
		NeedsRotation:  false,
		Timestamp:      now,
	}

	data, err := json.Marshal(resp)
	if err != nil {
		t.Fatalf("Failed to marshal: %v", err)
	}

	var decoded DEKStatusResponse
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("Failed to unmarshal: %v", err)
	}

	if decoded.TenantID != "tenant-123" {
		t.Errorf("Expected TenantID 'tenant-123', got %q", decoded.TenantID)
	}

	if decoded.Algorithm != "AES-256-GCM" {
		t.Errorf("Expected Algorithm 'AES-256-GCM', got %q", decoded.Algorithm)
	}

	if decoded.Version != 3 {
		t.Errorf("Expected Version 3, got %d", decoded.Version)
	}
}

// =============================================================================
// Functional Options Tests
// =============================================================================

func TestWithTenantManagerOption(t *testing.T) {
	mgr := newMockTenantManager()
	opt := WithTenantManager(mgr)

	h := &TenantHandlers{}
	opt(h)

	if h.manager != mgr {
		t.Error("Expected WithTenantManager to set the manager")
	}
}

func TestWithTenantLoggerOption(t *testing.T) {
	logger := slog.Default()
	opt := WithTenantLogger(logger)

	h := &TenantHandlers{}
	opt(h)

	if h.logger != logger {
		t.Error("Expected WithTenantLogger to set the logger")
	}
}

// =============================================================================
// Context Handling Tests
// =============================================================================

func TestContextPropagation(t *testing.T) {
	mgr := newMockTenantManager()
	mgr.addTenant(createTestTenantEntity("tenant-123", "test-tenant"))

	h := newTestTenantHandlersWithMock(mgr)
	router := mux.NewRouter()
	h.RegisterRoutes(router)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	req, _ := http.NewRequest(http.MethodGet, "/api/v1/tenants", nil)
	req = req.WithContext(ctx)
	req.Header.Set("Authorization", "Bearer "+tenantSystemToken)

	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("Expected status %d, got %d", http.StatusOK, rr.Code)
	}
}
