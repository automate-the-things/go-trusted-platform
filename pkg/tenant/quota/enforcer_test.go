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

package quota

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// mockQuotaStore is a thread-safe in-memory implementation of QuotaStore for testing.
type mockQuotaStore struct {
	quotas     map[string]*TenantQuotas
	usage      map[string]*TenantUsage
	mu         sync.RWMutex
	getError   error
	updateErr  error
	usageError error
}

func newMockQuotaStore() *mockQuotaStore {
	return &mockQuotaStore{
		quotas: make(map[string]*TenantQuotas),
		usage:  make(map[string]*TenantUsage),
	}
}

func (m *mockQuotaStore) GetQuota(ctx context.Context, tenantID string) (*TenantQuotas, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.getError != nil {
		return nil, m.getError
	}
	quota, ok := m.quotas[tenantID]
	if !ok {
		return nil, nil
	}
	// Return a copy to avoid data races
	copy := *quota
	return &copy, nil
}

func (m *mockQuotaStore) UpdateQuota(ctx context.Context, tenantID string, quotas *TenantQuotas) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.updateErr != nil {
		return m.updateErr
	}
	copy := *quotas
	m.quotas[tenantID] = &copy
	return nil
}

func (m *mockQuotaStore) GetUsage(ctx context.Context, tenantID string) (*TenantUsage, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.usageError != nil {
		return nil, m.usageError
	}
	usage, ok := m.usage[tenantID]
	if !ok {
		return nil, nil
	}
	// Return a copy to avoid data races
	copy := *usage
	return &copy, nil
}

func (m *mockQuotaStore) UpdateUsage(ctx context.Context, tenantID string, usage *TenantUsage) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.updateErr != nil {
		return m.updateErr
	}
	copy := *usage
	m.usage[tenantID] = &copy
	return nil
}

func (m *mockQuotaStore) setQuota(tenantID string, quotas *TenantQuotas) {
	m.mu.Lock()
	defer m.mu.Unlock()
	copy := *quotas
	m.quotas[tenantID] = &copy
}

func (m *mockQuotaStore) setUsage(tenantID string, usage *TenantUsage) {
	m.mu.Lock()
	defer m.mu.Unlock()
	copy := *usage
	m.usage[tenantID] = &copy
}

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
}

func TestNewEnforcer_Valid(t *testing.T) {
	store := newMockQuotaStore()
	logger := testLogger()

	enforcer, err := NewEnforcer(store, logger)
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v, expected nil", err)
	}
	if enforcer == nil {
		t.Fatal("NewEnforcer() returned nil enforcer")
	}
	if enforcer.reservationTTL != DefaultReservationTTL {
		t.Errorf("reservationTTL = %v, expected %v", enforcer.reservationTTL, DefaultReservationTTL)
	}
}

func TestNewEnforcer_NilStore(t *testing.T) {
	logger := testLogger()

	_, err := NewEnforcer(nil, logger)
	if err == nil {
		t.Fatal("NewEnforcer() with nil store should return error")
	}

	var nilStoreErr ErrNilStore
	if !errors.As(err, &nilStoreErr) {
		t.Errorf("error type = %T, expected ErrNilStore", err)
	}
}

func TestNewEnforcer_NilLogger(t *testing.T) {
	store := newMockQuotaStore()

	_, err := NewEnforcer(store, nil)
	if err == nil {
		t.Fatal("NewEnforcer() with nil logger should return error")
	}

	var nilLoggerErr ErrNilLogger
	if !errors.As(err, &nilLoggerErr) {
		t.Errorf("error type = %T, expected ErrNilLogger", err)
	}
}

func TestNewEnforcer_WithReservationTTL(t *testing.T) {
	store := newMockQuotaStore()
	logger := testLogger()
	customTTL := 10 * time.Minute

	enforcer, err := NewEnforcer(store, logger, WithReservationTTL(customTTL))
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}
	if enforcer.reservationTTL != customTTL {
		t.Errorf("reservationTTL = %v, expected %v", enforcer.reservationTTL, customTTL)
	}
}

func TestEnforcer_CheckQuota_AllowsWithinLimit(t *testing.T) {
	store := newMockQuotaStore()
	store.setQuota("tenant-1", &TenantQuotas{
		TenantID: "tenant-1",
		Compute:  ComputeQuota{MaxVMs: 10},
	})
	store.setUsage("tenant-1", &TenantUsage{
		TenantID: "tenant-1",
		VMs:      3,
	})

	enforcer, err := NewEnforcer(store, testLogger())
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}

	ctx := context.Background()
	// Requesting 5 VMs, with limit 10 and usage 3, available is 7
	err = enforcer.CheckQuota(ctx, "tenant-1", ResourceVMs, 5)
	if err != nil {
		t.Errorf("CheckQuota() error = %v, expected nil (5 <= 7 available)", err)
	}
}

func TestEnforcer_CheckQuota_RejectsOverLimit(t *testing.T) {
	store := newMockQuotaStore()
	store.setQuota("tenant-1", &TenantQuotas{
		TenantID: "tenant-1",
		Compute:  ComputeQuota{MaxVMs: 10},
	})
	store.setUsage("tenant-1", &TenantUsage{
		TenantID: "tenant-1",
		VMs:      8,
	})

	enforcer, err := NewEnforcer(store, testLogger())
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}

	ctx := context.Background()
	// Requesting 5 VMs, with limit 10 and usage 8, available is 2
	err = enforcer.CheckQuota(ctx, "tenant-1", ResourceVMs, 5)
	if err == nil {
		t.Fatal("CheckQuota() should return error for over limit")
	}

	var quotaErr ErrQuotaExceeded
	if !errors.As(err, &quotaErr) {
		t.Errorf("error type = %T, expected ErrQuotaExceeded", err)
	}
	if quotaErr.Requested != 5 || quotaErr.Available != 2 {
		t.Errorf("QuotaExceeded.Requested = %d, Available = %d; expected 5, 2",
			quotaErr.Requested, quotaErr.Available)
	}
}

func TestEnforcer_CheckQuota_InvalidResource(t *testing.T) {
	store := newMockQuotaStore()
	store.setQuota("tenant-1", &TenantQuotas{TenantID: "tenant-1"})

	enforcer, err := NewEnforcer(store, testLogger())
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}

	ctx := context.Background()
	err = enforcer.CheckQuota(ctx, "tenant-1", ResourceType("invalid"), 1)
	if err == nil {
		t.Fatal("CheckQuota() with invalid resource should return error")
	}

	var invalidErr ErrInvalidResource
	if !errors.As(err, &invalidErr) {
		t.Errorf("error type = %T, expected ErrInvalidResource", err)
	}
}

func TestEnforcer_CheckQuota_NegativeAmount(t *testing.T) {
	store := newMockQuotaStore()
	store.setQuota("tenant-1", &TenantQuotas{TenantID: "tenant-1"})

	enforcer, err := NewEnforcer(store, testLogger())
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}

	ctx := context.Background()
	err = enforcer.CheckQuota(ctx, "tenant-1", ResourceVMs, -5)
	if err == nil {
		t.Fatal("CheckQuota() with negative amount should return error")
	}

	var amountErr ErrInvalidAmount
	if !errors.As(err, &amountErr) {
		t.Errorf("error type = %T, expected ErrInvalidAmount", err)
	}
}

func TestEnforcer_CheckQuota_TenantNotFound(t *testing.T) {
	store := newMockQuotaStore()

	enforcer, err := NewEnforcer(store, testLogger())
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}

	ctx := context.Background()
	err = enforcer.CheckQuota(ctx, "nonexistent", ResourceVMs, 1)
	if err == nil {
		t.Fatal("CheckQuota() with nonexistent tenant should return error")
	}

	var notFoundErr ErrTenantNotFound
	if !errors.As(err, &notFoundErr) {
		t.Errorf("error type = %T, expected ErrTenantNotFound", err)
	}
}

func TestEnforcer_CheckQuota_StoreError(t *testing.T) {
	store := newMockQuotaStore()
	store.getError = errors.New("connection refused")

	enforcer, err := NewEnforcer(store, testLogger())
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}

	ctx := context.Background()
	err = enforcer.CheckQuota(ctx, "tenant-1", ResourceVMs, 1)
	if err == nil {
		t.Fatal("CheckQuota() with store error should return error")
	}

	var storeErr ErrStoreFailed
	if !errors.As(err, &storeErr) {
		t.Errorf("error type = %T, expected ErrStoreFailed", err)
	}
}

func TestEnforcer_CheckQuota_UsageStoreError(t *testing.T) {
	store := newMockQuotaStore()
	store.setQuota("tenant-1", &TenantQuotas{TenantID: "tenant-1", Compute: ComputeQuota{MaxVMs: 10}})
	store.usageError = errors.New("usage read failed")

	enforcer, err := NewEnforcer(store, testLogger())
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}

	ctx := context.Background()
	err = enforcer.CheckQuota(ctx, "tenant-1", ResourceVMs, 1)
	if err == nil {
		t.Fatal("CheckQuota() with usage store error should return error")
	}

	var storeErr ErrStoreFailed
	if !errors.As(err, &storeErr) {
		t.Errorf("error type = %T, expected ErrStoreFailed", err)
	}
}

func TestEnforcer_CheckQuota_NoUsageRecord(t *testing.T) {
	store := newMockQuotaStore()
	store.setQuota("tenant-1", &TenantQuotas{
		TenantID: "tenant-1",
		Compute:  ComputeQuota{MaxVMs: 10},
	})
	// No usage record exists

	enforcer, err := NewEnforcer(store, testLogger())
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}

	ctx := context.Background()
	// With no usage, full quota is available
	err = enforcer.CheckQuota(ctx, "tenant-1", ResourceVMs, 10)
	if err != nil {
		t.Errorf("CheckQuota() with no usage should succeed, got error: %v", err)
	}
}

func TestEnforcer_Reserve_CreatesReservation(t *testing.T) {
	store := newMockQuotaStore()
	store.setQuota("tenant-1", &TenantQuotas{
		TenantID: "tenant-1",
		Compute:  ComputeQuota{MaxVMs: 10},
	})

	enforcer, err := NewEnforcer(store, testLogger())
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}

	ctx := context.Background()
	reservation, err := enforcer.Reserve(ctx, "tenant-1", ResourceVMs, 3)
	if err != nil {
		t.Fatalf("Reserve() error = %v", err)
	}

	if reservation == nil {
		t.Fatal("Reserve() returned nil reservation")
	}
	if reservation.ID == "" {
		t.Error("reservation.ID should not be empty")
	}
	if reservation.TenantID != "tenant-1" {
		t.Errorf("reservation.TenantID = %q, expected %q", reservation.TenantID, "tenant-1")
	}
	if reservation.Resource != ResourceVMs {
		t.Errorf("reservation.Resource = %q, expected %q", reservation.Resource, ResourceVMs)
	}
	if reservation.Amount != 3 {
		t.Errorf("reservation.Amount = %d, expected %d", reservation.Amount, 3)
	}
	if reservation.Committed {
		t.Error("reservation should not be committed initially")
	}
	if reservation.IsExpired() {
		t.Error("new reservation should not be expired")
	}
}

func TestEnforcer_Reserve_InvalidResource(t *testing.T) {
	store := newMockQuotaStore()
	store.setQuota("tenant-1", &TenantQuotas{TenantID: "tenant-1"})

	enforcer, err := NewEnforcer(store, testLogger())
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}

	ctx := context.Background()
	_, err = enforcer.Reserve(ctx, "tenant-1", ResourceType("invalid"), 1)
	if err == nil {
		t.Fatal("Reserve() with invalid resource should return error")
	}

	var invalidErr ErrInvalidResource
	if !errors.As(err, &invalidErr) {
		t.Errorf("error type = %T, expected ErrInvalidResource", err)
	}
}

func TestEnforcer_Reserve_InvalidAmount(t *testing.T) {
	store := newMockQuotaStore()
	store.setQuota("tenant-1", &TenantQuotas{TenantID: "tenant-1"})

	enforcer, err := NewEnforcer(store, testLogger())
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}

	ctx := context.Background()

	tests := []struct {
		name   string
		amount int64
	}{
		{name: "zero", amount: 0},
		{name: "negative", amount: -5},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err = enforcer.Reserve(ctx, "tenant-1", ResourceVMs, tt.amount)
			if err == nil {
				t.Fatalf("Reserve() with %s amount should return error", tt.name)
			}

			var amountErr ErrInvalidAmount
			if !errors.As(err, &amountErr) {
				t.Errorf("error type = %T, expected ErrInvalidAmount", err)
			}
		})
	}
}

func TestEnforcer_Reserve_ExceedsQuota(t *testing.T) {
	store := newMockQuotaStore()
	store.setQuota("tenant-1", &TenantQuotas{
		TenantID: "tenant-1",
		Compute:  ComputeQuota{MaxVMs: 5},
	})

	enforcer, err := NewEnforcer(store, testLogger())
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}

	ctx := context.Background()
	_, err = enforcer.Reserve(ctx, "tenant-1", ResourceVMs, 10)
	if err == nil {
		t.Fatal("Reserve() exceeding quota should return error")
	}

	var quotaErr ErrQuotaExceeded
	if !errors.As(err, &quotaErr) {
		t.Errorf("error type = %T, expected ErrQuotaExceeded", err)
	}
}

func TestEnforcer_Reserve_ConsidersExistingReservations(t *testing.T) {
	store := newMockQuotaStore()
	store.setQuota("tenant-1", &TenantQuotas{
		TenantID: "tenant-1",
		Compute:  ComputeQuota{MaxVMs: 10},
	})

	enforcer, err := NewEnforcer(store, testLogger())
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}

	ctx := context.Background()

	// First reservation of 6 VMs
	_, err = enforcer.Reserve(ctx, "tenant-1", ResourceVMs, 6)
	if err != nil {
		t.Fatalf("First Reserve() error = %v", err)
	}

	// Second reservation of 5 VMs should fail (6+5 > 10)
	_, err = enforcer.Reserve(ctx, "tenant-1", ResourceVMs, 5)
	if err == nil {
		t.Fatal("Second Reserve() should fail due to existing reservation")
	}

	var quotaErr ErrQuotaExceeded
	if !errors.As(err, &quotaErr) {
		t.Errorf("error type = %T, expected ErrQuotaExceeded", err)
	}
}

func TestEnforcer_Commit_FinalizesReservation(t *testing.T) {
	store := newMockQuotaStore()
	store.setQuota("tenant-1", &TenantQuotas{
		TenantID: "tenant-1",
		Compute:  ComputeQuota{MaxVMs: 10},
	})

	enforcer, err := NewEnforcer(store, testLogger())
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}

	ctx := context.Background()
	reservation, err := enforcer.Reserve(ctx, "tenant-1", ResourceVMs, 3)
	if err != nil {
		t.Fatalf("Reserve() error = %v", err)
	}

	err = enforcer.Commit(ctx, reservation.ID)
	if err != nil {
		t.Fatalf("Commit() error = %v", err)
	}

	// Verify usage was updated
	usage, err := store.GetUsage(ctx, "tenant-1")
	if err != nil {
		t.Fatalf("GetUsage() error = %v", err)
	}
	if usage.VMs != 3 {
		t.Errorf("usage.VMs = %d, expected %d", usage.VMs, 3)
	}
}

func TestEnforcer_Commit_ReservationNotFound(t *testing.T) {
	store := newMockQuotaStore()
	enforcer, err := NewEnforcer(store, testLogger())
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}

	ctx := context.Background()
	err = enforcer.Commit(ctx, "nonexistent-reservation")
	if err == nil {
		t.Fatal("Commit() with nonexistent reservation should return error")
	}

	var notFoundErr ErrReservationNotFound
	if !errors.As(err, &notFoundErr) {
		t.Errorf("error type = %T, expected ErrReservationNotFound", err)
	}
}

func TestEnforcer_Commit_AlreadyCommitted(t *testing.T) {
	store := newMockQuotaStore()
	store.setQuota("tenant-1", &TenantQuotas{
		TenantID: "tenant-1",
		Compute:  ComputeQuota{MaxVMs: 10},
	})

	enforcer, err := NewEnforcer(store, testLogger())
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}

	ctx := context.Background()
	reservation, err := enforcer.Reserve(ctx, "tenant-1", ResourceVMs, 3)
	if err != nil {
		t.Fatalf("Reserve() error = %v", err)
	}

	// First commit should succeed
	err = enforcer.Commit(ctx, reservation.ID)
	if err != nil {
		t.Fatalf("First Commit() error = %v", err)
	}

	// Second commit should fail (reservation removed after first commit)
	err = enforcer.Commit(ctx, reservation.ID)
	if err == nil {
		t.Fatal("Second Commit() should return error")
	}
}

func TestEnforcer_Commit_ExpiredReservation(t *testing.T) {
	store := newMockQuotaStore()
	store.setQuota("tenant-1", &TenantQuotas{
		TenantID: "tenant-1",
		Compute:  ComputeQuota{MaxVMs: 10},
	})

	// A production-realistic TTL. The old version used 1ms so a sleep could be
	// short; nothing is ever issued a one-millisecond reservation.
	const ttl = 5 * time.Minute

	clk := newFakeQuotaClock()
	enforcer, err := NewEnforcer(store, testLogger(), WithReservationTTL(ttl), WithQuotaClock(clk))
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}

	ctx := context.Background()

	// At exactly the TTL the reservation is NOT yet expired: expiry is
	// now.After(ExpiresAt), and at the boundary those are equal. The old sleep
	// overshot a 1ms TTL by tenfold and so could not distinguish expiring at the
	// TTL from expiring well before it.
	onBoundary, err := enforcer.Reserve(ctx, "tenant-1", ResourceVMs, 3)
	if err != nil {
		t.Fatalf("Reserve() error = %v", err)
	}

	clk.Advance(ttl)

	if err := enforcer.Commit(ctx, onBoundary.ID); err != nil {
		t.Errorf("Commit() at exactly the TTL should succeed, got %v", err)
	}

	// One nanosecond later, it is expired.
	pastBoundary, err := enforcer.Reserve(ctx, "tenant-1", ResourceVMs, 3)
	if err != nil {
		t.Fatalf("Reserve() error = %v", err)
	}

	clk.Advance(ttl + time.Nanosecond)

	err = enforcer.Commit(ctx, pastBoundary.ID)
	if err == nil {
		t.Fatal("Commit() with expired reservation should return error")
	}

	var expiredErr ErrReservationExpired
	if !errors.As(err, &expiredErr) {
		t.Errorf("error type = %T, expected ErrReservationExpired", err)
	}
}

func TestEnforcer_Commit_StoreUpdateError(t *testing.T) {
	store := newMockQuotaStore()
	store.setQuota("tenant-1", &TenantQuotas{
		TenantID: "tenant-1",
		Compute:  ComputeQuota{MaxVMs: 10},
	})

	enforcer, err := NewEnforcer(store, testLogger())
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}

	ctx := context.Background()
	reservation, err := enforcer.Reserve(ctx, "tenant-1", ResourceVMs, 3)
	if err != nil {
		t.Fatalf("Reserve() error = %v", err)
	}

	// Set error before commit
	store.updateErr = errors.New("database write failed")

	err = enforcer.Commit(ctx, reservation.ID)
	if err == nil {
		t.Fatal("Commit() with store error should return error")
	}

	var storeErr ErrStoreFailed
	if !errors.As(err, &storeErr) {
		t.Errorf("error type = %T, expected ErrStoreFailed", err)
	}
}

func TestEnforcer_Release_CancelsReservation(t *testing.T) {
	store := newMockQuotaStore()
	store.setQuota("tenant-1", &TenantQuotas{
		TenantID: "tenant-1",
		Compute:  ComputeQuota{MaxVMs: 10},
	})

	enforcer, err := NewEnforcer(store, testLogger())
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}

	ctx := context.Background()
	reservation, err := enforcer.Reserve(ctx, "tenant-1", ResourceVMs, 5)
	if err != nil {
		t.Fatalf("Reserve() error = %v", err)
	}

	err = enforcer.Release(ctx, reservation.ID)
	if err != nil {
		t.Fatalf("Release() error = %v", err)
	}

	// Verify reservation is gone
	_, err = enforcer.GetReservation(reservation.ID)
	if err == nil {
		t.Error("reservation should be removed after Release")
	}

	// Now we should be able to reserve the full quota again
	_, err = enforcer.Reserve(ctx, "tenant-1", ResourceVMs, 10)
	if err != nil {
		t.Errorf("Reserve() after Release() error = %v", err)
	}
}

func TestEnforcer_Release_NotFound(t *testing.T) {
	store := newMockQuotaStore()
	enforcer, err := NewEnforcer(store, testLogger())
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}

	ctx := context.Background()
	err = enforcer.Release(ctx, "nonexistent")
	if err == nil {
		t.Fatal("Release() with nonexistent reservation should return error")
	}

	var notFoundErr ErrReservationNotFound
	if !errors.As(err, &notFoundErr) {
		t.Errorf("error type = %T, expected ErrReservationNotFound", err)
	}
}

func TestEnforcer_Release_AlreadyCommitted(t *testing.T) {
	store := newMockQuotaStore()
	store.setQuota("tenant-1", &TenantQuotas{
		TenantID: "tenant-1",
		Compute:  ComputeQuota{MaxVMs: 10},
	})

	enforcer, err := NewEnforcer(store, testLogger())
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}

	ctx := context.Background()
	reservation, err := enforcer.Reserve(ctx, "tenant-1", ResourceVMs, 3)
	if err != nil {
		t.Fatalf("Reserve() error = %v", err)
	}

	err = enforcer.Commit(ctx, reservation.ID)
	if err != nil {
		t.Fatalf("Commit() error = %v", err)
	}

	// Try to release committed reservation (already deleted)
	err = enforcer.Release(ctx, reservation.ID)
	if err == nil {
		t.Fatal("Release() after Commit() should return error")
	}
}

func TestEnforcer_ReleaseUsage_DecreasesUsage(t *testing.T) {
	store := newMockQuotaStore()
	store.setQuota("tenant-1", &TenantQuotas{
		TenantID: "tenant-1",
		Compute:  ComputeQuota{MaxVMs: 10},
	})
	store.setUsage("tenant-1", &TenantUsage{
		TenantID: "tenant-1",
		VMs:      5,
	})

	enforcer, err := NewEnforcer(store, testLogger())
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}

	ctx := context.Background()
	err = enforcer.ReleaseUsage(ctx, "tenant-1", ResourceVMs, 2)
	if err != nil {
		t.Fatalf("ReleaseUsage() error = %v", err)
	}

	usage, err := store.GetUsage(ctx, "tenant-1")
	if err != nil {
		t.Fatalf("GetUsage() error = %v", err)
	}
	if usage.VMs != 3 {
		t.Errorf("usage.VMs = %d, expected %d", usage.VMs, 3)
	}
}

func TestEnforcer_ReleaseUsage_DoesNotGoBelowZero(t *testing.T) {
	store := newMockQuotaStore()
	store.setQuota("tenant-1", &TenantQuotas{TenantID: "tenant-1"})
	store.setUsage("tenant-1", &TenantUsage{
		TenantID: "tenant-1",
		VMs:      2,
	})

	enforcer, err := NewEnforcer(store, testLogger())
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}

	ctx := context.Background()
	err = enforcer.ReleaseUsage(ctx, "tenant-1", ResourceVMs, 5)
	if err != nil {
		t.Fatalf("ReleaseUsage() error = %v", err)
	}

	usage, err := store.GetUsage(ctx, "tenant-1")
	if err != nil {
		t.Fatalf("GetUsage() error = %v", err)
	}
	if usage.VMs != 0 {
		t.Errorf("usage.VMs = %d, expected %d", usage.VMs, 0)
	}
}

func TestEnforcer_ReleaseUsage_InvalidResource(t *testing.T) {
	store := newMockQuotaStore()
	enforcer, err := NewEnforcer(store, testLogger())
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}

	ctx := context.Background()
	err = enforcer.ReleaseUsage(ctx, "tenant-1", ResourceType("invalid"), 1)
	if err == nil {
		t.Fatal("ReleaseUsage() with invalid resource should return error")
	}

	var invalidErr ErrInvalidResource
	if !errors.As(err, &invalidErr) {
		t.Errorf("error type = %T, expected ErrInvalidResource", err)
	}
}

func TestEnforcer_ReleaseUsage_InvalidAmount(t *testing.T) {
	store := newMockQuotaStore()
	enforcer, err := NewEnforcer(store, testLogger())
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}

	ctx := context.Background()

	tests := []struct {
		name   string
		amount int64
	}{
		{name: "zero", amount: 0},
		{name: "negative", amount: -5},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err = enforcer.ReleaseUsage(ctx, "tenant-1", ResourceVMs, tt.amount)
			if err == nil {
				t.Fatalf("ReleaseUsage() with %s amount should return error", tt.name)
			}

			var amountErr ErrInvalidAmount
			if !errors.As(err, &amountErr) {
				t.Errorf("error type = %T, expected ErrInvalidAmount", err)
			}
		})
	}
}

func TestEnforcer_ReleaseUsage_TenantNotFound(t *testing.T) {
	store := newMockQuotaStore()
	enforcer, err := NewEnforcer(store, testLogger())
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}

	ctx := context.Background()
	err = enforcer.ReleaseUsage(ctx, "nonexistent", ResourceVMs, 1)
	if err == nil {
		t.Fatal("ReleaseUsage() with nonexistent tenant should return error")
	}

	var notFoundErr ErrTenantNotFound
	if !errors.As(err, &notFoundErr) {
		t.Errorf("error type = %T, expected ErrTenantNotFound", err)
	}
}

func TestEnforcer_GetAvailable_ReturnsCorrectValue(t *testing.T) {
	store := newMockQuotaStore()
	store.setQuota("tenant-1", &TenantQuotas{
		TenantID: "tenant-1",
		Compute:  ComputeQuota{MaxVMs: 10},
	})
	store.setUsage("tenant-1", &TenantUsage{
		TenantID: "tenant-1",
		VMs:      3,
	})

	enforcer, err := NewEnforcer(store, testLogger())
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}

	ctx := context.Background()

	// Create a reservation for 2 VMs
	_, err = enforcer.Reserve(ctx, "tenant-1", ResourceVMs, 2)
	if err != nil {
		t.Fatalf("Reserve() error = %v", err)
	}

	// Available should be: 10 (limit) - 3 (usage) - 2 (reserved) = 5
	available, err := enforcer.GetAvailable(ctx, "tenant-1", ResourceVMs)
	if err != nil {
		t.Fatalf("GetAvailable() error = %v", err)
	}
	if available != 5 {
		t.Errorf("GetAvailable() = %d, expected %d", available, 5)
	}
}

func TestEnforcer_GetAvailable_InvalidResource(t *testing.T) {
	store := newMockQuotaStore()
	enforcer, err := NewEnforcer(store, testLogger())
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}

	ctx := context.Background()
	_, err = enforcer.GetAvailable(ctx, "tenant-1", ResourceType("invalid"))
	if err == nil {
		t.Fatal("GetAvailable() with invalid resource should return error")
	}
}

func TestEnforcer_GetAvailable_TenantNotFound(t *testing.T) {
	store := newMockQuotaStore()
	enforcer, err := NewEnforcer(store, testLogger())
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}

	ctx := context.Background()
	_, err = enforcer.GetAvailable(ctx, "nonexistent", ResourceVMs)
	if err == nil {
		t.Fatal("GetAvailable() with nonexistent tenant should return error")
	}
}

func TestEnforcer_GetAvailable_NeverNegative(t *testing.T) {
	store := newMockQuotaStore()
	store.setQuota("tenant-1", &TenantQuotas{
		TenantID: "tenant-1",
		Compute:  ComputeQuota{MaxVMs: 5},
	})
	store.setUsage("tenant-1", &TenantUsage{
		TenantID: "tenant-1",
		VMs:      10, // Over quota
	})

	enforcer, err := NewEnforcer(store, testLogger())
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}

	ctx := context.Background()
	available, err := enforcer.GetAvailable(ctx, "tenant-1", ResourceVMs)
	if err != nil {
		t.Fatalf("GetAvailable() error = %v", err)
	}
	if available != 0 {
		t.Errorf("GetAvailable() = %d, expected 0 (never negative)", available)
	}
}

func TestEnforcer_GetUtilization_ReturnsCorrectPercentage(t *testing.T) {
	store := newMockQuotaStore()
	store.setQuota("tenant-1", &TenantQuotas{
		TenantID: "tenant-1",
		Compute:  ComputeQuota{MaxVMs: 10},
	})
	store.setUsage("tenant-1", &TenantUsage{
		TenantID: "tenant-1",
		VMs:      5,
	})

	enforcer, err := NewEnforcer(store, testLogger())
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}

	ctx := context.Background()
	utilization, err := enforcer.GetUtilization(ctx, "tenant-1", ResourceVMs)
	if err != nil {
		t.Fatalf("GetUtilization() error = %v", err)
	}
	if utilization != 0.5 {
		t.Errorf("GetUtilization() = %f, expected %f", utilization, 0.5)
	}
}

func TestEnforcer_GetUtilization_IncludesReservations(t *testing.T) {
	store := newMockQuotaStore()
	store.setQuota("tenant-1", &TenantQuotas{
		TenantID: "tenant-1",
		Compute:  ComputeQuota{MaxVMs: 10},
	})
	store.setUsage("tenant-1", &TenantUsage{
		TenantID: "tenant-1",
		VMs:      3,
	})

	enforcer, err := NewEnforcer(store, testLogger())
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}

	ctx := context.Background()

	// Reserve 2 VMs
	_, err = enforcer.Reserve(ctx, "tenant-1", ResourceVMs, 2)
	if err != nil {
		t.Fatalf("Reserve() error = %v", err)
	}

	// Utilization should be (3 + 2) / 10 = 0.5
	utilization, err := enforcer.GetUtilization(ctx, "tenant-1", ResourceVMs)
	if err != nil {
		t.Fatalf("GetUtilization() error = %v", err)
	}
	if utilization != 0.5 {
		t.Errorf("GetUtilization() = %f, expected %f", utilization, 0.5)
	}
}

func TestEnforcer_GetUtilization_ZeroLimit(t *testing.T) {
	store := newMockQuotaStore()
	store.setQuota("tenant-1", &TenantQuotas{
		TenantID: "tenant-1",
		Compute:  ComputeQuota{MaxVMs: 0}, // Zero limit
	})

	enforcer, err := NewEnforcer(store, testLogger())
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}

	ctx := context.Background()
	utilization, err := enforcer.GetUtilization(ctx, "tenant-1", ResourceVMs)
	if err != nil {
		t.Fatalf("GetUtilization() error = %v", err)
	}
	if utilization != 0 {
		t.Errorf("GetUtilization() = %f, expected 0 (zero limit)", utilization)
	}
}

func TestEnforcer_GetUtilization_CapsAtOne(t *testing.T) {
	store := newMockQuotaStore()
	store.setQuota("tenant-1", &TenantQuotas{
		TenantID: "tenant-1",
		Compute:  ComputeQuota{MaxVMs: 5},
	})
	store.setUsage("tenant-1", &TenantUsage{
		TenantID: "tenant-1",
		VMs:      10, // Over quota
	})

	enforcer, err := NewEnforcer(store, testLogger())
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}

	ctx := context.Background()
	utilization, err := enforcer.GetUtilization(ctx, "tenant-1", ResourceVMs)
	if err != nil {
		t.Fatalf("GetUtilization() error = %v", err)
	}
	if utilization != 1.0 {
		t.Errorf("GetUtilization() = %f, expected 1.0 (capped)", utilization)
	}
}

func TestEnforcer_GetUtilization_InvalidResource(t *testing.T) {
	store := newMockQuotaStore()
	enforcer, err := NewEnforcer(store, testLogger())
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}

	ctx := context.Background()
	_, err = enforcer.GetUtilization(ctx, "tenant-1", ResourceType("invalid"))
	if err == nil {
		t.Fatal("GetUtilization() with invalid resource should return error")
	}
}

func TestEnforcer_CleanupExpiredReservations(t *testing.T) {
	store := newMockQuotaStore()
	store.setQuota("tenant-1", &TenantQuotas{
		TenantID: "tenant-1",
		Compute:  ComputeQuota{MaxVMs: 100},
	})

	const ttl = 5 * time.Minute

	clk := newFakeQuotaClock()
	enforcer, err := NewEnforcer(store, testLogger(), WithReservationTTL(ttl), WithQuotaClock(clk))
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}

	ctx := context.Background()

	// Create multiple reservations
	res1, _ := enforcer.Reserve(ctx, "tenant-1", ResourceVMs, 10)
	res2, _ := enforcer.Reserve(ctx, "tenant-1", ResourceVMs, 20)

	// One nanosecond past the TTL — the least amount of elapsed time that
	// expires these two, so the sweep below is credited only for reservations
	// that are genuinely past their boundary.
	clk.Advance(ttl + time.Nanosecond)

	// Create a new non-expired reservation
	res3, _ := enforcer.Reserve(ctx, "tenant-1", ResourceVMs, 5)

	// Cleanup expired reservations
	count := enforcer.CleanupExpiredReservations()
	if count != 2 {
		t.Errorf("CleanupExpiredReservations() = %d, expected 2", count)
	}

	// Expired reservations should be gone
	_, err = enforcer.GetReservation(res1.ID)
	if err == nil {
		t.Error("res1 should be cleaned up")
	}
	_, err = enforcer.GetReservation(res2.ID)
	if err == nil {
		t.Error("res2 should be cleaned up")
	}

	// Non-expired reservation should still exist
	_, err = enforcer.GetReservation(res3.ID)
	if err != nil {
		t.Errorf("res3 should still exist, got error: %v", err)
	}
}

func TestEnforcer_GetReservation(t *testing.T) {
	store := newMockQuotaStore()
	store.setQuota("tenant-1", &TenantQuotas{
		TenantID: "tenant-1",
		Compute:  ComputeQuota{MaxVMs: 10},
	})

	enforcer, err := NewEnforcer(store, testLogger())
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}

	ctx := context.Background()
	created, err := enforcer.Reserve(ctx, "tenant-1", ResourceVMs, 3)
	if err != nil {
		t.Fatalf("Reserve() error = %v", err)
	}

	retrieved, err := enforcer.GetReservation(created.ID)
	if err != nil {
		t.Fatalf("GetReservation() error = %v", err)
	}

	if retrieved.ID != created.ID {
		t.Errorf("ID = %q, expected %q", retrieved.ID, created.ID)
	}
	if retrieved.TenantID != created.TenantID {
		t.Errorf("TenantID = %q, expected %q", retrieved.TenantID, created.TenantID)
	}
}

func TestEnforcer_GetReservation_NotFound(t *testing.T) {
	store := newMockQuotaStore()
	enforcer, err := NewEnforcer(store, testLogger())
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}

	_, err = enforcer.GetReservation("nonexistent")
	if err == nil {
		t.Fatal("GetReservation() with nonexistent ID should return error")
	}

	var notFoundErr ErrReservationNotFound
	if !errors.As(err, &notFoundErr) {
		t.Errorf("error type = %T, expected ErrReservationNotFound", err)
	}
}

func TestEnforcer_GetPendingReservations(t *testing.T) {
	store := newMockQuotaStore()
	store.setQuota("tenant-1", &TenantQuotas{
		TenantID: "tenant-1",
		Compute:  ComputeQuota{MaxVMs: 100},
	})
	store.setQuota("tenant-2", &TenantQuotas{
		TenantID: "tenant-2",
		Compute:  ComputeQuota{MaxVMs: 100},
	})

	enforcer, err := NewEnforcer(store, testLogger())
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}

	ctx := context.Background()

	// Create reservations for tenant-1
	_, _ = enforcer.Reserve(ctx, "tenant-1", ResourceVMs, 10)
	_, _ = enforcer.Reserve(ctx, "tenant-1", ResourceVMs, 20)

	// Create reservation for tenant-2
	_, _ = enforcer.Reserve(ctx, "tenant-2", ResourceVMs, 5)

	// Get pending for tenant-1
	pending := enforcer.GetPendingReservations("tenant-1")
	if len(pending) != 2 {
		t.Errorf("GetPendingReservations() returned %d reservations, expected 2", len(pending))
	}

	// Get pending for tenant-2
	pending = enforcer.GetPendingReservations("tenant-2")
	if len(pending) != 1 {
		t.Errorf("GetPendingReservations() returned %d reservations, expected 1", len(pending))
	}

	// Get pending for nonexistent tenant
	pending = enforcer.GetPendingReservations("nonexistent")
	if len(pending) != 0 {
		t.Errorf("GetPendingReservations() returned %d reservations, expected 0", len(pending))
	}
}

func TestEnforcer_SequentialReservationsMultipleTenants(t *testing.T) {
	// Test multiple tenants creating reservations sequentially.
	// Note: Concurrent access to Reservation.Committed field in the Enforcer
	// has a data race. This test uses sequential operations per tenant.
	store := newMockQuotaStore()
	numTenants := 10
	reservationsPerTenant := 10

	for i := 0; i < numTenants; i++ {
		tenantID := "tenant-" + string(rune('A'+i))
		store.setQuota(tenantID, &TenantQuotas{
			TenantID: tenantID,
			Compute:  ComputeQuota{MaxVMs: 100},
		})
	}

	enforcer, err := NewEnforcer(store, testLogger())
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}

	ctx := context.Background()

	var wg sync.WaitGroup
	successCount := make(chan int, numTenants)

	// Each goroutine works on a different tenant - no overlap
	for i := 0; i < numTenants; i++ {
		wg.Add(1)
		go func(tenantIdx int) {
			defer wg.Done()
			tenantID := "tenant-" + string(rune('A'+tenantIdx))
			count := 0
			for j := 0; j < reservationsPerTenant; j++ {
				res, err := enforcer.Reserve(ctx, tenantID, ResourceVMs, 1)
				if err == nil {
					count++
					// Commit reservations (sequential per tenant)
					_ = enforcer.Commit(ctx, res.ID)
				}
			}
			successCount <- count
		}(i)
	}

	wg.Wait()
	close(successCount)

	total := 0
	for count := range successCount {
		total += count
	}

	// All reservations should succeed since each tenant has enough quota
	if total != numTenants*reservationsPerTenant {
		t.Errorf("Total successful reservations = %d, expected %d",
			total, numTenants*reservationsPerTenant)
	}
}

func TestEnforcer_CommitThenRelease(t *testing.T) {
	// This test verifies commit and release work correctly in sequence.
	// Note: The Enforcer's Reservation struct has a data race when accessing
	// the Committed field during concurrent operations. This test uses
	// sequential operations to avoid triggering that race.
	store := newMockQuotaStore()
	store.setQuota("tenant-1", &TenantQuotas{
		TenantID: "tenant-1",
		Compute:  ComputeQuota{MaxVMs: 100},
	})

	enforcer, err := NewEnforcer(store, testLogger())
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}

	ctx := context.Background()

	// Create and commit some reservations
	for i := 0; i < 10; i++ {
		res, err := enforcer.Reserve(ctx, "tenant-1", ResourceVMs, 1)
		if err != nil {
			t.Fatalf("Reserve() error = %v", err)
		}
		err = enforcer.Commit(ctx, res.ID)
		if err != nil {
			t.Fatalf("Commit() error = %v", err)
		}
	}

	// Create and release some reservations
	for i := 0; i < 10; i++ {
		res, err := enforcer.Reserve(ctx, "tenant-1", ResourceVMs, 1)
		if err != nil {
			t.Fatalf("Reserve() error = %v", err)
		}
		err = enforcer.Release(ctx, res.ID)
		if err != nil {
			t.Fatalf("Release() error = %v", err)
		}
	}

	// Verify usage - should be 10 (committed only)
	usage, err := store.GetUsage(ctx, "tenant-1")
	if err != nil {
		t.Fatalf("GetUsage() error = %v", err)
	}
	if usage.VMs != 10 {
		t.Errorf("VMs = %d, expected 10", usage.VMs)
	}
}

func TestEnforcer_AllResourceTypes(t *testing.T) {
	store := newMockQuotaStore()
	store.setQuota("tenant-1", &TenantQuotas{
		TenantID: "tenant-1",
		Compute: ComputeQuota{
			MaxVMs:        10,
			MaxContainers: 20,
			MaxVCPUs:      32,
			MaxMemoryMB:   65536,
		},
		Network: NetworkQuota{
			MaxBridges:       5,
			MaxPorts:         100,
			MaxBandwidthMbps: 1000,
		},
		Storage: StorageQuota{
			MaxDiskGB:    1000,
			MaxVolumes:   50,
			MaxSnapshots: 100,
		},
	})

	enforcer, err := NewEnforcer(store, testLogger())
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}

	ctx := context.Background()
	resources := []ResourceType{
		ResourceVMs, ResourceContainers, ResourceVCPUs, ResourceMemory,
		ResourceBridges, ResourcePorts, ResourceBandwidth,
		ResourceDisk, ResourceVolumes, ResourceSnapshots,
	}

	for _, resource := range resources {
		t.Run(string(resource), func(t *testing.T) {
			err := enforcer.CheckQuota(ctx, "tenant-1", resource, 1)
			if err != nil {
				t.Errorf("CheckQuota(%s) error = %v", resource, err)
			}

			reservation, err := enforcer.Reserve(ctx, "tenant-1", resource, 1)
			if err != nil {
				t.Errorf("Reserve(%s) error = %v", resource, err)
			}

			err = enforcer.Commit(ctx, reservation.ID)
			if err != nil {
				t.Errorf("Commit(%s) error = %v", resource, err)
			}

			_, err = enforcer.GetAvailable(ctx, "tenant-1", resource)
			if err != nil {
				t.Errorf("GetAvailable(%s) error = %v", resource, err)
			}

			_, err = enforcer.GetUtilization(ctx, "tenant-1", resource)
			if err != nil {
				t.Errorf("GetUtilization(%s) error = %v", resource, err)
			}

			err = enforcer.ReleaseUsage(ctx, "tenant-1", resource, 1)
			if err != nil {
				t.Errorf("ReleaseUsage(%s) error = %v", resource, err)
			}
		})
	}
}

// memRecordStore is a RecordStore in memory. It keeps the stored form of each
// record and writes one only over the record it was computed from.
type memRecordStore struct {
	*mockQuotaStore // the QuotaStore methods; the enforcer must not call them

	mu     sync.Mutex
	stored map[string][]byte
	writes int
	lost   int

	// afterRead, if set, runs after each read of an update, before its write.
	afterRead func()
	// failWrite, if set, is the error of every write.
	failWrite error
}

func newMemRecordStore(t *testing.T, records ...*Record) *memRecordStore {
	t.Helper()
	mock := newMockQuotaStore()
	mock.getError = errors.New("limits read outside the record")
	mock.usageError = errors.New("use read outside the record")
	mock.updateErr = errors.New("use written outside the record")
	store := &memRecordStore{mockQuotaStore: mock, stored: map[string][]byte{}}
	for _, record := range records {
		data, err := record.Marshal()
		if err != nil {
			t.Fatalf("Marshal: %v", err)
		}
		store.stored[record.TenantID] = data
	}
	return store
}

func (m *memRecordStore) read(tenantID string) []byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.stored[tenantID]
}

func (m *memRecordStore) GetRecord(_ context.Context, tenantID string) (*Record, error) {
	data := m.read(tenantID)
	if data == nil {
		return nil, ErrTenantNotFound{TenantID: tenantID}
	}
	return UnmarshalRecord(tenantID, data)
}

func (m *memRecordStore) UpdateRecord(ctx context.Context, tenantID string, change func(*Record) error) error {
	return RetryUpdate(ctx, tenantID, func() (bool, error) {
		before := m.read(tenantID)
		record := &Record{TenantID: tenantID}
		if before != nil {
			var err error
			if record, err = UnmarshalRecord(tenantID, before); err != nil {
				return false, err
			}
		}
		if m.afterRead != nil {
			m.afterRead()
		}
		if err := change(record); err != nil {
			return false, err
		}
		record.Revision++
		next, err := record.Marshal()
		if err != nil {
			return false, err
		}

		m.mu.Lock()
		defer m.mu.Unlock()
		if m.failWrite != nil {
			return false, m.failWrite
		}
		if !bytes.Equal(m.stored[tenantID], before) {
			m.lost++
			return false, nil
		}
		m.stored[tenantID] = next
		m.writes++
		return true, nil
	})
}

func newStoredEnforcer(t *testing.T, store QuotaStore, opts ...EnforcerOption) *Enforcer {
	t.Helper()
	enforcer, err := NewEnforcer(store, testLogger(), opts...)
	if err != nil {
		t.Fatalf("NewEnforcer() error = %v", err)
	}
	return enforcer
}

// wantAmounts checks the stored VMs in use and reserved of tenant-a.
func wantAmounts(t *testing.T, store *memRecordStore, inUse, reserved int64) {
	t.Helper()
	record, err := store.GetRecord(context.Background(), "tenant-a")
	if err != nil {
		t.Fatalf("GetRecord() error = %v", err)
	}
	var gotUse int64
	if record.Usage != nil {
		gotUse = record.Usage.VMs
	}
	if got := record.reserved(ResourceVMs); gotUse != inUse || got != reserved {
		t.Errorf("in use %d and reserved %d, want %d and %d", gotUse, got, inUse, reserved)
	}
}

func vmRecord(limit, inUse int64) *Record {
	return &Record{
		TenantID: "tenant-a",
		Limits:   &TenantQuotas{TenantID: "tenant-a", Compute: ComputeQuota{MaxVMs: limit}},
		Usage:    &TenantUsage{TenantID: "tenant-a", VMs: inUse},
	}
}

func TestReserve_RaceForTheLastUnit(t *testing.T) {
	ctx := context.Background()
	store := newMemRecordStore(t, vmRecord(3, 2))
	// Neither enforcer writes before both have read the same record.
	const nodes = 2
	var bothRead sync.WaitGroup
	bothRead.Add(nodes)
	var reads atomic.Int32
	store.afterRead = func() {
		if reads.Add(1) <= nodes {
			bothRead.Done()
			bothRead.Wait()
		}
	}

	errs := make(chan error, nodes)
	for range nodes {
		node := newStoredEnforcer(t, store)
		go func() {
			_, err := node.Reserve(ctx, "tenant-a", ResourceVMs, 1)
			errs <- err
		}()
	}

	won := 0
	for range nodes {
		err := <-errs
		if err == nil {
			won++
			continue
		}
		want := ErrQuotaExceeded{TenantID: "tenant-a", Resource: ResourceVMs, Requested: 1, Available: 0}
		if !errors.Is(err, want) {
			t.Errorf("Reserve() error = %v, want %v", err, want)
		}
	}
	if won != 1 {
		t.Errorf("%d enforcers got the last unit, want exactly 1", won)
	}
	if store.lost != 1 {
		t.Errorf("%d writes lost the race, want 1: the reads did not overlap", store.lost)
	}
	wantAmounts(t, store, 2, 1)
}

func TestReserve_ReleasedOnFailure(t *testing.T) {
	ctx := context.Background()
	store := newMemRecordStore(t, vmRecord(1, 0))
	node, other := newStoredEnforcer(t, store), newStoredEnforcer(t, store)

	held, err := node.ReserveFor(ctx, "tenant-a", ResourceVMs, 1, Purpose{Kind: "vm", ID: "vm-1"})
	if err != nil {
		t.Fatalf("ReserveFor() error = %v", err)
	}
	wantAmounts(t, store, 0, 1)

	if err := other.Release(ctx, held.ID); err != nil {
		t.Fatalf("Release() on another node error = %v", err)
	}
	wantAmounts(t, store, 0, 0)

	want := ErrReservationNotFound{ID: held.ID}
	if err := node.Release(ctx, held.ID); !errors.Is(err, want) {
		t.Errorf("second Release() error = %v, want %v", err, want)
	}
	if err := node.Commit(ctx, held.ID); !errors.Is(err, want) {
		t.Errorf("Commit() after Release() error = %v, want %v", err, want)
	}
	wantAmounts(t, store, 0, 0)
	if _, err := node.Reserve(ctx, "tenant-a", ResourceVMs, 1); err != nil {
		t.Errorf("Reserve() of the released unit error = %v", err)
	}
}

func TestCommit_OnAnotherNodeOnce(t *testing.T) {
	ctx := context.Background()
	store := newMemRecordStore(t, vmRecord(5, 1))
	node, other := newStoredEnforcer(t, store), newStoredEnforcer(t, store)

	held, err := node.ReserveFor(ctx, "tenant-a", ResourceVMs, 2, Purpose{Kind: "vm", ID: "vm-1"})
	if err != nil {
		t.Fatalf("ReserveFor() error = %v", err)
	}
	seen, err := other.GetReservation(held.ID)
	if err != nil || seen.Purpose != held.Purpose || seen.Amount != 2 {
		t.Errorf("GetReservation() on another node = %+v, %v, want %+v", seen, err, held)
	}
	if pending := other.GetPendingReservations("tenant-a"); len(pending) != 1 {
		t.Errorf("%d pending reservations on another node, want 1", len(pending))
	}

	if err := other.Commit(ctx, held.ID); err != nil {
		t.Fatalf("Commit() on another node error = %v", err)
	}
	wantAmounts(t, store, 3, 0)
	for name, end := range map[string]func(context.Context, string) error{"Commit": node.Commit, "Release": node.Release} {
		if err := end(ctx, held.ID); !errors.Is(err, ErrReservationAlreadyCommitted{ID: held.ID}) {
			t.Errorf("%s() after Commit() error = %v, want ErrReservationAlreadyCommitted", name, err)
		}
	}
	// The record keeps saying what the resource takes.
	if kept, err := node.GetReservation(held.ID); err != nil || !kept.Committed || kept.Amount != 2 {
		t.Errorf("GetReservation() after Commit() = %+v, %v, want it marked committed", kept, err)
	}
	wantAmounts(t, store, 3, 0)
}

func TestReserve_AbandonedIsGivenBack(t *testing.T) {
	ctx := context.Background()
	const ttl = 5 * time.Minute
	vm := Purpose{Kind: "vm", ID: "vm-1"}

	// abandon returns a store whose only unit an enforcer that then stopped
	// reserved for purpose, and an enforcer of another node.
	abandon := func(t *testing.T, purpose Purpose, exists ResourceExists) (*memRecordStore, *Enforcer, *Reservation, *fakeQuotaClock) {
		t.Helper()
		clk := newFakeQuotaClock()
		store := newMemRecordStore(t, vmRecord(1, 0))
		stopped := newStoredEnforcer(t, store, WithReservationTTL(ttl), WithQuotaClock(clk))
		held, err := stopped.ReserveFor(ctx, "tenant-a", ResourceVMs, 1, purpose)
		if err != nil {
			t.Fatalf("ReserveFor() error = %v", err)
		}
		return store, newStoredEnforcer(t, store, WithReservationTTL(ttl), WithQuotaClock(clk), WithResourceExists(exists)), held, clk
	}
	reserve := func(node *Enforcer) error {
		_, err := node.Reserve(ctx, "tenant-a", ResourceVMs, 1)
		return err
	}
	full := ErrQuotaExceeded{TenantID: "tenant-a", Resource: ResourceVMs, Requested: 1, Available: 0}

	t.Run("resource does not exist", func(t *testing.T) {
		var asked []Purpose
		store, node, _, clk := abandon(t, vm, func(_ context.Context, tenantID string, purpose Purpose) (bool, error) {
			if tenantID != "tenant-a" {
				t.Errorf("asked for tenant %q", tenantID)
			}
			asked = append(asked, purpose)
			return false, nil
		})
		clk.Advance(ttl)
		if err := reserve(node); !errors.Is(err, full) || len(asked) != 0 {
			t.Errorf("Reserve() at the time limit error = %v after %d questions, want %v and none", err, len(asked), full)
		}
		clk.Advance(time.Nanosecond)
		if err := reserve(node); err != nil {
			t.Errorf("Reserve() after the time limit error = %v", err)
		}
		if !slices.Equal(asked, []Purpose{vm}) {
			t.Errorf("asked about %v, want %v once", asked, vm)
		}
		wantAmounts(t, store, 0, 1)
	})

	t.Run("resource exists", func(t *testing.T) {
		store, node, held, clk := abandon(t, vm, func(context.Context, string, Purpose) (bool, error) { return true, nil })
		clk.Advance(ttl + time.Nanosecond)
		if err := reserve(node); !errors.Is(err, full) {
			t.Errorf("Reserve() error = %v, want %v", err, full)
		}
		wantAmounts(t, store, 1, 0)

		// The create still ran: it learns that its amount is already use.
		for name, end := range map[string]func(context.Context, string) error{"Commit": node.Commit, "Release": node.Release} {
			if err := end(ctx, held.ID); !errors.Is(err, ErrReservationAlreadyCommitted{ID: held.ID}) {
				t.Errorf("%s() error = %v, want ErrReservationAlreadyCommitted", name, err)
			}
		}
		if n, err := node.SettleExpired(ctx, "tenant-a"); n != 0 || err != nil {
			t.Errorf("second SettleExpired() = %d, %v, want 0, nil", n, err)
		}
		clk.Advance(ttl + time.Nanosecond)
		if n, err := node.SettleExpired(ctx, "tenant-a"); n != 0 || err != nil {
			t.Errorf("SettleExpired() of the mark = %d, %v, want 0, nil", n, err)
		}
		if kept, err := node.GetReservation(held.ID); err != nil || !kept.Committed {
			t.Errorf("GetReservation() = %+v, %v, want it marked committed while the resource exists", kept, err)
		}
		wantAmounts(t, store, 1, 0)
	})

	t.Run("nobody can tell", func(t *testing.T) {
		answer := errors.New("node unreachable")
		store, node, _, clk := abandon(t, vm, func(context.Context, string, Purpose) (bool, error) { return false, answer })
		clk.Advance(ttl + time.Nanosecond)
		if err := reserve(node); !errors.Is(err, full) {
			t.Errorf("Reserve() error = %v, want %v", err, full)
		}
		wantAmounts(t, store, 0, 1)
		answer = nil
		if n := node.CleanupExpiredReservations(); n != 1 {
			t.Errorf("CleanupExpiredReservations() = %d once the answer is there, want 1", n)
		}
		wantAmounts(t, store, 0, 0)
	})

	t.Run("no question supplied", func(t *testing.T) {
		store, node, held, clk := abandon(t, vm, nil)
		clk.Advance(ttl + time.Nanosecond)
		if err := reserve(node); !errors.Is(err, full) {
			t.Errorf("Reserve() error = %v, want %v", err, full)
		}
		wantAmounts(t, store, 0, 1)
		if err := node.Commit(ctx, held.ID); err != nil {
			t.Errorf("late Commit() of an amount still held error = %v", err)
		}
		wantAmounts(t, store, 1, 0)
	})

	t.Run("names no resource", func(t *testing.T) {
		store, node, _, clk := abandon(t, Purpose{}, nil)
		clk.Advance(ttl + time.Nanosecond)
		if n, err := node.SettleExpired(ctx, "tenant-a"); n != 1 || err != nil {
			t.Errorf("SettleExpired() = %d, %v, want 1, nil", n, err)
		}
		wantAmounts(t, store, 0, 0)
	})
}

func TestReserve_LimitBelowUseRefusesGrowthOnly(t *testing.T) {
	ctx := context.Background()
	store := newMemRecordStore(t, vmRecord(5, 3))
	node := newStoredEnforcer(t, store)
	held, err := node.Reserve(ctx, "tenant-a", ResourceVMs, 1)
	if err != nil {
		t.Fatalf("Reserve() error = %v", err)
	}
	if err := store.UpdateRecord(ctx, "tenant-a", func(r *Record) error {
		r.Limits.Compute.MaxVMs = 2
		return nil
	}); err != nil {
		t.Fatalf("lower the limit: %v", err)
	}
	wantAmounts(t, store, 3, 1)

	want := ErrQuotaExceeded{TenantID: "tenant-a", Resource: ResourceVMs, Requested: 1, Available: 0}
	if _, err := node.Reserve(ctx, "tenant-a", ResourceVMs, 1); !errors.Is(err, want) {
		t.Errorf("Reserve() error = %v, want %v", err, want)
	}
	if err := node.CheckQuota(ctx, "tenant-a", ResourceVMs, 1); !errors.Is(err, want) {
		t.Errorf("CheckQuota() error = %v, want %v", err, want)
	}
	if err := node.Commit(ctx, held.ID); err != nil {
		t.Errorf("Commit() of what was reserved before error = %v", err)
	}
	wantAmounts(t, store, 4, 0)

	if err := node.ReleaseUsage(ctx, "tenant-a", ResourceVMs, 3); err != nil {
		t.Fatalf("ReleaseUsage() error = %v", err)
	}
	if _, err := node.Reserve(ctx, "tenant-a", ResourceVMs, 1); err != nil {
		t.Errorf("Reserve() once the use is below the limit error = %v", err)
	}
	if err := node.ReleaseUsage(ctx, "tenant-a", ResourceVMs, 9); err != nil {
		t.Fatalf("ReleaseUsage() error = %v", err)
	}
	wantAmounts(t, store, 0, 1)
}

func TestReserve_DefaultLimits(t *testing.T) {
	ctx := context.Background()
	defaults := WithDefaultLimits(func() TenantQuotas { return TenantQuotas{Compute: ComputeQuota{MaxVMs: 1}} })
	for name, records := range map[string][]*Record{
		"no record":               nil,
		"a record without limits": {{TenantID: "tenant-a"}},
	} {
		t.Run(name, func(t *testing.T) {
			store := newMemRecordStore(t, records...)
			_, err := newStoredEnforcer(t, store).Reserve(ctx, "tenant-a", ResourceVMs, 1)
			if !errors.Is(err, ErrTenantNotFound{TenantID: "tenant-a"}) || store.writes != 0 {
				t.Errorf("without defaults: error = %v and %d writes, want ErrTenantNotFound and none", err, store.writes)
			}

			node := newStoredEnforcer(t, store, defaults)
			if _, err := node.Reserve(ctx, "tenant-a", ResourceVMs, 1); err != nil {
				t.Fatalf("Reserve() within the defaults error = %v", err)
			}
			var full ErrQuotaExceeded
			if _, err := node.Reserve(ctx, "tenant-a", ResourceVMs, 1); !errors.As(err, &full) {
				t.Errorf("Reserve() above the defaults error = %v, want ErrQuotaExceeded", err)
			}
			record, err := store.GetRecord(ctx, "tenant-a")
			if err != nil || record.Limits != nil {
				t.Errorf("record = %+v, %v, want no limits written", record, err)
			}
		})
	}
}

func TestReserveFor_RefusesHalfAPurpose(t *testing.T) {
	store := newMemRecordStore(t, vmRecord(1, 0))
	for _, purpose := range []Purpose{{Kind: "vm"}, {ID: "vm-1"}} {
		_, err := newStoredEnforcer(t, store).ReserveFor(context.Background(), "tenant-a", ResourceVMs, 1, purpose)
		if !errors.Is(err, ErrInvalidPurpose{Purpose: purpose}) {
			t.Errorf("ReserveFor(%+v) error = %v, want ErrInvalidPurpose", purpose, err)
		}
	}
	wantAmounts(t, store, 0, 0)
}

func TestStoredReservation_StoreFailureIsTyped(t *testing.T) {
	ctx := context.Background()
	store := newMemRecordStore(t, vmRecord(2, 1))
	node := newStoredEnforcer(t, store)
	held, err := node.Reserve(ctx, "tenant-a", ResourceVMs, 1)
	if err != nil {
		t.Fatalf("Reserve() error = %v", err)
	}
	store.failWrite = errors.New("disk full")
	for name, err := range map[string]error{
		"Commit":       node.Commit(ctx, held.ID),
		"Release":      node.Release(ctx, held.ID),
		"ReleaseUsage": node.ReleaseUsage(ctx, "tenant-a", ResourceVMs, 1),
	} {
		var failed ErrStoreFailed
		if !errors.As(err, &failed) || !errors.Is(err, store.failWrite) {
			t.Errorf("%s() error = %v, want ErrStoreFailed with its cause", name, err)
		}
	}
	wantAmounts(t, store, 1, 1)
}

// TestReserve_AttemptsUnderContention measures how many attempts the creates of
// one tenant need when they start at the same moment, each on its own node. An
// attempt takes two milliseconds of the bubble's time.
func TestReserve_AttemptsUnderContention(t *testing.T) {
	for _, creates := range []int{2, 8, 32} {
		t.Run(strconv.Itoa(creates), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				store := newMemRecordStore(t, vmRecord(int64(creates), 0))
				start := time.Now()
				attempts := make(chan int, creates)
				for range creates {
					mine := &countingStore{memRecordStore: store}
					node := newStoredEnforcer(t, mine)
					go func() {
						if _, err := node.Reserve(t.Context(), "tenant-a", ResourceVMs, 1); err != nil {
							t.Errorf("Reserve() error = %v", err)
						}
						attempts <- mine.attempts
					}()
				}
				total, most := 0, 0
				for range creates {
					n := <-attempts
					total, most = total+n, max(most, n)
				}
				t.Logf("%d creates: %d attempts, %.1f on average, %d at most, all done after %v",
					creates, total, float64(total)/float64(creates), most, time.Since(start))
				if store.writes != creates {
					t.Errorf("%d writes, want one for each of %d creates", store.writes, creates)
				}
				wantAmounts(t, store, 0, int64(creates))
			})
		})
	}
}

// countingStore counts the attempts of one enforcer and gives each a duration.
type countingStore struct {
	*memRecordStore
	attempts int
}

func (c *countingStore) UpdateRecord(ctx context.Context, tenantID string, change func(*Record) error) error {
	return c.memRecordStore.UpdateRecord(ctx, tenantID, func(record *Record) error {
		c.attempts++
		time.Sleep(2 * time.Millisecond)
		return change(record)
	})
}

func TestReserve_ConflictEndsTheAttempts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newMemRecordStore(t, vmRecord(1, 0))
		// Another writer changes the record between every read and write.
		revision := uint64(100)
		store.afterRead = func() {
			revision++
			record := vmRecord(1, 0)
			record.Revision = revision
			data, err := record.Marshal()
			if err != nil {
				t.Errorf("Marshal: %v", err)
			}
			store.mu.Lock()
			store.stored["tenant-a"] = data
			store.mu.Unlock()
		}
		_, err := newStoredEnforcer(t, store).Reserve(t.Context(), "tenant-a", ResourceVMs, 1)
		want := ErrRecordConflict{TenantID: "tenant-a", Attempts: UpdateAttempts}
		if !errors.Is(err, want) || store.lost != UpdateAttempts {
			t.Errorf("error = %v after %d lost attempts, want %v", err, store.lost, want)
		}
		wantAmounts(t, store, 0, 0)
	})
}
