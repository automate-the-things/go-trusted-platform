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

// Package quotatest gives the orchestrator tests a tenant with a small quota.
package quotatest

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/internal/computequota"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant/quota"
)

// Tenant is the tenant of every caller.
const Tenant = "tenant-a"

// Store holds the quota records of the tenants. It outlives the guards and
// enforcers over it, as the store of a daemon that restarts does. Set the error
// fields before the call that should fail.
type Store struct {
	// Unavailable is the answer to every read and change.
	Unavailable error
	// RefuseUsage is the answer to every change of the usage.
	RefuseUsage error
	// FailUpdate is the answer to the change with that number, counted from
	// one.
	FailUpdate map[int]error

	mu      sync.Mutex
	updates int
	// records are encoded, so no caller shares memory with a kept record.
	records map[string][]byte
}

// enforcerRecords is the store as quota.NewEnforcer takes it. An enforcer with
// a record store uses no method of the nil QuotaStore.
type enforcerRecords struct {
	quota.QuotaStore
	quota.RecordStore
}

// New returns the store of a tenant with the given limits, and a guard over it.
func New(t *testing.T, limits map[quota.ResourceType]int64) (*Store, *computequota.Guard) {
	t.Helper()
	s := &Store{records: map[string][]byte{}}
	quotas := &quota.TenantQuotas{TenantID: Tenant}
	for resource, limit := range limits {
		quotas.SetLimit(resource, limit)
	}
	s.keep(t, &quota.Record{TenantID: Tenant, Limits: quotas})
	guard := s.Guard(t, Caller)

	return s, guard
}

// Caller names Tenant for every request.
func Caller(context.Context) (string, error) { return Tenant, nil }

// Guard returns a new guard with a new enforcer over the store, as another
// daemon or the same one after a restart has it.
func (s *Store) Guard(t *testing.T, tenantOf func(context.Context) (string, error)) *computequota.Guard {
	t.Helper()
	logger := logging.DefaultLogger()
	enforcer, err := quota.NewEnforcer(enforcerRecords{RecordStore: s}, logger.Slog())
	require.NoError(t, err)
	return computequota.New(computequota.Quotas{Enforcer: enforcer, Records: s}, tenantOf, logger)
}

// FailAfter lets the next n changes through and answers err to those after
// them, until FailUpdate is set to nil.
func (s *Store) FailAfter(t *testing.T, n int, err error) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.FailUpdate = map[int]error{}
	for i := range 100 {
		s.FailUpdate[s.updates+n+1+i] = err
	}
}

// Expire makes every reservation in the store older than its time-to-live.
func (s *Store) Expire(t *testing.T) {
	t.Helper()
	record := s.Record(t)
	for _, held := range record.Reservations {
		held.ExpiresAt = time.Now().Add(-time.Second)
	}
	s.keep(t, record)
}

// Record is the stored record of Tenant.
func (s *Store) Record(t *testing.T) *quota.Record {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	record := &quota.Record{}
	require.NoError(t, json.Unmarshal(s.records[Tenant], record))
	return record
}

func (s *Store) keep(t *testing.T, record *quota.Record) {
	t.Helper()
	encoded, err := json.Marshal(record)
	require.NoError(t, err)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records[record.TenantID] = encoded
}

// RequireTaken fails unless the tenant has exactly want of the resource in use,
// allocations of existing resources account for all of it, and nothing of it is
// reserved.
func (s *Store) RequireTaken(t *testing.T, resource quota.ResourceType, want int64) {
	t.Helper()
	record := s.Record(t)
	var used, allocated int64
	if record.Usage != nil {
		used = record.Usage.GetUsage(resource)
	}
	for _, held := range record.Reservations {
		if held.Resource == resource {
			require.True(t, held.Committed, "%s stays reserved", resource)
			allocated += held.Amount
		}
	}
	require.Equal(t, want, used, "%s in use", resource)
	require.Equal(t, want, allocated, "%s of allocations", resource)
}

// RequireHeld fails unless allocations take exactly want of the resource,
// whether it is in use or still reserved.
func (s *Store) RequireHeld(t *testing.T, resource quota.ResourceType, want int64) {
	t.Helper()
	var held int64
	for _, r := range s.Record(t).Reservations {
		if r.Resource == resource {
			held += r.Amount
		}
	}
	require.Equal(t, want, held, "%s held", resource)
}

// GetRecord implements quota.RecordStore.
func (s *Store) GetRecord(_ context.Context, tenantID string) (*quota.Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Unavailable != nil {
		return nil, s.Unavailable
	}
	return s.record(tenantID)
}

func (s *Store) record(tenantID string) (*quota.Record, error) {
	kept, ok := s.records[tenantID]
	if !ok {
		return nil, quota.ErrTenantNotFound{TenantID: tenantID}
	}
	record := &quota.Record{}
	return record, json.Unmarshal(kept, record)
}

// UpdateRecord implements quota.RecordStore.
func (s *Store) UpdateRecord(ctx context.Context, tenantID string, change func(*quota.Record) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.updates++
	if err := errors.Join(ctx.Err(), s.Unavailable, s.FailUpdate[s.updates]); err != nil {
		return err
	}
	record, err := s.record(tenantID)
	if err != nil {
		return err
	}
	before := usageOf(record)
	if err := change(record); err != nil {
		return err
	}
	if s.RefuseUsage != nil && usageOf(record) != before {
		return s.RefuseUsage
	}
	record.Revision++
	next, err := json.Marshal(record)
	if err != nil {
		return err
	}
	s.records[tenantID] = next
	return nil
}

// usageOf is what the record has in use of each compute resource.
func usageOf(record *quota.Record) (used [5]int64) {
	if record.Usage == nil {
		return used
	}
	for i, resource := range []quota.ResourceType{
		quota.ResourceVMs, quota.ResourceContainers, quota.ResourceVCPUs, quota.ResourceMemory, quota.ResourceDisk,
	} {
		used[i] = record.Usage.GetUsage(resource)
	}
	return used
}
