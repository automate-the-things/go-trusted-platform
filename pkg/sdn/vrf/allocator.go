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

package vrf

import (
	"context"
	"fmt"
	"sort"
	"sync"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/netplan"
)

// Allocator assigns tenant VRF numbers of one environment's plan and keeps
// them in a Store.
type Allocator struct {
	plan  *netplan.Plan
	store Store

	// mu serialises every operation on this allocator, so each one's read
	// of the records and its write are atomic with respect to the others:
	// two tenants attached in parallel never get one number. Get and List
	// hold it too: a read spans several pages of the store, and a record
	// removed between two pages can shift another out of the read. The
	// store has no compare-and-swap yet, so the allocator is single-writer:
	// two allocators on one store may still race (qrdb CAS, #2735, lifts
	// that).
	mu sync.Mutex
}

// NewAllocator returns the allocator of plan's environment over store. A
// nil plan or store is refused.
func NewAllocator(plan *netplan.Plan, store Store) (*Allocator, error) {
	if plan == nil {
		return nil, ErrConfig{Reason: "plan is nil"}
	}
	if store == nil {
		return nil, ErrConfig{Reason: "store is nil"}
	}
	return &Allocator{plan: plan, store: store}, nil
}

// Attach returns the tenant's VRF: its stored record when there is one,
// else a new record with the lowest free number from 1, stored before it is
// returned. A full range answers ErrVRFExhausted; an empty tenant id is
// refused with ErrTenantID.
func (a *Allocator) Attach(ctx context.Context, tenantID string) (VRF, error) {
	if tenantID == "" {
		return VRF{}, ErrTenantID{}
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	records, err := a.records(ctx)
	if err != nil {
		return VRF{}, err
	}
	if v, ok := find(records, tenantID); ok {
		return v, nil
	}

	// records is ordered by number: the first gap is the lowest free one.
	next := uint32(1)
	for _, r := range records {
		if r.Number != next {
			break
		}
		next++
	}
	if next > netplan.MaxTenantVRF {
		return VRF{}, ErrVRFExhausted{PlatformL3VNI: a.plan.PlatformL3VNI()}
	}
	l3vni, err := a.plan.TenantL3VNI(next)
	if err != nil {
		return VRF{}, fmt.Errorf("vrf: L3VNI of number %d: %w", next, err)
	}
	v := VRF{TenantID: tenantID, Name: Name(next), Number: next, L3VNI: l3vni}
	if err := a.store.Put(ctx, v); err != nil {
		return VRF{}, err
	}
	return v, nil
}

// Detach removes the tenant's record, freeing its number. A tenant without
// a record answers ErrVRFNotFound.
func (a *Allocator) Detach(ctx context.Context, tenantID string) error {
	if tenantID == "" {
		return ErrTenantID{}
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	records, err := a.records(ctx)
	if err != nil {
		return err
	}
	v, ok := find(records, tenantID)
	if !ok {
		return ErrVRFNotFound{TenantID: tenantID}
	}
	return a.store.Delete(ctx, v.L3VNI)
}

// Get returns the tenant's VRF. A tenant without a record answers
// ErrVRFNotFound.
func (a *Allocator) Get(ctx context.Context, tenantID string) (VRF, error) {
	if tenantID == "" {
		return VRF{}, ErrTenantID{}
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	records, err := a.records(ctx)
	if err != nil {
		return VRF{}, err
	}
	v, ok := find(records, tenantID)
	if !ok {
		return VRF{}, ErrVRFNotFound{TenantID: tenantID}
	}
	return v, nil
}

// List returns the records of the plan's environment, ordered by number.
func (a *Allocator) List(ctx context.Context) ([]VRF, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.records(ctx)
}

// records returns the stored records of the plan's environment, ordered by
// number. A record of another environment is left out; a record of this
// environment that does not fit, or a second record of one tenant, is an
// ErrRecord. The caller holds a.mu.
func (a *Allocator) records(ctx context.Context) ([]VRF, error) {
	all, err := a.store.List(ctx)
	if err != nil {
		return nil, err
	}
	base := a.plan.PlatformL3VNI()
	var out []VRF
	tenants := make(map[string]uint32)
	for _, v := range all {
		if v.L3VNI-v.Number != base {
			continue
		}
		n, err := a.plan.TenantVRFNumber(v.L3VNI)
		if err != nil || n != v.Number {
			return nil, ErrRecord{ID: uint64(v.L3VNI), Reason: fmt.Sprintf("L3VNI does not carry number %d", v.Number)}
		}
		if other, dup := tenants[v.TenantID]; dup {
			return nil, ErrRecord{ID: uint64(v.L3VNI),
				Reason: fmt.Sprintf("tenant %q also holds L3VNI %d", v.TenantID, other)}
		}
		tenants[v.TenantID] = v.L3VNI
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Number < out[j].Number })
	return out, nil
}

// find returns the record of tenantID in records.
func find(records []VRF, tenantID string) (VRF, bool) {
	for _, v := range records {
		if v.TenantID == tenantID {
			return v, true
		}
	}
	return VRF{}, false
}
