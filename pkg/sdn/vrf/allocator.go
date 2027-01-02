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
	// removed between two pages can shift another out of the read. Between
	// two allocators over one store it is the store that decides: a number
	// is taken by creating its record, which is refused when it has one.
	mu sync.Mutex
}

const (
	// maxAttempts bounds how often one operation starts again because
	// another daemon changed the records between its read and its write.
	maxAttempts = 32

	// maxDuplicateReads bounds how often the records are read while one
	// tenant has two: another daemon may be about to remove the second.
	maxDuplicateReads = 3
)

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
// returned. A number another daemon takes first is passed over. When two
// daemons attach one tenant at one time with different numbers, the lower
// number stays and the other record is removed. A full range answers
// ErrVRFExhausted, and an attach that other daemons get ahead of maxAttempts
// times ErrContended; an empty tenant id is refused with ErrTenantID.
func (a *Allocator) Attach(ctx context.Context, tenantID string) (VRF, error) {
	if tenantID == "" {
		return VRF{}, ErrTenantID{}
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	for range maxAttempts {
		records, err := a.records(ctx)
		if err != nil {
			return VRF{}, err
		}
		if v, ok := find(records, tenantID); ok {
			return v, nil
		}
		v, err := a.lowestFree(records, tenantID)
		if err != nil {
			return VRF{}, err
		}
		created, err := a.store.Create(ctx, v)
		if err != nil {
			return VRF{}, err
		}
		if !created {
			continue
		}
		kept, ok, err := a.settle(ctx, tenantID)
		if err != nil {
			return VRF{}, err
		}
		if ok {
			return kept, nil
		}
	}
	return VRF{}, ErrContended{TenantID: tenantID, Attempts: maxAttempts}
}

// lowestFree returns the tenant's VRF with the lowest number records leaves
// free, or ErrVRFExhausted.
func (a *Allocator) lowestFree(records []VRF, tenantID string) (VRF, error) {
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
	return VRF{TenantID: tenantID, Name: Name(next), Number: next, L3VNI: l3vni}, nil
}

// settle reads the records again after one was created for the tenant. It
// keeps the tenant's lowest number, removes any other record another daemon
// created for it at the same time, and returns the one kept. It returns false
// when the tenant has no record any more. Both daemons read after they
// create, so at least one of them sees both records, and both keep the same
// one. The caller holds a.mu.
func (a *Allocator) settle(ctx context.Context, tenantID string) (VRF, bool, error) {
	records, err := a.environment(ctx)
	if err != nil {
		return VRF{}, false, err
	}
	kept, ok := find(records, tenantID)
	if !ok {
		return VRF{}, false, nil
	}
	for _, v := range records {
		if v.TenantID != tenantID || v == kept {
			continue
		}
		// A false answer means the other daemon removed it already.
		if _, err := a.store.Delete(ctx, v); err != nil {
			return VRF{}, false, err
		}
	}
	return kept, true, nil
}

// Detach removes the tenant's record, freeing its number. A tenant without
// a record answers ErrVRFNotFound. A record another daemon changed after it
// was read is read again, at most maxAttempts times, then ErrContended.
func (a *Allocator) Detach(ctx context.Context, tenantID string) error {
	if tenantID == "" {
		return ErrTenantID{}
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	for range maxAttempts {
		records, err := a.records(ctx)
		if err != nil {
			return err
		}
		v, ok := find(records, tenantID)
		if !ok {
			return ErrVRFNotFound{TenantID: tenantID}
		}
		deleted, err := a.store.Delete(ctx, v)
		if err != nil {
			return err
		}
		if deleted {
			return nil
		}
	}
	return ErrContended{TenantID: tenantID, Attempts: maxAttempts}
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
// number. A second record of one tenant that stays there over
// maxDuplicateReads reads is an ErrRecord. The caller holds a.mu.
func (a *Allocator) records(ctx context.Context) ([]VRF, error) {
	var duplicate error
	for range maxDuplicateReads {
		out, err := a.environment(ctx)
		if err != nil {
			return nil, err
		}
		if duplicate = oneEach(out); duplicate == nil {
			return out, nil
		}
	}
	return nil, duplicate
}

// oneEach returns an ErrRecord when two of records name one tenant.
func oneEach(records []VRF) error {
	tenants := make(map[string]uint32, len(records))
	for _, v := range records {
		if other, dup := tenants[v.TenantID]; dup {
			return ErrRecord{ID: uint64(v.L3VNI),
				Reason: fmt.Sprintf("tenant %q also holds L3VNI %d", v.TenantID, other)}
		}
		tenants[v.TenantID] = v.L3VNI
	}
	return nil
}

// environment returns the stored records of the plan's environment, ordered
// by number. A record of another environment is left out; a record of this
// environment that does not fit is an ErrRecord.
func (a *Allocator) environment(ctx context.Context) ([]VRF, error) {
	all, err := a.store.List(ctx)
	if err != nil {
		return nil, err
	}
	base := a.plan.PlatformL3VNI()
	var out []VRF
	for _, v := range all {
		if v.L3VNI-v.Number != base {
			continue
		}
		n, err := a.plan.TenantVRFNumber(v.L3VNI)
		if err != nil || n != v.Number {
			return nil, ErrRecord{ID: uint64(v.L3VNI), Reason: fmt.Sprintf("L3VNI does not carry number %d", v.Number)}
		}
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Number < out[j].Number })
	return out, nil
}

// find returns the first record of tenantID in records.
func find(records []VRF, tenantID string) (VRF, bool) {
	for _, v := range records {
		if v.TenantID == tenantID {
			return v, true
		}
	}
	return VRF{}, false
}
