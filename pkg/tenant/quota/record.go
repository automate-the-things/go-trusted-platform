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

package quota

import (
	"context"
	"encoding/json"
	"fmt"
)

// Record is the one stored quota record of a tenant: its limits and the
// amounts it has in use. It is kept in the system tenant's store, keyed by
// the tenant's ID, so the tenant it limits cannot change it.
type Record struct {
	// TenantID is the tenant the record is about.
	TenantID string `json:"tenant_id"`

	// Revision counts the writes of the record. Every write raises it, so
	// two writes of the same content still differ and a write guarded by the
	// record it read is refused after any other write.
	Revision uint64 `json:"revision"`

	// Limits are the tenant's limits. Nil means none were set and the
	// platform's defaults apply.
	Limits *TenantQuotas `json:"limits,omitempty"`

	// MaxVolumesGB is the limit on the tenant's total volume storage in
	// gigabytes. Limits.Storage counts volumes, not their size.
	MaxVolumesGB int64 `json:"max_volumes_gb"`

	// Usage are the amounts in use. Nil means none were recorded.
	Usage *TenantUsage `json:"usage,omitempty"`
}

// RecordStore reads and changes the stored quota records.
type RecordStore interface {
	// GetRecord returns the tenant's record, or ErrTenantNotFound when the
	// tenant has none.
	GetRecord(ctx context.Context, tenantID string) (*Record, error)

	// UpdateRecord reads the tenant's record, applies change to it and
	// writes it back only if nobody wrote it in between; otherwise it starts
	// again from the new record, a bounded number of times, and then returns
	// ErrRecordConflict. A tenant with no record starts from an empty one.
	// change may run more than once. An error from it ends the update,
	// writes nothing and is returned as it is.
	UpdateRecord(ctx context.Context, tenantID string, change func(*Record) error) error
}

// ErrRecordConflict is returned when other writers changed a tenant's quota
// record on every attempt to update it. Nothing was written.
type ErrRecordConflict struct {
	TenantID string
	Attempts int
}

func (e ErrRecordConflict) Error() string {
	return fmt.Sprintf("quota: record of tenant %s changed during each of %d attempts to update it",
		e.TenantID, e.Attempts)
}

// ErrInvalidRecord is returned when the stored bytes are not the quota record
// of the tenant they were read for.
type ErrInvalidRecord struct {
	TenantID string
	Err      error
}

func (e ErrInvalidRecord) Error() string {
	if e.Err == nil {
		return fmt.Sprintf("quota: stored record is not the record of tenant %s", e.TenantID)
	}
	return fmt.Sprintf("quota: stored record of tenant %s is invalid: %v", e.TenantID, e.Err)
}

func (e ErrInvalidRecord) Unwrap() error { return e.Err }

// Marshal returns the stored form of the record.
func (r *Record) Marshal() ([]byte, error) {
	data, err := json.Marshal(r)
	if err != nil {
		return nil, ErrInvalidRecord{TenantID: r.TenantID, Err: err}
	}
	return data, nil
}

// UnmarshalRecord reads the stored form of tenantID's record. It refuses the
// record of any other tenant.
func UnmarshalRecord(tenantID string, data []byte) (*Record, error) {
	record := &Record{}
	if err := json.Unmarshal(data, record); err != nil {
		return nil, ErrInvalidRecord{TenantID: tenantID, Err: err}
	}
	if record.TenantID != tenantID {
		return nil, ErrInvalidRecord{TenantID: tenantID}
	}
	return record, nil
}
