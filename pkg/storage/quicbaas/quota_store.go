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

package quicbaas

import (
	"context"
	"errors"
	"sync"

	"github.com/jeremyhahn/go-quicbaas/pkg/service"
	"github.com/jeremyhahn/go-quicbaas/pkg/tenantctx"

	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant/quota"
)

const (
	// quotaEntityType is the KV entity type that holds the quota records.
	quotaEntityType = "gtp_tenant_quotas"

	// quotaUpdateAttempts bounds how often one update starts again because
	// another writer changed the record first.
	quotaUpdateAttempts = 8
)

// quotaWriteMu makes the compare and the write of a record one step within
// this process. QuicBaaS evaluates a transaction's compares and then applies
// its writes in a second step, so two transactions in flight together could
// both pass the same compare. Every client of an embedded service lives in
// the service's process.
var quotaWriteMu sync.Mutex

// QuotaStore keeps one quota record per tenant in the system tenant's store.
// Every read is linearizable, so all clients of the store see the same
// record, and a write replaces only the record it was computed from.
type QuotaStore struct {
	svc service.QuicBaaS
}

var (
	_ quota.QuotaStore  = (*QuotaStore)(nil)
	_ quota.RecordStore = (*QuotaStore)(nil)
)

// NewQuotaStore returns the quota store on an embedded QuicBaaS service. The
// service is required: the SDK's remote transports serve no transaction that
// could guard the write.
func NewQuotaStore(svc service.QuicBaaS) (*QuotaStore, error) {
	if svc == nil {
		return nil, ErrEmbeddedServiceRequired{}
	}
	return &QuotaStore{svc: svc}, nil
}

// GetRecord returns the tenant's record, or quota.ErrTenantNotFound when it
// has none. A store that cannot answer is quota.ErrStoreFailed, never a
// missing record.
func (s *QuotaStore) GetRecord(ctx context.Context, tenantID string) (*quota.Record, error) {
	record, _, err := s.read(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	if record == nil {
		return nil, quota.ErrTenantNotFound{TenantID: tenantID}
	}
	return record, nil
}

// UpdateRecord changes the tenant's record; see quota.RecordStore.
func (s *QuotaStore) UpdateRecord(ctx context.Context, tenantID string, change func(*quota.Record) error) error {
	for range quotaUpdateAttempts {
		record, stored, err := s.read(ctx, tenantID)
		if err != nil {
			return err
		}
		if record == nil {
			record = &quota.Record{TenantID: tenantID}
		}
		revision := record.Revision
		if err := change(record); err != nil {
			return err
		}
		record.TenantID = tenantID
		record.Revision = revision + 1
		next, err := record.Marshal()
		if err != nil {
			return err
		}
		written, err := s.replace(ctx, tenantID, stored, next)
		if err != nil {
			return err
		}
		if written {
			return nil
		}
	}
	return quota.ErrRecordConflict{TenantID: tenantID, Attempts: quotaUpdateAttempts}
}

// GetQuota returns the tenant's stored limits, or nil when none are stored.
func (s *QuotaStore) GetQuota(ctx context.Context, tenantID string) (*quota.TenantQuotas, error) {
	record, _, err := s.read(ctx, tenantID)
	if err != nil || record == nil {
		return nil, err
	}
	return record.Limits, nil
}

// UpdateQuota stores the tenant's limits and leaves its amounts in use as
// they are. Limits below the present use are accepted.
func (s *QuotaStore) UpdateQuota(ctx context.Context, tenantID string, quotas *quota.TenantQuotas) error {
	if quotas == nil {
		return ErrInvalidConfig{Field: "quotas", Reason: "required"}
	}
	return s.UpdateRecord(ctx, tenantID, func(record *quota.Record) error {
		limits := *quotas
		limits.TenantID = tenantID
		record.Limits = &limits
		return nil
	})
}

// GetUsage returns the tenant's stored amounts in use, or nil when none are
// stored.
func (s *QuotaStore) GetUsage(ctx context.Context, tenantID string) (*quota.TenantUsage, error) {
	record, _, err := s.read(ctx, tenantID)
	if err != nil || record == nil {
		return nil, err
	}
	return record.Usage, nil
}

// UpdateUsage stores the tenant's amounts in use and leaves its limits as
// they are.
func (s *QuotaStore) UpdateUsage(ctx context.Context, tenantID string, usage *quota.TenantUsage) error {
	if usage == nil {
		return ErrInvalidConfig{Field: "usage", Reason: "required"}
	}
	return s.UpdateRecord(ctx, tenantID, func(record *quota.Record) error {
		amounts := *usage
		amounts.TenantID = tenantID
		record.Usage = &amounts
		return nil
	})
}

// systemContext binds the system tenant in place of the tenant a request
// carries: QuicBaaS builds a key in the bound tenant's keyspace, and the quota
// records are the platform's. QuicBaaS refuses a request with no tenant bound.
func systemContext(ctx context.Context) context.Context {
	return tenantctx.WithSystem(ctx)
}

// read returns the tenant's record and the bytes it was read from, both nil
// when there is no record.
func (s *QuotaStore) read(ctx context.Context, tenantID string) (*quota.Record, []byte, error) {
	if tenantID == "" {
		return nil, nil, quota.ErrTenantNotFound{}
	}
	resp, err := s.svc.Get(systemContext(ctx), &service.GetRequest{
		EntityType:  quotaEntityType,
		ID:          guardedEntityID(tenantID),
		Consistency: service.ConsistencyLevelLinearizable,
	})
	if IsNotFound(err) || (err == nil && (resp == nil || !resp.Found)) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, quota.ErrStoreFailed{Operation: "read quota record", Err: err}
	}
	record, err := quota.UnmarshalRecord(tenantID, resp.Data)
	if err != nil {
		return nil, nil, quota.ErrStoreFailed{Operation: "read quota record", Err: err}
	}
	return record, resp.Data, nil
}

// replace writes next only while the store still holds exactly stored, or no
// record when stored is nil. It reports false when another writer was first.
func (s *QuotaStore) replace(ctx context.Context, tenantID string, stored, next []byte) (bool, error) {
	id := guardedEntityID(tenantID)
	unchanged := &service.CompareCondition{
		EntityType: quotaEntityType,
		ID:         id,
		Target:     service.CompareTargetValue,
		Operator:   service.CompareOperatorEqual,
		Value:      stored,
	}
	if stored == nil {
		unchanged.Target = service.CompareTargetExists
		unchanged.Operator = service.CompareOperatorNotEqual
	}

	quotaWriteMu.Lock()
	defer quotaWriteMu.Unlock()
	resp, err := s.svc.Transaction(systemContext(ctx), &service.TransactionRequest{
		Compare: []*service.CompareCondition{unchanged},
		Success: []*service.TransactionOp{{
			OpType:     service.TransactionOpTypePut,
			EntityType: quotaEntityType,
			ID:         id,
			Data:       next,
		}},
	})
	if err == nil && resp == nil {
		err = errors.New("the store returned no transaction result")
	}
	if err != nil {
		return false, quota.ErrStoreFailed{Operation: "write quota record", Err: err}
	}
	return resp.Succeeded, nil
}
