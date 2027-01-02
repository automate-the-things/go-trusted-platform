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

package device

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant"
)

// ErrTenantRecordRead reports a store that did not answer whose record an ID
// names. It is a fault of the platform and never a missing record.
type ErrTenantRecordRead struct {
	EntityType string
	Cause      error
}

func (e ErrTenantRecordRead) Error() string {
	return fmt.Sprintf("read %s: %v", e.EntityType, e.Cause)
}

func (e ErrTenantRecordRead) Unwrap() error { return e.Cause }

// TenantErrorStatus is the HTTP status of the errors a service held to its
// caller's tenant returns, by type: 403 for a refusal of the caller itself,
// 409 for an ID the caller cannot use and 500 for a store that did not
// answer. It is false for every other error.
func TenantErrorStatus(err error) (int, bool) {
	var (
		read             ErrTenantRecordRead
		templateTenant   ErrTemplateTenantForbidden
		templateCaller   ErrTemplateCallerRefused
		templateTaken    ErrTemplateIDTaken
		profileTenant    ErrProfileTenantForbidden
		profileCaller    ErrProfileCallerRefused
		profileIDIsTaken device.ErrProfileIDTaken
	)
	switch {
	case errors.As(err, &read):
		return http.StatusInternalServerError, true
	case errors.As(err, &templateTenant), errors.As(err, &templateCaller),
		errors.As(err, &profileTenant), errors.As(err, &profileCaller):
		return http.StatusForbidden, true
	case errors.As(err, &templateTaken), errors.As(err, &profileIDIsTaken):
		return http.StatusConflict, true
	default:
		return 0, false
	}
}

// recordMissing reports whether err says that no such record is stored, as
// opposed to a store that failed to answer.
func recordMissing(err error) bool {
	var byID quicbaas.ErrNotFound
	var byIndex quicbaas.ErrNotFoundByIndex
	return errors.As(err, &byID) || errors.As(err, &byIndex) || errors.Is(err, datastore.ErrRecordNotFound)
}

// tenantsOf lists the owners whose records caller holds: its own, and the
// records stored without a tenant when it acts in the system tenant.
func tenantsOf(systemTenantID, caller string) []string {
	if tenant.IsSystemTenant(systemTenantID, caller) {
		return []string{caller, ""}
	}
	return []string{caller}
}

// templateRecords returns the per-tenant records behind templates.
func templateRecords(templates device.DeviceTemplateService) device.TenantRecords[*entities.DeviceTemplate] {
	source, ok := templates.(interface {
		TenantRecords() device.TenantRecords[*entities.DeviceTemplate]
	})
	if ok {
		if records := source.TenantRecords(); records != nil {
			return records
		}
	}
	return &serviceRecords[*entities.DeviceTemplate]{
		get:   templates.Get,
		page:  templates.Page,
		owner: func(template *entities.DeviceTemplate) string { return template.TenantID },
		alias: func(template *entities.DeviceTemplate) uint64 { return template.AliasID },
	}
}

// profileRecords returns the per-tenant records behind profiles.
func profileRecords(profiles device.DeviceProfileService) device.TenantRecords[*entities.DeviceProfile] {
	source, ok := profiles.(interface {
		TenantRecords() device.TenantRecords[*entities.DeviceProfile]
	})
	if ok {
		if records := source.TenantRecords(); records != nil {
			return records
		}
	}
	return &serviceRecords[*entities.DeviceProfile]{
		get:   profiles.Get,
		page:  profiles.Page,
		owner: func(profile *entities.DeviceProfile) string { return profile.TenantID },
		alias: func(*entities.DeviceProfile) uint64 { return 0 },
	}
}

// serviceRecordsPageSize is how many records one read of a service asks for
// when one tenant's records are gathered.
const serviceRecordsPageSize = 1000

// serviceRecords answers per tenant for a service whose store cannot: it
// filters what the service returns, and its Exclusive excludes only the
// callers of this value.
type serviceRecords[E comparable] struct {
	mu    sync.Mutex
	get   func(ctx context.Context, id uint64) (E, error)
	page  func(ctx context.Context, query datastore.PageQuery) (datastore.PageResult[E], error)
	owner func(record E) string
	// alias returns the record's AliasID, 0 for none.
	alias func(record E) uint64
}

func (r *serviceRecords[E]) Exclusive(ctx context.Context, fn func(ctx context.Context) error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return fn(ctx)
}

func (r *serviceRecords[E]) LookupTenant(ctx context.Context, id uint64, tenantIDs ...string) (E, quicbaas.TenantLookup, error) {
	var none E
	record, err := r.get(ctx, id)
	switch {
	case recordMissing(err), err == nil && record == none:
		return none, quicbaas.TenantLookupMissing, nil
	case err != nil:
		return none, quicbaas.TenantLookupMissing, err
	case !slices.Contains(tenantIDs, r.owner(record)):
		return none, quicbaas.TenantLookupForeign, nil
	default:
		return record, quicbaas.TenantLookupOwn, nil
	}
}

func (r *serviceRecords[E]) LookupAlias(ctx context.Context, aliasID uint64, tenantIDs ...string) (E, quicbaas.TenantLookup, error) {
	var none E
	own, err := r.ListTenant(ctx, tenantIDs...)
	if err != nil {
		return none, quicbaas.TenantLookupMissing, err
	}
	for _, record := range own {
		if r.alias(record) == aliasID {
			return record, quicbaas.TenantLookupOwn, nil
		}
	}
	return none, quicbaas.TenantLookupMissing, nil
}

func (r *serviceRecords[E]) ListTenant(ctx context.Context, tenantIDs ...string) ([]E, error) {
	own := make([]E, 0)
	query := datastore.PageQuery{Page: 1, PageSize: serviceRecordsPageSize, SortOrder: datastore.SortAscending}
	for {
		result, err := r.page(ctx, query)
		if err != nil {
			return nil, err
		}
		for _, record := range result.Entities {
			if slices.Contains(tenantIDs, r.owner(record)) {
				own = append(own, record)
			}
		}
		if !result.HasMore || len(result.Entities) == 0 {
			return own, nil
		}
		query.Page++
	}
}

// pageOf returns one page of records, which are in ascending order. Its totals
// count records only.
func pageOf[E any](records []E, query datastore.PageQuery) datastore.PageResult[E] {
	if query.SortOrder == datastore.SortDescending {
		slices.Reverse(records)
	}
	defaults := datastore.NewPageQuery()
	if query.Page < 1 {
		query.Page = defaults.Page
	}
	if query.PageSize < 1 {
		query.PageSize = defaults.PageSize
	}
	total := len(records)
	start := total
	if query.Page-1 <= total/query.PageSize {
		start = min((query.Page-1)*query.PageSize, total)
	}
	end := start + min(query.PageSize, total-start)
	return datastore.PageResult[E]{
		Entities: records[start:end],
		Page:     query.Page,
		PageSize: query.PageSize,
		Total:    total,
		HasMore:  end < total,
	}
}
