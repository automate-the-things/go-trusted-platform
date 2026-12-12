package vpn

import (
	"context"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"

	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
)

// indexTenantID is the indexed field every VPN entity type carries.
const indexTenantID = "TenantID"

// tenantRecord is a VPN record owned by one tenant.
type tenantRecord interface {
	entities.KeyValueEntity
	tenantID() string
}

// listTenant is the one place a tenant's VPN records are read. It refuses an
// empty tenant (an empty tenant never means every tenant), pages the tenant's
// records through the TenantID index ordered by sortField, and drops any
// record the index returns for another tenant, so a stale index entry never
// leaks a record across tenants.
func listTenant[E tenantRecord](ctx context.Context, dao quicbaassdk.QRDBGenericDAO[E], tenantID, sortField string) ([]E, error) {
	if err := validateID("tenant_id", tenantID); err != nil {
		return nil, err
	}
	return pageIndex(ctx, dao, indexTenantID, tenantID, sortField, func(e E) bool { return e.tenantID() == tenantID })
}

// pageIndex reads every record whose indexed field equals value, page by page,
// each page ordered by sortField, keeping the records keep accepts.
func pageIndex[E entities.KeyValueEntity](ctx context.Context, dao quicbaassdk.QRDBGenericDAO[E], field string, value any, sortField string, keep func(E) bool) ([]E, error) {
	var out []E
	for page := 1; ; page++ {
		result, err := dao.PageByIndex(ctx, field, value, quicbaassdk.QRDBPageQuery{Page: page, PageSize: listPageSize, SortField: sortField})
		if err != nil {
			return nil, &ErrStoreUnavailable{Op: "list", Cause: err}
		}
		for _, e := range result.Entities {
			if keep(e) {
				out = append(out, e)
			}
		}
		if !result.HasMore || len(result.Entities) == 0 {
			return out, nil
		}
	}
}

// listAll reads every record of the DAO's type, page by page, each page
// ordered by sortField. Only system-scope reads (DesiredVPN) use it.
func listAll[E entities.KeyValueEntity](ctx context.Context, dao quicbaassdk.QRDBGenericDAO[E], sortField string) ([]E, error) {
	var out []E
	for page := 1; ; page++ {
		result, err := dao.Page(ctx, quicbaassdk.QRDBPageQuery{Page: page, PageSize: listPageSize, SortField: sortField})
		if err != nil {
			return nil, &ErrStoreUnavailable{Op: "list", Cause: err}
		}
		out = append(out, result.Entities...)
		if !result.HasMore || len(result.Entities) == 0 {
			return out, nil
		}
	}
}

// getRecord reads one record; a missing record is (nil, nil).
func getRecord[E entities.KeyValueEntity](ctx context.Context, dao quicbaassdk.QRDBGenericDAO[E], id uint64) (E, error) {
	var zero E
	stored, err := dao.Get(ctx, id)
	if err != nil {
		if quicbaassdk.IsDAONotFound(err) {
			return zero, nil
		}
		return zero, &ErrStoreUnavailable{Op: "get", Cause: err}
	}
	return stored, nil
}
