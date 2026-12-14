package vpn

import (
	"cmp"
	"context"
	"slices"
	"strings"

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
// recordOrder is the order a VPN listing is returned in. The DAO orders
// records within a page only, by field, so every listing sorts the whole
// result by compare, a total order: the gateway's desired configuration and
// every list come out the same from one read to the next.
type recordOrder[E any] struct {
	field   string
	compare func(a, b E) int
}

var (
	// peerOrder orders peers by tenant, then device.
	peerOrder = recordOrder[*Peer]{field: "DeviceID", compare: func(a, b *Peer) int {
		return cmp.Or(strings.Compare(a.TenantID, b.TenantID), strings.Compare(a.DeviceID, b.DeviceID), cmp.Compare(a.ID, b.ID))
	}}
	// posturePolicyOrder orders posture policies by tenant, then name.
	posturePolicyOrder = recordOrder[*PosturePolicy]{field: "Name", compare: func(a, b *PosturePolicy) int {
		return cmp.Or(strings.Compare(a.TenantID, b.TenantID), strings.Compare(a.Name, b.Name), cmp.Compare(a.ID, b.ID))
	}}
	// leaseOrder orders leases by issue time, then tenant and lease ID.
	leaseOrder = recordOrder[*Lease]{field: "IssuedAt", compare: func(a, b *Lease) int {
		return cmp.Or(a.IssuedAt.Compare(b.IssuedAt), strings.Compare(a.TenantID, b.TenantID), strings.Compare(a.LeaseID, b.LeaseID), cmp.Compare(a.ID, b.ID))
	}}
)

func listTenant[E tenantRecord](ctx context.Context, dao quicbaassdk.QRDBGenericDAO[E], tenantID string, order recordOrder[E]) ([]E, error) {
	if err := validateID("tenant_id", tenantID); err != nil {
		return nil, err
	}
	return pageIndex(ctx, dao, indexTenantID, tenantID, order, func(e E) bool { return e.tenantID() == tenantID })
}

// pageIndex reads every record whose indexed field equals value, page by page,
// keeping the records keep accepts, and returns them in order.
func pageIndex[E entities.KeyValueEntity](ctx context.Context, dao quicbaassdk.QRDBGenericDAO[E], field string, value any, order recordOrder[E], keep func(E) bool) ([]E, error) {
	var out []E
	for page := 1; ; page++ {
		result, err := dao.PageByIndex(ctx, field, value, quicbaassdk.QRDBPageQuery{Page: page, PageSize: listPageSize, SortField: order.field})
		if err != nil {
			return nil, &ErrStoreUnavailable{Op: "list", Cause: err}
		}
		for _, e := range result.Entities {
			if keep(e) {
				out = append(out, e)
			}
		}
		if !result.HasMore || len(result.Entities) == 0 {
			slices.SortFunc(out, order.compare)
			return out, nil
		}
	}
}

// listAll reads every record of the DAO's type, page by page, and returns them
// in order. Only system-scope reads (DesiredVPN, the re-index) use it.
func listAll[E entities.KeyValueEntity](ctx context.Context, dao quicbaassdk.QRDBGenericDAO[E], order recordOrder[E]) ([]E, error) {
	var out []E
	for page := 1; ; page++ {
		result, err := dao.Page(ctx, quicbaassdk.QRDBPageQuery{Page: page, PageSize: listPageSize, SortField: order.field})
		if err != nil {
			return nil, &ErrStoreUnavailable{Op: "list", Cause: err}
		}
		out = append(out, result.Entities...)
		if !result.HasMore || len(result.Entities) == 0 {
			slices.SortFunc(out, order.compare)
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
