package vpn

import (
	"context"

	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
)

// tenantRecord is a stored VPN record that belongs to one tenant: a peer, a
// posture policy or a lease.
type tenantRecord interface {
	entities.KeyValueEntity
	tenantID() string
}

// listTenant is the one place a tenant's VPN records are read. It refuses an
// empty tenant (an empty tenant never means every tenant) and returns only
// records whose tenant is tenantID, unsorted; a store failure is an
// *ErrStoreUnavailable.
//
// It reads the whole entity type in one scan and filters in memory today; the
// tenant index (docs/plans/2421.md slice 3) replaces the scan here, behind the same
// signature.
func listTenant[E tenantRecord](ctx context.Context, dao *quicbaas.GenericDAO[E], tenantID string) ([]E, error) {
	if err := validateID("tenant_id", tenantID); err != nil {
		return nil, err
	}
	return listAll(ctx, dao, func(e E) bool { return e.tenantID() == tenantID })
}
