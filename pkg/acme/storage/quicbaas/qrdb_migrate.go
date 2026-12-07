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

package quicbaas

import (
	"context"

	trustedca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/acme"
)

// migrationPageSize is the page size the migration reads the object store
// with.
const migrationPageSize = 100

// MigrationResult counts what one MigrateObjectsToQRDB run did. Accounts,
// Orders, Authorizations and Certificates count entities copied; Skipped
// counts entities already stored in qrdb and left as they were.
type MigrationResult struct {
	Accounts       int
	Orders         int
	Authorizations int
	Certificates   int
	Skipped        int
}

// MigrateObjectsToQRDB copies one tenant's ACME accounts, their orders and
// authorizations, and its certificates from the object-store Factory src
// into qrdb entities in dst (row 12, #2423). Run it once per tenant, with src
// built by NewTenantFactory for the tenant and dst over that tenant's own
// qrdb database, so tenant isolation is the per-tenant database's.
//
// Every copy is a SaveIfAbsent, so the run is idempotent: an entity already
// in qrdb, from an earlier run or written by the service since, is kept and
// counted as Skipped. Challenges, nonces and external account bindings stay
// on the object store and are not copied.
func MigrateObjectsToQRDB(ctx context.Context, src trustedca.ACMEStorageFactory, dst *QRDBFactory) (MigrationResult, error) {
	var res MigrationResult
	if isNilFactory(src) || dst == nil {
		return res, NilStorageError{}
	}

	srcAccounts, err := src.AccountDAO()
	if err != nil {
		return res, err
	}
	dstAccounts, err := dst.AccountDAO()
	if err != nil {
		return res, err
	}
	var accountIDs []uint64
	err = migrateEntities(ctx, srcAccounts, dstAccounts, &res.Accounts, &res.Skipped,
		func(a *trustedca.ACMEAccountEntity) { accountIDs = append(accountIDs, a.ID) })
	if err != nil {
		return res, err
	}

	for _, id := range accountIDs {
		if id == 0 {
			continue
		}
		if err := migrateAccountChildren(ctx, src, dst, id, &res); err != nil {
			return res, err
		}
	}

	srcCerts, err := src.CertificateDAO()
	if err != nil {
		return res, err
	}
	dstCerts, err := dst.CertificateDAO()
	if err != nil {
		return res, err
	}
	err = migrateEntities(ctx, srcCerts, dstCerts, &res.Certificates, &res.Skipped, nil)
	return res, err
}

// migrateAccountChildren copies the orders and authorizations of one account.
func migrateAccountChildren(ctx context.Context, src trustedca.ACMEStorageFactory, dst *QRDBFactory, accountID uint64, res *MigrationResult) error {
	srcOrders, err := src.OrderDAO(accountID)
	if err != nil {
		return err
	}
	dstOrders, err := dst.OrderDAO(accountID)
	if err != nil {
		return err
	}
	if err := migrateEntities(ctx, srcOrders, dstOrders, &res.Orders, &res.Skipped, nil); err != nil {
		return err
	}

	srcAuthz, err := src.AuthorizationDAO(accountID)
	if err != nil {
		return err
	}
	dstAuthz, err := dst.AuthorizationDAO(accountID)
	if err != nil {
		return err
	}
	return migrateEntities(ctx, srcAuthz, dstAuthz, &res.Authorizations, &res.Skipped, nil)
}

// migrateEntities copies every entity of src into dst with SaveIfAbsent,
// counting copies in copied and entities already in dst in skipped. each,
// when set, sees every source entity.
func migrateEntities[E trustedca.DAOEntity](ctx context.Context, src, dst trustedca.GenericDAO[E], copied, skipped *int, each func(E)) error {
	return src.ForEachPage(ctx, trustedca.DAOPageQuery{PageSize: migrationPageSize},
		func(page trustedca.DAOPageResult[E]) error {
			for _, entity := range page.Entities {
				if each != nil {
					each(entity)
				}
				stored, err := dst.SaveIfAbsent(ctx, entity)
				if err != nil {
					return err
				}
				if stored {
					*copied++
				} else {
					*skipped++
				}
			}
			return nil
		})
}
