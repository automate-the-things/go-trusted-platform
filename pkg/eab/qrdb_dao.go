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

package eab

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
)

// qrdbIndexPageSize is the page size FindByTenantID and FindByProfileID walk
// their indexes with.
const qrdbIndexPageSize = 500

// QRDBDAO stores EAB credentials as a qrdb entity through the go-quicbaas SDK
// GenericDAO. KeyID is a unique index and TenantID, ProfileID, ExpiresAt and Status are
// secondary indexes, so the lookups are index queries rather than scans of
// every stored credential.
//
// The platform registry does not wire it yet: EAB keeps the raw-key DAO until
// the store migration lands under #2412, so no credential is ever served from
// two layouts.
type QRDBDAO struct {
	dao    quicbaassdk.QRDBGenericDAO[*EABCredential]
	logger *logging.Logger
}

var _ DAO = (*QRDBDAO)(nil)

// NewQRDBDAO returns an EAB DAO over a qrdb KVStore. It fails when the store
// cannot maintain the entity's indexes, never degrading to a scan.
func NewQRDBDAO(store quicbaassdk.QRDBKVStore, logger *logging.Logger) (*QRDBDAO, error) {
	if store == nil {
		return nil, errors.New("eab qrdb dao: nil store")
	}
	dao, err := quicbaassdk.NewDAO(store, entityTypeEABCredential, func() *EABCredential { return &EABCredential{} })
	if err != nil {
		return nil, fmt.Errorf("eab qrdb dao: %w", err)
	}
	if logger == nil {
		logger = logging.DefaultLogger()
	}
	return &QRDBDAO{dao: dao, logger: logger}, nil
}

// Save persists a credential; a zero ID is assigned by the DAO.
func (d *QRDBDAO) Save(ctx context.Context, cred *EABCredential) error {
	return d.dao.Save(ctx, cred)
}

// Get returns the credential with the given ID, or quicbaas.ErrNotFound.
func (d *QRDBDAO) Get(ctx context.Context, id uint64) (*EABCredential, error) {
	cred, err := d.dao.Get(ctx, id)
	if err != nil {
		if quicbaassdk.IsDAONotFound(err) {
			return nil, quicbaas.ErrNotFound{EntityType: entityTypeEABCredential, ID: id}
		}
		return nil, err
	}
	return cred, nil
}

// Delete removes a credential; deleting a missing one is not an error.
func (d *QRDBDAO) Delete(ctx context.Context, cred *EABCredential) error {
	return d.dao.Delete(ctx, cred)
}

// Count returns the number of stored credentials.
func (d *QRDBDAO) Count(ctx context.Context) (int, error) {
	return d.dao.Count(ctx)
}

// Page returns one page of credentials.
func (d *QRDBDAO) Page(ctx context.Context, query datastore.PageQuery) (datastore.PageResult[*EABCredential], error) {
	result, err := d.dao.Page(ctx, quicbaassdk.QRDBPageQuery{
		Page:      query.Page,
		PageSize:  query.PageSize,
		SortOrder: query.SortOrder,
	})
	if err != nil {
		return datastore.PageResult[*EABCredential]{}, err
	}
	return datastore.PageResult[*EABCredential]{
		Entities: result.Entities,
		Page:     result.Page,
		PageSize: result.PageSize,
		Total:    result.Total,
		HasMore:  result.HasMore,
	}, nil
}

// ForEachPage calls fn for each page from query.Page on until the last page,
// an error, or fn returning datastore.ErrStopIteration.
func (d *QRDBDAO) ForEachPage(ctx context.Context, query datastore.PageQuery, fn datastore.PagerFunc[*EABCredential]) error {
	if query.Page < 1 {
		query.Page = 1
	}
	for {
		result, err := d.Page(ctx, query)
		if err != nil {
			return err
		}
		if err := fn(result); err != nil {
			if errors.Is(err, datastore.ErrStopIteration) {
				return nil
			}
			return err
		}
		if !result.HasMore || len(result.Entities) == 0 {
			return nil
		}
		query.Page++
	}
}

// FindByKeyID looks a credential up through the unique KeyID index.
func (d *QRDBDAO) FindByKeyID(ctx context.Context, keyID string) (*EABCredential, error) {
	cred, err := d.dao.QueryOneByIndex(ctx, "KeyID", keyID)
	if err != nil {
		if quicbaassdk.IsDAONotFound(err) {
			return nil, quicbaas.ErrNotFoundByIndex{EntityType: entityTypeEABCredential, IndexField: "KeyID", Value: keyID}
		}
		return nil, err
	}
	return cred, nil
}

// FindByProfileID pages through the ProfileID index; it reads no other
// profile's credentials and scans no tenant.
func (d *QRDBDAO) FindByProfileID(ctx context.Context, profileID uint64) ([]*EABCredential, error) {
	var credentials []*EABCredential
	for page := 1; ; page++ {
		result, err := d.dao.PageByIndex(ctx, "ProfileID", profileID, quicbaassdk.QRDBPageQuery{Page: page, PageSize: qrdbIndexPageSize})
		if err != nil {
			return nil, err
		}
		for _, cred := range result.Entities {
			if cred.ProfileID == profileID {
				credentials = append(credentials, cred)
			}
		}
		if !result.HasMore || len(result.Entities) == 0 {
			return credentials, nil
		}
	}
}

// FindByTenantID pages through the TenantID index; it reads no other tenant's
// credentials.
func (d *QRDBDAO) FindByTenantID(ctx context.Context, tenantID string) ([]*EABCredential, error) {
	var credentials []*EABCredential
	for page := 1; ; page++ {
		result, err := d.dao.PageByIndex(ctx, "TenantID", tenantID, quicbaassdk.QRDBPageQuery{Page: page, PageSize: qrdbIndexPageSize})
		if err != nil {
			return nil, err
		}
		for _, cred := range result.Entities {
			if cred.TenantID == tenantID {
				credentials = append(credentials, cred)
			}
		}
		if !result.HasMore || len(result.Entities) == 0 {
			return credentials, nil
		}
	}
}

// FindExpired range-scans the ExpiresAt index for credentials that expire
// before the given time; credentials with no expiry (0) are never expired.
func (d *QRDBDAO) FindExpired(ctx context.Context, before time.Time) ([]*EABCredential, error) {
	beforeUnix := before.Unix()
	found, err := d.dao.ScanByIndex(ctx, "ExpiresAt", "1", strconv.FormatInt(beforeUnix, 10))
	if err != nil {
		return nil, err
	}
	credentials := make([]*EABCredential, 0, len(found))
	for _, cred := range found {
		if cred.ExpiresAt > 0 && cred.ExpiresAt < beforeUnix {
			credentials = append(credentials, cred)
		}
	}
	return credentials, nil
}

// DeleteExpired removes every credential FindExpired returns and reports how
// many it deleted.
func (d *QRDBDAO) DeleteExpired(ctx context.Context, before time.Time) (int, error) {
	expired, err := d.FindExpired(ctx, before)
	if err != nil {
		return 0, err
	}
	deleted := 0
	for _, cred := range expired {
		if err := d.dao.Delete(ctx, cred); err != nil {
			d.logger.Warn("Failed to delete expired credential", "id", cred.ID, "error", err)
			continue
		}
		deleted++
	}
	return deleted, nil
}
