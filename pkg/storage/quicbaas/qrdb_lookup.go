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
	"fmt"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"

	dnsentities "github.com/jeremyhahn/go-trusted-platform/pkg/dns/entities"
)

// findOne returns the first record whose field equals value, through the
// go-qrdb DAO's query builder: it uses the field's index when the entity
// declares one and the DAO's own scan when it does not, so the platform keeps
// no lookup layout of its own. A miss is ErrNotFoundByIndex.
func (d *QRDBGenericDAO[E]) findOne(ctx context.Context, field string, value any) (E, error) {
	var zero E
	entity, err := d.dao.Find(ctx).Where(field+" = ?", value).First()
	if err != nil {
		if quicbaassdk.IsDAONotFound(err) {
			return zero, ErrNotFoundByIndex{EntityType: d.entityType, IndexField: field, Value: fmt.Sprint(value)}
		}
		return zero, fmt.Errorf("qrdb generic dao %q: find by %s: %w", d.entityType, field, err)
	}
	return entity, nil
}

// QRDBZoneDAO serves dnsdao.ZoneDAO from the go-qrdb DAO on the qrdb data
// store: records live at "Zone/<id>" and the Name lookup is the lower DAO's
// query.
type QRDBZoneDAO struct {
	*QRDBGenericDAO[*dnsentities.Zone]
}

// NewQRDBZoneDAO builds the DNS zone DAO on store.
func NewQRDBZoneDAO(store quicbaassdk.QRDBKVStore) (*QRDBZoneDAO, error) {
	dao, err := NewQRDBGenericDAO(store, entityTypeZone, func() *dnsentities.Zone { return &dnsentities.Zone{} })
	if err != nil {
		return nil, err
	}
	return &QRDBZoneDAO{QRDBGenericDAO: dao}, nil
}

// GetByName returns the zone named name.
func (d *QRDBZoneDAO) GetByName(ctx context.Context, name string) (*dnsentities.Zone, error) {
	return d.findOne(ctx, "Name", name)
}
