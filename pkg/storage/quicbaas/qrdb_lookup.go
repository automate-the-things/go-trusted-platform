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
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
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

// findAll returns every record matching all the field = value pairs, through
// the go-qrdb DAO's query builder. No match is an empty slice, not an error.
func (d *QRDBGenericDAO[E]) findAll(ctx context.Context, fieldValues ...any) ([]E, error) {
	if len(fieldValues)%2 != 0 {
		return nil, fmt.Errorf("qrdb generic dao %q: find: odd field/value list", d.entityType)
	}
	q := d.dao.Find(ctx)
	for i := 0; i < len(fieldValues); i += 2 {
		field, ok := fieldValues[i].(string)
		if !ok {
			return nil, fmt.Errorf("qrdb generic dao %q: find: field %v is not a name", d.entityType, fieldValues[i])
		}
		q = q.Where(field+" = ?", fieldValues[i+1])
	}
	found, err := q.Execute()
	if err != nil {
		if quicbaassdk.IsDAONotFound(err) {
			return []E{}, nil
		}
		return nil, fmt.Errorf("qrdb generic dao %q: find: %w", d.entityType, err)
	}
	if found == nil {
		found = []E{}
	}
	return found, nil
}

// QRDBInvitationDAO serves datastore.InvitationDAO from the go-qrdb DAO on
// the qrdb data store: records live at "Invitation/<id>" and the Token,
// Email and tenant lookups are the lower DAO's queries.
type QRDBInvitationDAO struct {
	*QRDBGenericDAO[*entities.Invitation]
}

// NewQRDBInvitationDAO builds the invitation DAO on store.
func NewQRDBInvitationDAO(store quicbaassdk.QRDBKVStore) (*QRDBInvitationDAO, error) {
	dao, err := NewQRDBGenericDAO(store, entityTypeInvitation, func() *entities.Invitation { return &entities.Invitation{} })
	if err != nil {
		return nil, err
	}
	return &QRDBInvitationDAO{QRDBGenericDAO: dao}, nil
}

// GetByToken returns the invitation holding token.
func (d *QRDBInvitationDAO) GetByToken(ctx context.Context, token string) (*entities.Invitation, error) {
	return d.findOne(ctx, "Token", token)
}

// GetByEmail returns an invitation addressed to email.
func (d *QRDBInvitationDAO) GetByEmail(ctx context.Context, email string) (*entities.Invitation, error) {
	return d.findOne(ctx, "Email", email)
}

// GetByTenant returns every invitation of tenantID.
func (d *QRDBInvitationDAO) GetByTenant(ctx context.Context, tenantID string) ([]*entities.Invitation, error) {
	return d.findAll(ctx, "TenantID", tenantID)
}

// GetPendingByTenant returns the pending invitations of tenantID.
func (d *QRDBInvitationDAO) GetPendingByTenant(ctx context.Context, tenantID string) ([]*entities.Invitation, error) {
	return d.findAll(ctx, "TenantID", tenantID, "Status", entities.InvitationStatusPending)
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
