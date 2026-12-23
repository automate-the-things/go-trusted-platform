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

	devicedao "github.com/jeremyhahn/go-trusted-platform/pkg/device/dao"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
)

// QRDBDeviceTemplateDAO serves device templates from the qrdb facade. Names
// need not be unique: a tenant may hold several templates of one name
// (docs/device/api.md). The index tag has no compound form and the SDK
// exports no compound index, so the name is not indexed: FindByName reads the
// tenant's templates through the TenantID index and compares the name.
type QRDBDeviceTemplateDAO struct {
	*QRDBGenericDAO[*entities.DeviceTemplate]
}

var _ devicedao.DeviceTemplateDAO = (*QRDBDeviceTemplateDAO)(nil)

// NewQRDBDeviceTemplateDAO builds the device template DAO on the qrdb facade.
func NewQRDBDeviceTemplateDAO(store quicbaassdk.QRDBKVStore) (*QRDBDeviceTemplateDAO, error) {
	dao, err := NewQRDBGenericDAO(store, entityTypeDeviceTemplate, func() *entities.DeviceTemplate { return &entities.DeviceTemplate{} })
	if err != nil {
		return nil, err
	}
	return &QRDBDeviceTemplateDAO{QRDBGenericDAO: dao}, nil
}

// Save persists a template. A nil template is an error: the generic Save
// would panic on it.
func (d *QRDBDeviceTemplateDAO) Save(ctx context.Context, template *entities.DeviceTemplate) error {
	if template == nil {
		return fmt.Errorf("qrdb device template dao: save: nil template")
	}
	return d.QRDBGenericDAO.Save(ctx, template)
}

// FindByName returns tenantID's template with the given name. When several
// share the name it answers the one with the lowest ID, the first that
// DeviceTemplateDAO.FindByName meets in its ascending-ID list.
func (d *QRDBDeviceTemplateDAO) FindByName(ctx context.Context, tenantID, name string) (*entities.DeviceTemplate, error) {
	if name == "" {
		return nil, templateNotFoundByName(name)
	}
	template, err := d.findInTenant(ctx, tenantID, name)
	if err != nil {
		return nil, err
	}
	if template == nil {
		return nil, templateNotFoundByName(name)
	}
	return template, nil
}

// findInTenant reads tenantID's templates through the TenantID index and
// returns the one named name with the lowest ID, or nil when there is none.
func (d *QRDBDeviceTemplateDAO) findInTenant(ctx context.Context, tenantID, name string) (*entities.DeviceTemplate, error) {
	templates, err := d.dao.QueryByIndex(ctx, "TenantID", tenantID)
	if err != nil {
		if quicbaassdk.IsDAONotFound(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("qrdb device template dao: read tenant %q: %w", tenantID, err)
	}
	var found *entities.DeviceTemplate
	for _, template := range templates {
		if template.Name == name && (found == nil || template.ID < found.ID) {
			found = template
		}
	}
	return found, nil
}

func templateNotFoundByName(name string) error {
	return ErrNotFoundByIndex{EntityType: entityTypeDeviceTemplate, IndexField: "Name", Value: name}
}
