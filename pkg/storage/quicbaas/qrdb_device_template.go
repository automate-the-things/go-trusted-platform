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

// ErrDuplicateTemplateName is returned by QRDBDeviceTemplateDAO.Save when the
// tenant already has another template with the same name.
type ErrDuplicateTemplateName struct {
	TenantID string
	Name     string
	ID       uint64 // the template that holds the name
}

func (e ErrDuplicateTemplateName) Error() string {
	return fmt.Sprintf("device template %q already exists in tenant %q (id %d)", e.Name, e.TenantID, e.ID)
}

// QRDBDeviceTemplateDAO serves device templates from the qrdb facade. A
// template name is unique within its tenant. The index tag has no compound
// form and the SDK exports no compound index, so the name is not indexed:
// lookups and the uniqueness check read the tenant's templates through the
// TenantID index and compare the name.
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

// Save persists a template. It refuses, with ErrDuplicateTemplateName, a
// template whose tenant already has another template of the same name;
// saving the same ID again is an update. The check is a read before the
// write, not a constraint of the store: two saves of the same name at the
// same moment can both pass it.
func (d *QRDBDeviceTemplateDAO) Save(ctx context.Context, template *entities.DeviceTemplate) error {
	if template == nil {
		return fmt.Errorf("qrdb device template dao: save: nil template")
	}
	existing, err := d.findInTenant(ctx, template.TenantID, template.Name)
	if err != nil {
		return err
	}
	if existing != nil && existing.ID != template.ID {
		return ErrDuplicateTemplateName{TenantID: template.TenantID, Name: template.Name, ID: existing.ID}
	}
	return d.QRDBGenericDAO.Save(ctx, template)
}

// FindByName returns tenantID's template with the given name.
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
// returns the one named name, or nil when there is none.
func (d *QRDBDeviceTemplateDAO) findInTenant(ctx context.Context, tenantID, name string) (*entities.DeviceTemplate, error) {
	templates, err := d.dao.QueryByIndex(ctx, "TenantID", tenantID)
	if err != nil {
		if quicbaassdk.IsDAONotFound(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("qrdb device template dao: read tenant %q: %w", tenantID, err)
	}
	for _, template := range templates {
		if template.Name == name {
			return template, nil
		}
	}
	return nil, nil
}

func templateNotFoundByName(name string) error {
	return ErrNotFoundByIndex{EntityType: entityTypeDeviceTemplate, IndexField: "Name", Value: name}
}
