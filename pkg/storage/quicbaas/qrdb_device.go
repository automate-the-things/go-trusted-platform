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

// QRDBDeviceDAO serves devices from the qrdb facade through its secondary
// indexes: Serial (unique across all tenants, sparse so devices without a
// serial do not clash), Hostname (case-insensitive), Model and TenantID. No
// lookup reads every device.
type QRDBDeviceDAO struct {
	*QRDBGenericDAO[*entities.Device]
}

var _ devicedao.DeviceDAO = (*QRDBDeviceDAO)(nil)

// NewQRDBDeviceDAO builds the device DAO on the qrdb facade.
func NewQRDBDeviceDAO(store quicbaassdk.QRDBKVStore) (*QRDBDeviceDAO, error) {
	dao, err := NewQRDBGenericDAO(store, entityTypeDevice, func() *entities.Device { return &entities.Device{} })
	if err != nil {
		return nil, err
	}
	return &QRDBDeviceDAO{QRDBGenericDAO: dao}, nil
}

// FindBySerial returns the device with the given serial. An empty serial is
// not found without a read.
func (d *QRDBDeviceDAO) FindBySerial(ctx context.Context, serial string) (*entities.Device, error) {
	return d.findOne(ctx, "Serial", serial)
}

// FindByHostname returns the device with the given IDevID hostname (CN),
// compared case-insensitively. An empty hostname is not found without a read.
func (d *QRDBDeviceDAO) FindByHostname(ctx context.Context, hostname string) (*entities.Device, error) {
	return d.findOne(ctx, "Hostname", hostname)
}

// GetByModel returns every device of the given model, or ErrNotFoundByIndex
// when there is none. An empty model is not found without a read.
func (d *QRDBDeviceDAO) GetByModel(ctx context.Context, model string) ([]*entities.Device, error) {
	if model == "" {
		return nil, deviceNotFoundBy("Model", model)
	}
	devices, err := d.dao.QueryByIndex(ctx, "Model", model)
	if err != nil {
		if quicbaassdk.IsDAONotFound(err) {
			return nil, deviceNotFoundBy("Model", model)
		}
		return nil, fmt.Errorf("qrdb device dao: get by model: %w", err)
	}
	if len(devices) == 0 {
		return nil, deviceNotFoundBy("Model", model)
	}
	return devices, nil
}

// ListByTenant returns one page of tenantID's devices, in storage-key order.
func (d *QRDBDeviceDAO) ListByTenant(ctx context.Context, tenantID string, query quicbaassdk.QRDBPageQuery) (quicbaassdk.QRDBPageResult[*entities.Device], error) {
	res, err := d.dao.PageByIndex(ctx, "TenantID", tenantID, query)
	if err != nil {
		return res, fmt.Errorf("qrdb device dao: list by tenant: %w", err)
	}
	return res, nil
}

// findOne answers a single-record lookup on one index.
func (d *QRDBDeviceDAO) findOne(ctx context.Context, field, value string) (*entities.Device, error) {
	if value == "" {
		return nil, deviceNotFoundBy(field, value)
	}
	device, err := d.dao.QueryOneByIndex(ctx, field, value)
	if err != nil {
		if quicbaassdk.IsDAONotFound(err) {
			return nil, deviceNotFoundBy(field, value)
		}
		return nil, fmt.Errorf("qrdb device dao: find by %s: %w", field, err)
	}
	return device, nil
}

func deviceNotFoundBy(field, value string) error {
	return ErrNotFoundByIndex{EntityType: entityTypeDevice, IndexField: field, Value: value}
}
