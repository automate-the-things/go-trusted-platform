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

package device

import (
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/dao"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

// DAOSource supplies the device DAOs. *quicbaas.Factory is one: it chooses
// between the raw-key and the indexed qrdb DAOs.
type DAOSource interface {
	DeviceDAO() (dao.DeviceDAO, error)
	DeviceProfileDAO() (dao.DeviceProfileDAO, error)
	DeviceTemplateDAO() (dao.DeviceTemplateDAO, error)
}

// Datastore wraps the underlying storage for devices.
// QuicBaaS is the implicit and only supported backend.
type Datastore struct {
	storage quicbaas.Storage
	logger  *logging.Logger
	// daos, when set, supplies the DAOs in place of the raw-key DAOs on
	// storage.
	daos DAOSource
}

// NewDatastore creates a new Datastore using QuicBaaS storage.
// QuicBaaS is the implicit and only supported backend.
func NewDatastore(storage quicbaas.Storage, logger *logging.Logger) *Datastore {
	return &Datastore{
		storage: storage,
		logger:  logger,
	}
}

// NewDatastoreWithDAOs creates a Datastore whose DAOs come from daos, such
// as the storage factory, so the services use the DAOs the factory chooses.
// storage is still the backend the services' first-use guard checks.
func NewDatastoreWithDAOs(storage quicbaas.Storage, daos DAOSource, logger *logging.Logger) *Datastore {
	return &Datastore{
		storage: storage,
		logger:  logger,
		daos:    daos,
	}
}

// DeviceDAO returns the DeviceDAO for managing devices.
func (ds *Datastore) DeviceDAO() (dao.DeviceDAO, error) {
	if ds.daos != nil {
		return ds.daos.DeviceDAO()
	}
	return quicbaas.NewDeviceDAO(ds.storage, ds.logger), nil
}

// ProfileDAO returns the DeviceProfileDAO for managing device profiles.
func (ds *Datastore) ProfileDAO() (dao.DeviceProfileDAO, error) {
	if ds.daos != nil {
		return ds.daos.DeviceProfileDAO()
	}
	return quicbaas.NewDeviceProfileDAO(ds.storage, ds.logger), nil
}

// TemplateDAO returns the DeviceTemplateDAO for managing device templates.
func (ds *Datastore) TemplateDAO() (dao.DeviceTemplateDAO, error) {
	if ds.daos != nil {
		return ds.daos.DeviceTemplateDAO()
	}
	return quicbaas.NewDeviceTemplateDAO(ds.storage, ds.logger), nil
}
