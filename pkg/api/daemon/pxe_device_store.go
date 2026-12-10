package daemon

import (
	"github.com/jeremyhahn/go-trusted-platform/pkg/compute/pxe"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

// pxeDeviceStore returns the store the daemon's PXE backend keeps its device
// records in (#2028): the deployment datastore (docs/SPEC.md:23) through the
// platform DAO seam, so PXE devices, their lifecycle state, retry counts,
// events and EK/IDevID bindings survive a daemon restart. The backend is
// built with pxe.WithDeviceStore(pxeDeviceStore(config, logger)).
//
// With no quicbaas DAO factory it returns nil, and the backend keeps its
// devices in memory as before.
func pxeDeviceStore(config *Config, logger *logging.Logger) pxe.DeviceStore {
	return pxeDeviceStoreOver(platformStorage(config), logger)
}

// pxeDeviceStoreOver returns a PXE device store over storage, or an untyped
// nil when storage is nil (so a caller's nil check sees no store).
func pxeDeviceStoreOver(storage quicbaas.Storage, logger *logging.Logger) pxe.DeviceStore {
	if storage == nil {
		if logger != nil {
			logger.Warn("PXE device store is in-memory: no quicbaas DAO factory; PXE devices do not survive a restart")
		}
		return nil
	}
	return pxe.NewDatastoreDeviceStore(storage)
}
