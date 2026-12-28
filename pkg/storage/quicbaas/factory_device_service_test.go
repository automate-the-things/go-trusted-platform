//go:build codec_json

package quicbaas_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

// The device services built on the factory, as pkg/app builds them, use the
// DAOs the factory's switch selects: the indexed qrdb DAOs when it is on, the
// raw-key DAOs when it is off.
func TestFactory_DeviceServicesFollowTheDAOSwitch(t *testing.T) {
	for _, tc := range []struct {
		name                      string
		indexes                   bool
		device, profile, template any
		wantRaw, wantQRDB         int // records of each saved type
	}{
		{"on", true, &quicbaas.QRDBDeviceDAO{}, &quicbaas.QRDBDeviceProfileDAO{}, &quicbaas.QRDBDeviceTemplateDAO{}, 0, 1},
		{"off", false, &quicbaas.DeviceDAO{}, &quicbaas.DeviceProfileDAO{}, &quicbaas.DeviceTemplateDAO{}, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, rawCount, qrdbCount := quicbaas.NewDeviceIndexTestFactory(t, tc.indexes)
			ds := device.NewDatastoreWithDAOs(f.Client(), f, logging.DefaultLogger())

			devices, err := device.NewService(ds)
			require.NoError(t, err)
			require.NoError(t, devices.Save(context.Background(), &entities.Device{ID: 7, TenantID: "tenant-a", Serial: "SN-7"}))
			assert.Equal(t, tc.wantRaw, rawCount(quicbaas.EntityTypeDevice), "device records at raw keys")
			assert.Equal(t, tc.wantQRDB, qrdbCount(quicbaas.EntityTypeDevice), "device records in the qrdb store")

			profiles, err := device.NewProfileService(ds)
			require.NoError(t, err)
			assert.IsType(t, tc.profile, profiles.DAO())

			deviceDAO, err := ds.DeviceDAO()
			require.NoError(t, err)
			assert.IsType(t, tc.device, deviceDAO)
			templateDAO, err := ds.TemplateDAO()
			require.NoError(t, err)
			assert.IsType(t, tc.template, templateDAO)

			templates, err := device.NewTemplateService(ds)
			require.NoError(t, err)
			require.NoError(t, templates.Save(context.Background(), &entities.DeviceTemplate{ID: 9, TenantID: "tenant-a", Name: "template-9"}))
			assert.Equal(t, tc.wantRaw, rawCount(quicbaas.EntityTypeDeviceTemplate), "template records at raw keys")
			assert.Equal(t, tc.wantQRDB, qrdbCount(quicbaas.EntityTypeDeviceTemplate), "template records in the qrdb store")
		})
	}
}
