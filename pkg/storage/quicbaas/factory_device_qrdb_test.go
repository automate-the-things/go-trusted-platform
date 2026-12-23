//go:build codec_json

package quicbaas

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	deviceentities "github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// The pinned embedded store serves no secondary indexes, so it refuses each
// indexed device DAO. This tripwire fails once the pinned SDK serves them, so
// deviceQRDBIndexesServed is flipped with that bump.
func TestQRDBDeviceDAOs_PinnedStoreRefusesIndexes(t *testing.T) {
	require.False(t, deviceQRDBIndexesServed, "deviceQRDBIndexesServed is true: remove this tripwire")
	store := startRealQRDBStore(t)
	const refusal = "IndexServicer must not be nil"
	const flip = "the pinned SDK now serves indexes: flip deviceQRDBIndexesServed as its comment in factory.go says"

	_, err := NewQRDBDeviceDAO(store)
	assert.ErrorContains(t, err, refusal, flip)
	_, err = NewQRDBDeviceProfileDAO(store)
	assert.ErrorContains(t, err, refusal, flip)
	_, err = NewQRDBDeviceTemplateDAO(store)
	assert.ErrorContains(t, err, refusal, flip)
}

// While deviceQRDBIndexesServed is false the device and device profile DAOs
// stay on the raw-key DAOs, before and after the qrdb store is adopted, and
// the client facade does not serve the device types.
func TestFactory_DeviceDAOsStayRawUntilIndexesServed(t *testing.T) {
	require.False(t, deviceQRDBIndexesServed, "flip with a store that serves indexes and update this test")
	ctx := context.Background()
	raw := NewMockStorage()
	require.NoError(t, raw.Start(ctx))
	f := &Factory{storage: raw, logger: logging.DefaultLogger(), client: &Client{}}

	devicesBefore, err := f.DeviceDAO()
	require.NoError(t, err)
	_, ok := devicesBefore.(*DeviceDAO)
	require.True(t, ok, "DeviceDAO before adopt = %T, want *DeviceDAO", devicesBefore)
	profilesBefore, err := f.DeviceProfileDAO()
	require.NoError(t, err)
	_, ok = profilesBefore.(*DeviceProfileDAO)
	require.True(t, ok, "DeviceProfileDAO before adopt = %T, want *DeviceProfileDAO", profilesBefore)

	store := newCountingKVStore()
	require.NoError(t, f.adoptQRDBStore(ctx, store))
	f.deviceDAO = nil
	f.deviceProfileDAO = nil

	devicesAfter, err := f.DeviceDAO()
	require.NoError(t, err)
	devices, ok := devicesAfter.(*DeviceDAO)
	require.True(t, ok, "DeviceDAO after adopt = %T, want *DeviceDAO", devicesAfter)
	require.NoError(t, devices.Save(ctx, &deviceentities.Device{ID: 7, Serial: "SN-7"}))
	assert.Equal(t, 1, raw.Count(entityTypeDevice), "device not stored at its raw key")

	profilesAfter, err := f.DeviceProfileDAO()
	require.NoError(t, err)
	profiles, ok := profilesAfter.(*DeviceProfileDAO)
	require.True(t, ok, "DeviceProfileDAO after adopt = %T, want *DeviceProfileDAO", profilesAfter)
	require.NoError(t, profiles.Save(ctx, &deviceentities.DeviceProfile{ID: 8, Name: "p"}))
	assert.Equal(t, 1, raw.Count(entityTypeDeviceProfile), "profile not stored at its raw key")

	for key := range store.data {
		assert.NotContains(t, key, entityTypeDevice, "device record written to the qrdb store")
	}
	assert.NotContains(t, facadeEntityTypes, entityTypeDevice, "client facade serves the device type")
	assert.NotContains(t, facadeEntityTypes, entityTypeDeviceProfile, "client facade serves the device profile type")
	assert.NotContains(t, facadeEntityTypes, entityTypeDeviceTemplate, "client facade serves the device template type")
}
