//go:build codec_json

package quicbaas

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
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

// A template DAO taken after a restart works on the new datastore, not on the
// stopped one. A factory restarts only after a failed Start, so the test stops
// the storage and fails one Start first.
func TestFactory_TemplateDAOWorksAfterRestart(t *testing.T) {
	ctx := context.Background()
	f, err := NewFactory(TestConfig(t), logging.DefaultLogger(), nil)
	require.NoError(t, err)
	require.NoError(t, f.Start(ctx))
	before, err := f.DeviceTemplateDAO()
	require.NoError(t, err)
	require.NoError(t, before.Save(ctx, &deviceentities.DeviceTemplate{ID: 9, TenantID: "tenant-a", Name: "before"}))
	require.NoError(t, f.Storage().Stop(ctx))

	openErr := errors.New("data store unavailable")
	original := openDataStore
	t.Cleanup(func() { openDataStore = original })
	openDataStore = func(quicbaassdk.Client) (quicbaassdk.QRDBKVStore, error) { return nil, openErr }
	require.ErrorIs(t, f.Start(ctx), openErr)
	openDataStore = original
	require.NoError(t, f.Start(ctx))
	t.Cleanup(func() { assert.NoError(t, f.Stop(context.Background())) })

	after, err := f.DeviceTemplateDAO()
	require.NoError(t, err)
	assert.NotSame(t, before, after, "the template DAO of the stopped datastore was handed out again")
	require.NoError(t, after.Save(ctx, &deviceentities.DeviceTemplate{ID: 10, TenantID: "tenant-a", Name: "after"}))
	found, err := after.FindByName(ctx, "tenant-a", "after")
	require.NoError(t, err)
	assert.Equal(t, uint64(10), found.ID)
}

// dropDAOs forgets every cached DAO. The fields are found by reflection, so a
// DAO field added to Factory fails here until its getter is called below and
// dropDAOs resets it.
func TestFactory_DropDAOsForgetsEveryDAO(t *testing.T) {
	ctx := context.Background()
	raw := NewMockStorage()
	require.NoError(t, raw.Start(ctx))
	f := &Factory{storage: raw, kvStore: newCountingKVStore(), logger: logging.DefaultLogger(), client: &Client{}}
	for name, get := range map[string]func() (any, error){
		"UserDAO":           func() (any, error) { return f.UserDAO() },
		"RegistrationDAO":   func() (any, error) { return f.RegistrationDAO() },
		"InvitationDAO":     func() (any, error) { return f.InvitationDAO() },
		"WebAuthnDAO":       func() (any, error) { return f.WebAuthnDAO() },
		"DeviceDAO":         func() (any, error) { return f.DeviceDAO() },
		"DeviceProfileDAO":  func() (any, error) { return f.DeviceProfileDAO() },
		"DeviceTemplateDAO": func() (any, error) { return f.DeviceTemplateDAO() },
		"ZoneDAO":           func() (any, error) { return f.ZoneDAO() },
	} {
		_, err := get()
		require.NoError(t, err, name)
	}

	var daos []string
	fields := reflect.ValueOf(f).Elem()
	for i := range fields.NumField() {
		field := fields.Type().Field(i)
		if !strings.HasSuffix(field.Name, "DAO") && !strings.HasSuffix(field.Type.String(), "DAO") {
			continue
		}
		daos = append(daos, field.Name)
		assert.False(t, fields.Field(i).IsNil(), "Factory.%s is not cached: call its getter in this test", field.Name)
	}
	require.NotEmpty(t, daos)

	f.dropDAOs()
	for _, name := range daos {
		assert.True(t, fields.FieldByName(name).IsNil(), "dropDAOs keeps Factory.%s", name)
	}
}
