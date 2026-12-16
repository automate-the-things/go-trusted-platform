//go:build codec_json

package quicbaas

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	dnsentities "github.com/jeremyhahn/go-trusted-platform/pkg/dns/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
)

// TestFactory_AdoptQRDBStoreServesQRDBDAOs checks that after adoptQRDBStore
// the user, registration and WebAuthn getters return the qrdb DAOs on the
// adopted store, that Save then Get round-trips through it, that the
// client's facade points at it, and that adoption scans nothing.
func TestFactory_AdoptQRDBStoreServesQRDBDAOs(t *testing.T) {
	ctx := context.Background()
	client := &Client{}
	f := &Factory{storage: NewMockStorage(), logger: logging.DefaultLogger(), client: client}
	store := newCountingKVStore()

	require.NoError(t, f.adoptQRDBStore(ctx, store))
	assert.Same(t, store, f.kvStore)
	assert.Equal(t, 0, store.scans+store.lists, "adoption must not scan the store")

	userDAO, err := f.UserDAO()
	require.NoError(t, err)
	users, ok := userDAO.(*QRDBGenericDAO[*entities.User])
	require.True(t, ok, "UserDAO = %T, want *QRDBGenericDAO[*entities.User]", userDAO)
	user := entities.NewUser("")
	user.SetEntityID(42)
	require.NoError(t, users.Save(ctx, user))
	gotUser, err := users.Get(ctx, 42)
	require.NoError(t, err)
	assert.Equal(t, uint64(42), gotUser.EntityID())
	_, ok = store.data["User/42"]
	assert.True(t, ok, "qrdb key User/42 missing")

	regDAO, err := f.RegistrationDAO()
	require.NoError(t, err)
	regs, ok := regDAO.(*QRDBGenericDAO[*entities.Registration])
	require.True(t, ok, "RegistrationDAO = %T, want *QRDBGenericDAO[*entities.Registration]", regDAO)
	require.NoError(t, regs.Save(ctx, &entities.Registration{ID: 43, Email: "reg@example.com"}))
	gotReg, err := regs.Get(ctx, 43)
	require.NoError(t, err)
	assert.Equal(t, "reg@example.com", gotReg.Email)

	blobDAO, err := f.WebAuthnDAO()
	require.NoError(t, err)
	blobs, ok := blobDAO.(*QRDBGenericDAO[*entities.Blob])
	require.True(t, ok, "WebAuthnDAO = %T, want *QRDBGenericDAO[*entities.Blob]", blobDAO)
	require.NoError(t, blobs.Save(ctx, &entities.Blob{ID: 44, Bytes: []byte("wa")}))
	gotBlob, err := blobs.Get(ctx, 44)
	require.NoError(t, err)
	assert.Equal(t, []byte("wa"), gotBlob.Bytes)

	assert.Equal(t, 0, store.scans+store.lists, "getters and Save/Get must not scan the store")
	assert.Same(t, store, client.facade, "client facade not pointed at the adopted store")

	// Storage started but no store adopted: the getters refuse.
	bare := &Factory{storage: NewMockStorage(), logger: logging.DefaultLogger()}
	_, err = bare.UserDAO()
	assert.ErrorIs(t, err, ErrStorageNotStarted{})
	_, err = bare.RegistrationDAO()
	assert.ErrorIs(t, err, ErrStorageNotStarted{})
	_, err = bare.WebAuthnDAO()
	assert.ErrorIs(t, err, ErrStorageNotStarted{})

	assert.Error(t, f.adoptQRDBStore(ctx, nil), "nil store accepted")
}

// While zoneQRDBIndexesServed is false the zone stays on the raw-key DAO,
// before and after the qrdb store is adopted, and the client facade does not
// serve the zone type (#2735 flips both together).
func TestFactory_ZoneDAOStaysRawUntilIndexesServed(t *testing.T) {
	require.False(t, zoneQRDBIndexesServed, "flip with #2735 and update this test")
	ctx := context.Background()
	raw := NewMockStorage()
	require.NoError(t, raw.Start(ctx))
	f := &Factory{storage: raw, logger: logging.DefaultLogger(), client: &Client{}}

	before, err := f.ZoneDAO()
	require.NoError(t, err)
	_, ok := before.(*ZoneDAO)
	require.True(t, ok, "ZoneDAO before adopt = %T, want *ZoneDAO", before)

	store := newCountingKVStore()
	require.NoError(t, f.adoptQRDBStore(ctx, store))
	f.zoneDAO = nil

	after, err := f.ZoneDAO()
	require.NoError(t, err)
	zones, ok := after.(*ZoneDAO)
	require.True(t, ok, "ZoneDAO after adopt = %T, want *ZoneDAO", after)
	require.NoError(t, zones.Save(ctx, &dnsentities.Zone{ID: 7, Name: "raw.example", TTL: 300}))
	got, err := zones.Get(ctx, 7)
	require.NoError(t, err)
	assert.Equal(t, "raw.example", got.Name)
	assert.Equal(t, 1, raw.Count(entityTypeZone), "zone not stored at its raw key")
	for key := range store.data {
		assert.NotContains(t, key, entityTypeZone+"/", "zone written to the qrdb store")
	}

	assert.NotContains(t, facadeEntityTypes, entityTypeZone, "client facade serves the zone type")
}
