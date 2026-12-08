//go:build codec_json

package quicbaas

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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

// TestFactory_SharedBackendAdoptNeverOverwritesUpdate covers review
// finding 1 at e4c80e20: two processes adopting one shared datastore must
// not let the second adoption overwrite a user the first process updated
// in between. Adoption copies nothing (there is no raw-KV migration, owner
// ruling 1872), so the update made between the two adoptions survives.
func TestFactory_SharedBackendAdoptNeverOverwritesUpdate(t *testing.T) {
	ctx := context.Background()
	shared := newCountingKVStore()

	a := &Factory{storage: NewMockStorage(), logger: logging.DefaultLogger(), client: &Client{}}
	require.NoError(t, a.adoptQRDBStore(ctx, shared))
	usersA, err := a.UserDAO()
	require.NoError(t, err)
	user := entities.NewUser("")
	user.SetEntityID(7)
	user.TenantID = "before"
	require.NoError(t, usersA.Save(ctx, user))

	putsBefore := shared.puts
	clientB := &Client{config: &Config{RequestTimeout: 5 * time.Second}, logger: logging.DefaultLogger()}
	b := &Factory{storage: NewMockStorage(), logger: logging.DefaultLogger(), client: clientB}

	// Process A commits an update while process B is starting up.
	user.TenantID = "after"
	require.NoError(t, usersA.Save(ctx, user))
	require.NoError(t, b.adoptQRDBStore(ctx, shared))
	assert.Equal(t, putsBefore+1, shared.puts, "adoption wrote to the shared store")

	usersB, err := b.UserDAO()
	require.NoError(t, err)
	got, err := usersB.Get(ctx, 7)
	require.NoError(t, err)
	assert.Equal(t, "after", got.TenantID, "second adoption overwrote the committed update")
	data, found, err := b.client.Get(ctx, entityTypeUser, 7, 0)
	require.NoError(t, err)
	require.True(t, found)
	assert.Contains(t, string(data), "after")
}
