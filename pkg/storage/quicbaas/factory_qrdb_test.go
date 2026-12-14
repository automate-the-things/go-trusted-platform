//go:build codec_json

package quicbaas

import (
	"context"
	"encoding/json"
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
	f := &Factory{storage: startedMockStorage(t), logger: logging.DefaultLogger(), client: client}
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

// TestFactory_InvitationDAOServesQRDBFacade checks that after adoptQRDBStore
// the invitation getter returns the qrdb invitation DAO on the adopted store
// and that an invitation saved through it is read by the client at its
// Invitation/<id> facade key.
func TestFactory_InvitationDAOServesQRDBFacade(t *testing.T) {
	ctx := context.Background()
	client := &Client{config: &Config{RequestTimeout: 5 * time.Second}, logger: logging.DefaultLogger()}
	f := &Factory{storage: startedMockStorage(t), logger: logging.DefaultLogger(), client: client}
	store := newCountingKVStore()
	require.NoError(t, f.adoptQRDBStore(ctx, store))

	dao, err := f.InvitationDAO()
	require.NoError(t, err)
	invitations, ok := dao.(*QRDBInvitationDAO)
	require.True(t, ok, "InvitationDAO = %T, want *QRDBInvitationDAO", dao)

	inv := iamInvitation(45, "tenant-a", "tok-45", "inv@example.com", entities.InvitationStatusPending, time.Now().UTC().Add(time.Hour))
	require.NoError(t, invitations.Save(ctx, inv))
	_, ok = store.data["Invitation/45"]
	assert.True(t, ok, "qrdb key Invitation/45 missing")

	data, found, err := client.Get(ctx, entityTypeInvitation, 45, 0)
	require.NoError(t, err)
	require.True(t, found, "a DAO-saved invitation must be found through the client")
	var got entities.Invitation
	require.NoError(t, json.Unmarshal(data, &got))
	assert.Equal(t, "tok-45", got.Token)

	again, err := f.InvitationDAO()
	require.NoError(t, err)
	assert.Same(t, dao, again)

	// Storage started but no store adopted: the getter refuses.
	bare := &Factory{storage: NewMockStorage(), logger: logging.DefaultLogger()}
	_, err = bare.InvitationDAO()
	assert.ErrorIs(t, err, ErrStorageNotStarted{})
}
