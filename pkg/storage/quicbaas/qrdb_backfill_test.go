//go:build codec_json

package quicbaas

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func startedMockStorage(t *testing.T) *MockStorage {
	t.Helper()
	m := NewMockStorage()
	require.NoError(t, m.Start(context.Background()))
	return m
}

func putRaw(t *testing.T, m *MockStorage, entityType string, id uint64, v any) {
	t.Helper()
	data, err := json.Marshal(v)
	require.NoError(t, err)
	require.NoError(t, m.Put(context.Background(), entityType, id, data, 0))
}

func TestFactory_AdoptQRDBStoreBackfillsRawKVRecords(t *testing.T) {
	ctx := context.Background()
	raw := startedMockStorage(t)
	user := entities.NewUser("")
	user.SetEntityID(1)
	putRaw(t, raw, entityTypeUser, 1, user)
	putRaw(t, raw, entityTypeRegistration, 2, &entities.Registration{ID: 2, Email: "raw@example.com"})
	putRaw(t, raw, entityTypeRegistration, 7, &entities.Registration{ID: 7, Email: "old@example.com"})
	putRaw(t, raw, entityTypeWebAuthn, 3, &entities.Blob{ID: 3, Bytes: []byte("wa")})
	putRaw(t, raw, entityTypeInvitation, 4, iamInvitation(4, "tenant-a", "tok-4", "inv@example.com", entities.InvitationStatusPending, time.Now().UTC().Add(time.Hour)))

	store := newCountingKVStore()
	// A record already at its qrdb key must not be overwritten.
	pre, err := NewQRDBGenericDAO(store, entityTypeRegistration, func() *entities.Registration { return &entities.Registration{} })
	require.NoError(t, err)
	require.NoError(t, pre.Save(ctx, &entities.Registration{ID: 7, Email: "new@example.com"}))

	f := &Factory{storage: raw, logger: logging.DefaultLogger(), client: &Client{}}
	require.NoError(t, f.adoptQRDBStore(ctx, store))
	require.NoError(t, f.adoptQRDBStore(ctx, store), "adopting twice must be safe")

	for _, key := range []string{"User/1", "Registration/2", "WebAuthn/3", "Invitation/4"} {
		_, ok := store.data[key]
		assert.True(t, ok, "qrdb key %s not backfilled", key)
	}
	regDAO, err := f.RegistrationDAO()
	require.NoError(t, err)
	reg, err := regDAO.Get(ctx, 2)
	require.NoError(t, err)
	assert.Equal(t, "raw@example.com", reg.Email)
	kept, err := regDAO.Get(ctx, 7)
	require.NoError(t, err)
	assert.Equal(t, "new@example.com", kept.Email, "backfill overwrote an existing qrdb record")

	invDAO, err := f.InvitationDAO()
	require.NoError(t, err)
	inv, err := invDAO.Get(ctx, 4)
	require.NoError(t, err)
	assert.Equal(t, "tok-4", inv.Token)
}

func TestFactory_AdoptQRDBStoreBackfillErrorFailsAdoption(t *testing.T) {
	raw := startedMockStorage(t)
	raw.ListError = errors.New("raw list down")
	f := &Factory{storage: raw, logger: logging.DefaultLogger(), client: &Client{}}
	err := f.adoptQRDBStore(context.Background(), newCountingKVStore())
	require.Error(t, err)
	assert.Nil(t, f.kvStore, "store adopted despite a failed backfill")
}
