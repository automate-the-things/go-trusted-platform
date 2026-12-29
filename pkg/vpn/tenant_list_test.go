package vpn

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

func newTestPeerDAO(t *testing.T) (*quicbaas.GenericDAO[*Peer], *quicbaas.MockStorage) {
	t.Helper()
	storage := quicbaas.NewMockStorage()
	require.NoError(t, storage.Start(context.Background()))
	dao := quicbaas.NewGenericDAO[*Peer](storage, entityTypePeer,
		func() *Peer { return &Peer{} }, logging.DefaultLogger())
	return dao, storage
}

func TestListTenant_ReturnsOnlyTheNamedTenant(t *testing.T) {
	ctx := context.Background()
	dao, _ := newTestPeerDAO(t)
	seed := []*Peer{
		{ID: 1, TenantID: "tenant-a", DeviceID: "d-1"},
		{ID: 2, TenantID: "tenant-b", DeviceID: "d-2"},
		{ID: 3, TenantID: "tenant-a", DeviceID: "d-3"},
		{ID: 4, TenantID: "tenant-ab", DeviceID: "d-4"},
	}
	for _, p := range seed {
		require.NoError(t, dao.Save(ctx, p))
	}

	got, err := listTenant(ctx, dao, "tenant-a")
	require.NoError(t, err)
	devices := make([]string, 0, len(got))
	for _, p := range got {
		assert.Equal(t, "tenant-a", p.TenantID)
		devices = append(devices, p.DeviceID)
	}
	assert.ElementsMatch(t, []string{"d-1", "d-3"}, devices)

	got, err = listTenant(ctx, dao, "tenant-c")
	require.NoError(t, err)
	assert.Empty(t, got)
}

func TestListTenant_RefusesAnEmptyTenant(t *testing.T) {
	dao, _ := newTestPeerDAO(t)
	require.NoError(t, dao.Save(context.Background(), &Peer{ID: 1, TenantID: "tenant-a", DeviceID: "d-1"}))

	got, err := listTenant(context.Background(), dao, "")
	require.Error(t, err)
	assert.Nil(t, got)
	var invalid *ErrInvalidArgument
	assert.True(t, errors.As(err, &invalid), "got %T", err)
}

func TestListTenant_ReportsStoreFailures(t *testing.T) {
	dao, storage := newTestPeerDAO(t)
	cause := errors.New("store down")
	storage.ListError = cause

	got, err := listTenant(context.Background(), dao, "tenant-a")
	require.Error(t, err)
	assert.Nil(t, got)
	var unavailable *ErrStoreUnavailable
	require.True(t, errors.As(err, &unavailable), "got %T", err)
	assert.ErrorIs(t, err, cause)
}
