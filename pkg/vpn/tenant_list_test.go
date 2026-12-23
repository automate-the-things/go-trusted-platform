package vpn

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"testing"

	"github.com/jeremyhahn/go-quicbaas/pkg/service"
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

// rotatingStorage answers every scan of a type in a different order: scan n
// starts at record n. The store promises no order between two scans.
type rotatingStorage struct {
	*quicbaas.MockStorage
	scans int
}

func (s *rotatingStorage) List(ctx context.Context, entityType string, _ uint64, _ string, shardID uint64) ([]*service.Entity, string, error) {
	all, _, err := s.MockStorage.List(ctx, entityType, 0, "", shardID)
	if err != nil || len(all) == 0 {
		return all, "", err
	}
	at := (s.scans * 7) % len(all)
	s.scans++
	return slices.Concat(all[at:], all[:at]), "", nil
}

func TestLists_ReturnEveryRecordOnceWhenTheScanOrderChanges(t *testing.T) {
	ctx := context.Background()
	storage := &rotatingStorage{MockStorage: quicbaas.NewMockStorage()}
	require.NoError(t, storage.Start(ctx))
	svc, err := NewService(storage, logging.DefaultLogger())
	require.NoError(t, err)

	const perTenant = listPageSize + listPageSize/2
	want := map[string][]string{}
	for i := range perTenant {
		device := "d-" + strconv.Itoa(10000+i)
		for n, tenant := range []string{"tenant-a", "tenant-b"} {
			id := uint64(2*i + n + 1)
			require.NoError(t, svc.peers.Save(ctx, &Peer{ID: id, TenantID: tenant, DeviceID: device}))
			require.NoError(t, svc.policies.Save(ctx, &PosturePolicy{ID: id, TenantID: tenant, Name: device}))
			want[tenant] = append(want[tenant], tenant+"/"+device)
		}
	}
	everyTenant := slices.Concat(want["tenant-a"], want["tenant-b"])

	for range 2 {
		section, err := svc.DesiredVPN(ctx, "gw-1")
		require.NoError(t, err)
		peers := make([]string, 0, len(section.Peers))
		for _, p := range section.Peers {
			peers = append(peers, p.TenantID+"/"+p.DeviceID)
		}
		policies := make([]string, 0, len(section.PosturePolicies))
		for _, p := range section.PosturePolicies {
			policies = append(policies, p.TenantID+"/"+p.Name)
		}
		assert.True(t, slices.Equal(everyTenant, peers), "a gateway gets every peer exactly once, got %d of %d", len(peers), len(everyTenant))
		assert.True(t, slices.Equal(everyTenant, policies), "a gateway gets every posture policy exactly once, got %d of %d", len(policies), len(everyTenant))

		listed, err := svc.ListPeers(ctx, "tenant-b")
		require.NoError(t, err)
		devices := make([]string, 0, len(listed))
		for _, p := range listed {
			devices = append(devices, p.key())
		}
		assert.True(t, slices.Equal(want["tenant-b"], devices), "a tenant's list holds every peer exactly once, got %d of %d", len(devices), len(want["tenant-b"]))
	}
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
