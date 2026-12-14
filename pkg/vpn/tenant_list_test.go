package vpn

import (
	"context"
	"errors"
	"testing"
	"time"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/vpn/vpntest"
)

// indexSpy records the indexes queried, refuses a whole-type scan, and adds
// staleKeys to every answer of the TenantID index, as a stale index entry
// would.
type indexSpy struct {
	quicbaassdk.QRDBKVStore
	queried   []string
	staleKeys [][]byte
}

var errWholeTypeScan = errors.New("a tenant read scanned the whole type")

func (s *indexSpy) Scan(context.Context, string, func(string, []byte) error) error {
	return errWholeTypeScan
}

func (s *indexSpy) List(context.Context, string) ([]string, error) {
	return nil, errWholeTypeScan
}

func (s *indexSpy) QueryIndex(ctx context.Context, indexName string, value []byte) ([][]byte, error) {
	s.queried = append(s.queried, indexName)
	keys, err := s.QRDBKVStore.QueryIndex(ctx, indexName, value)
	if err != nil {
		return nil, err
	}
	return append(keys, s.staleKeys...), nil
}

func newTestPeerDAO(t *testing.T) (quicbaassdk.QRDBGenericDAO[*Peer], *indexSpy, *vpntest.Faults) {
	t.Helper()
	store, faults := vpntest.NewKVStore()
	spy := &indexSpy{QRDBKVStore: store}
	dao, err := quicbaassdk.NewDAO[*Peer](spy, entityTypePeer, func() *Peer { return &Peer{} })
	require.NoError(t, err)
	return dao, spy, faults
}

func TestListTenant_ReadsByTenantIndex(t *testing.T) {
	ctx := context.Background()
	dao, spy, _ := newTestPeerDAO(t)
	for _, p := range []*Peer{
		{ID: 1, TenantID: "tenant-a", DeviceID: "d-1"},
		{ID: 2, TenantID: "tenant-b", DeviceID: "d-2"},
		{ID: 3, TenantID: "tenant-a", DeviceID: "d-3"},
		{ID: 4, TenantID: "tenant-ab", DeviceID: "d-4"},
	} {
		require.NoError(t, dao.Save(ctx, p))
	}

	got, err := listTenant(ctx, dao, "tenant-a", peerOrder)
	require.NoError(t, err)
	assert.Equal(t, []string{entityTypePeer + "." + indexTenantID}, spy.queried)
	devices := make([]string, 0, len(got))
	for _, p := range got {
		assert.Equal(t, "tenant-a", p.TenantID)
		devices = append(devices, p.DeviceID)
	}
	assert.Equal(t, []string{"d-1", "d-3"}, devices)

	got, err = listTenant(ctx, dao, "tenant-c", peerOrder)
	require.NoError(t, err)
	assert.Empty(t, got)
}

func TestListTenant_DropsARecordOfAnotherTenant(t *testing.T) {
	ctx := context.Background()
	dao, spy, _ := newTestPeerDAO(t)
	require.NoError(t, dao.Save(ctx, &Peer{ID: 1, TenantID: "tenant-a", DeviceID: "d-1"}))
	require.NoError(t, dao.Save(ctx, &Peer{ID: 2, TenantID: "tenant-b", DeviceID: "d-2"}))
	spy.staleKeys = [][]byte{[]byte(entityTypePeer + "/2")}

	got, err := listTenant(ctx, dao, "tenant-a", peerOrder)
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, "d-1", got[0].DeviceID)
}

func TestListTenant_SortsByTheSortField(t *testing.T) {
	ctx := context.Background()
	dao, _, _ := newTestPeerDAO(t)
	for i, device := range []string{"d-c", "d-a", "d-b"} {
		require.NoError(t, dao.Save(ctx, &Peer{ID: uint64(i + 1), TenantID: "tenant-a", DeviceID: device}))
	}

	got, err := listTenant(ctx, dao, "tenant-a", peerOrder)
	require.NoError(t, err)
	devices := make([]string, 0, len(got))
	for _, p := range got {
		devices = append(devices, p.DeviceID)
	}
	assert.Equal(t, []string{"d-a", "d-b", "d-c"}, devices)
}


func TestListTenant_OrdersTheWholeListAcrossPages(t *testing.T) {
	saved := listPageSize
	listPageSize = 2
	t.Cleanup(func() { listPageSize = saved })
	ctx := context.Background()
	kv, _ := vpntest.NewKVStore()
	dao, err := quicbaassdk.NewDAO[*Peer](kv, entityTypePeer, func() *Peer { return &Peer{} })
	require.NoError(t, err)
	for i, device := range []string{"d-e", "d-d", "d-c", "d-b", "d-a"} {
		require.NoError(t, dao.Save(ctx, &Peer{ID: uint64(i + 1), TenantID: "tenant-a", DeviceID: device}))
		require.NoError(t, dao.Save(ctx, &Peer{ID: uint64(i + 10), TenantID: "tenant-b", DeviceID: device}))
	}

	got, err := listTenant(ctx, dao, "tenant-a", peerOrder)
	require.NoError(t, err)
	devices := make([]string, 0, len(got))
	for _, p := range got {
		devices = append(devices, p.DeviceID)
	}
	assert.Equal(t, []string{"d-a", "d-b", "d-c", "d-d", "d-e"}, devices, "three pages, one order")

	all, err := listAll(ctx, dao, peerOrder)
	require.NoError(t, err)
	keys := make([]string, 0, len(all))
	for _, p := range all {
		keys = append(keys, p.TenantID+"/"+p.DeviceID)
	}
	assert.Equal(t, []string{
		"tenant-a/d-a", "tenant-a/d-b", "tenant-a/d-c", "tenant-a/d-d", "tenant-a/d-e",
		"tenant-b/d-a", "tenant-b/d-b", "tenant-b/d-c", "tenant-b/d-d", "tenant-b/d-e",
	}, keys, "every tenant's records, ordered by tenant then device; equal devices never swap between reads")
}

func TestRecordOrders_AreTotal(t *testing.T) {
	assert.Negative(t, peerOrder.compare(&Peer{ID: 1, TenantID: "a", DeviceID: "z"}, &Peer{ID: 0, TenantID: "b", DeviceID: "a"}))
	assert.Negative(t, peerOrder.compare(&Peer{ID: 1, TenantID: "a", DeviceID: "d"}, &Peer{ID: 2, TenantID: "a", DeviceID: "d"}))
	assert.Negative(t, posturePolicyOrder.compare(&PosturePolicy{TenantID: "a", Name: "z"}, &PosturePolicy{TenantID: "b", Name: "a"}))
	assert.Negative(t, posturePolicyOrder.compare(&PosturePolicy{ID: 1, TenantID: "a", Name: "n"}, &PosturePolicy{ID: 2, TenantID: "a", Name: "n"}))
	early, late := testNow, testNow.Add(time.Second)
	assert.Negative(t, leaseOrder.compare(&Lease{IssuedAt: early, TenantID: "b"}, &Lease{IssuedAt: late, TenantID: "a"}))
	assert.Negative(t, leaseOrder.compare(&Lease{IssuedAt: early, TenantID: "a", LeaseID: "z"}, &Lease{IssuedAt: early, TenantID: "b", LeaseID: "a"}))
	assert.Negative(t, leaseOrder.compare(&Lease{IssuedAt: early, TenantID: "a", LeaseID: "a"}, &Lease{IssuedAt: early, TenantID: "a", LeaseID: "b"}))
}

func TestListTenant_RefusesAnEmptyTenant(t *testing.T) {
	dao, spy, _ := newTestPeerDAO(t)
	require.NoError(t, dao.Save(context.Background(), &Peer{ID: 1, TenantID: "tenant-a", DeviceID: "d-1"}))

	got, err := listTenant(context.Background(), dao, "", peerOrder)
	require.Error(t, err)
	assert.Nil(t, got)
	var invalid *ErrInvalidArgument
	assert.True(t, errors.As(err, &invalid), "got %T", err)
	assert.Empty(t, spy.queried)
}

func TestListTenant_ReportsStoreFailures(t *testing.T) {
	dao, _, faults := newTestPeerDAO(t)
	cause := errors.New("store down")
	faults.ListError = cause

	got, err := listTenant(context.Background(), dao, "tenant-a", peerOrder)
	require.Error(t, err)
	assert.Nil(t, got)
	var unavailable *ErrStoreUnavailable
	require.True(t, errors.As(err, &unavailable), "got %T", err)
	assert.ErrorIs(t, err, cause)
}

func TestListPosturePolicies_IsolatesTenantsAndSortsByName(t *testing.T) {
	ctx := context.Background()
	svc, _ := newTestService(t)
	for i, p := range []*PosturePolicy{
		{ID: 1, TenantID: "tenant-a", Name: "zeta"},
		{ID: 2, TenantID: "tenant-b", Name: "alpha"},
		{ID: 3, TenantID: "tenant-a", Name: "beta"},
	} {
		require.NoError(t, svc.policies.Save(ctx, p), "seed %d", i)
	}

	got, err := svc.ListPosturePolicies(ctx, "tenant-a")
	require.NoError(t, err)
	names := make([]string, 0, len(got))
	for _, p := range got {
		assert.Equal(t, "tenant-a", p.TenantID)
		names = append(names, p.Name)
	}
	assert.Equal(t, []string{"beta", "zeta"}, names)

	got, err = svc.ListPosturePolicies(ctx, "tenant-b")
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, "alpha", got[0].Name)

	_, err = svc.ListPosturePolicies(ctx, "")
	var invalid *ErrInvalidArgument
	assert.True(t, errors.As(err, &invalid), "got %T", err)
}
