package backends

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
)

// failingAllocStore is a memory store whose allocation entity writes fail
// while failAllocs is set, so a test can break an allocation part-way.
type failingAllocStore struct {
	*qrdbsdk.MemoryKVStore
	failAllocs atomic.Bool
}

var errInjectedAllocWrite = errors.New("injected allocation write failure")

func (s *failingAllocStore) failing(key string) bool {
	return s.failAllocs.Load() && strings.Contains(key, entityTypeAllocationEntity)
}

func (s *failingAllocStore) Put(ctx context.Context, key string, value []byte) error {
	if s.failing(key) {
		return errInjectedAllocWrite
	}
	return s.MemoryKVStore.Put(ctx, key, value)
}

func (s *failingAllocStore) PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error) {
	if s.failing(key) {
		return false, errInjectedAllocWrite
	}
	return s.MemoryKVStore.PutIfAbsent(ctx, key, value)
}

// A pool and its allocation change as one unit: an allocation whose save
// fails leaves the pool record exactly as it was, and the next allocation
// hands out the same address the failed one would have.
func TestQuicBaaSBackend_EntityAllocate_FailedAllocationRollsBackPool(t *testing.T) {
	ctx := context.Background()
	store := &failingAllocStore{MemoryKVStore: qrdbsdk.NewMemoryKVStore()}
	backend, err := NewQuicBaaSBackend(NewMockQuicBaaSClient(), &QuicBaaSBackendConfig{Store: store})
	require.NoError(t, err)
	require.NoError(t, backend.CreatePool(ctx, entityTestPool("pool-u", "unit", "10.54.0.0/24")))

	before, err := backend.GetPool(ctx, "pool-u")
	require.NoError(t, err)

	store.failAllocs.Store(true)
	_, err = backend.Allocate(ctx, &ipam.AllocationRequest{PoolID: "pool-u", DeviceID: "dev-1"})
	require.Error(t, err)
	require.ErrorIs(t, err, errInjectedAllocWrite)

	after, err := backend.GetPool(ctx, "pool-u")
	require.NoError(t, err)
	require.Equal(t, before, after, "a failed allocation must not change the pool")
	inPool, err := backend.GetAllocationsByPool(ctx, "pool-u")
	require.NoError(t, err)
	require.Empty(t, inPool)

	store.failAllocs.Store(false)
	got, err := backend.Allocate(ctx, &ipam.AllocationRequest{PoolID: "pool-u", DeviceID: "dev-1"})
	require.NoError(t, err)
	ref, _ := newEntityPoolBackend(t)
	require.NoError(t, ref.CreatePool(ctx, entityTestPool("pool-u", "unit", "10.54.0.0/24")))
	want, err := ref.Allocate(ctx, &ipam.AllocationRequest{PoolID: "pool-u", DeviceID: "dev-1"})
	require.NoError(t, err)
	require.Equal(t, want.IP, got.IP, "the failed allocation must not have consumed an address")
}

// failingPoolStore is a memory store whose pool entity writes fail while
// failPools is set, so a test can break the pool half of an allocation.
type failingPoolStore struct {
	*qrdbsdk.MemoryKVStore
	failPools atomic.Bool
}

var errInjectedPoolWrite = errors.New("injected pool write failure")

func (s *failingPoolStore) failing(key string) bool {
	return s.failPools.Load() && strings.Contains(key, entityTypePoolEntity)
}

func (s *failingPoolStore) Put(ctx context.Context, key string, value []byte) error {
	if s.failing(key) {
		return errInjectedPoolWrite
	}
	return s.MemoryKVStore.Put(ctx, key, value)
}

func (s *failingPoolStore) PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error) {
	if s.failing(key) {
		return false, errInjectedPoolWrite
	}
	return s.MemoryKVStore.PutIfAbsent(ctx, key, value)
}

// The opposite failure: the allocation is claimed but the pool write fails.
// The claimed address is released, so no allocation outlives a pool change
// that did not happen, and the next allocation hands out the same address.
func TestQuicBaaSBackend_EntityAllocate_FailedPoolWriteReleasesAddress(t *testing.T) {
	ctx := context.Background()
	store := &failingPoolStore{MemoryKVStore: qrdbsdk.NewMemoryKVStore()}
	backend, err := NewQuicBaaSBackend(NewMockQuicBaaSClient(), &QuicBaaSBackendConfig{Store: store})
	require.NoError(t, err)
	require.NoError(t, backend.CreatePool(ctx, entityTestPool("pool-p", "poolfail", "10.55.0.0/24")))

	before, err := backend.GetPool(ctx, "pool-p")
	require.NoError(t, err)

	store.failPools.Store(true)
	_, err = backend.Allocate(ctx, &ipam.AllocationRequest{PoolID: "pool-p", DeviceID: "dev-1"})
	require.Error(t, err)
	require.ErrorIs(t, err, errInjectedPoolWrite)
	var opErr *ipam.ErrPoolOperationFailed
	require.ErrorAs(t, err, &opErr)
	store.failPools.Store(false)

	after, err := backend.GetPool(ctx, "pool-p")
	require.NoError(t, err)
	require.Equal(t, before, after, "a failed pool write must leave the pool as it was")
	inPool, err := backend.GetAllocationsByPool(ctx, "pool-p")
	require.NoError(t, err)
	require.Empty(t, inPool, "the claimed address must be released")
	byDevice, err := backend.GetAllocationsByDevice(ctx, "dev-1")
	require.NoError(t, err)
	require.Empty(t, byDevice)

	got, err := backend.Allocate(ctx, &ipam.AllocationRequest{PoolID: "pool-p", DeviceID: "dev-1"})
	require.NoError(t, err)
	ref, _ := newEntityPoolBackend(t)
	require.NoError(t, ref.CreatePool(ctx, entityTestPool("pool-p", "poolfail", "10.55.0.0/24")))
	want, err := ref.Allocate(ctx, &ipam.AllocationRequest{PoolID: "pool-p", DeviceID: "dev-1"})
	require.NoError(t, err)
	require.Equal(t, want.IP, got.IP, "the failed allocation must not have kept its address")
	held, err := backend.GetAllocationsByPool(ctx, "pool-p")
	require.NoError(t, err)
	require.Len(t, held, 1)
}

// TestQuicBaaSBackend_EntityAllocateSpecific_FailedAllocationLeavesPool: a
// specific allocation whose allocation write fails leaves the pool as it was.
func TestQuicBaaSBackend_EntityAllocateSpecific_FailedAllocationLeavesPool(t *testing.T) {
	ctx := context.Background()
	store := &failingAllocStore{MemoryKVStore: qrdbsdk.NewMemoryKVStore()}
	backend, err := NewQuicBaaSBackend(NewMockQuicBaaSClient(), &QuicBaaSBackendConfig{Store: store})
	require.NoError(t, err)
	require.NoError(t, backend.CreatePool(ctx, entityTestPool("pool-s", "specific", "10.56.0.0/24")))

	before, err := backend.GetPool(ctx, "pool-s")
	require.NoError(t, err)

	ip := netip.MustParseAddr("10.56.0.20")
	store.failAllocs.Store(true)
	_, err = backend.AllocateSpecific(ctx, &ipam.AllocationRequest{PoolID: "pool-s", DeviceID: "dev-1", RequestedIP: ip})
	require.Error(t, err)
	require.ErrorIs(t, err, errInjectedAllocWrite)
	store.failAllocs.Store(false)

	after, err := backend.GetPool(ctx, "pool-s")
	require.NoError(t, err)
	require.Equal(t, before, after, "a failed allocation must not change the pool")
	inPool, err := backend.GetAllocationsByPool(ctx, "pool-s")
	require.NoError(t, err)
	require.Empty(t, inPool)

	got, err := backend.AllocateSpecific(ctx, &ipam.AllocationRequest{PoolID: "pool-s", DeviceID: "dev-1", RequestedIP: ip})
	require.NoError(t, err)
	require.Equal(t, ip, got.IP)
}

// TestQuicBaaSBackend_EntityAllocateSpecific_FailedPoolWriteReleasesAddress:
// a specific allocation whose pool write fails leaves the address free.
func TestQuicBaaSBackend_EntityAllocateSpecific_FailedPoolWriteReleasesAddress(t *testing.T) {
	ctx := context.Background()
	store := &failingPoolStore{MemoryKVStore: qrdbsdk.NewMemoryKVStore()}
	backend, err := NewQuicBaaSBackend(NewMockQuicBaaSClient(), &QuicBaaSBackendConfig{Store: store})
	require.NoError(t, err)
	require.NoError(t, backend.CreatePool(ctx, entityTestPool("pool-t", "specpool", "10.57.0.0/24")))

	before, err := backend.GetPool(ctx, "pool-t")
	require.NoError(t, err)

	ip := netip.MustParseAddr("10.57.0.30")
	store.failPools.Store(true)
	_, err = backend.AllocateSpecific(ctx, &ipam.AllocationRequest{PoolID: "pool-t", DeviceID: "dev-1", RequestedIP: ip})
	require.Error(t, err)
	require.ErrorIs(t, err, errInjectedPoolWrite)
	var opErr *ipam.ErrPoolOperationFailed
	require.ErrorAs(t, err, &opErr)
	store.failPools.Store(false)

	after, err := backend.GetPool(ctx, "pool-t")
	require.NoError(t, err)
	require.Equal(t, before, after, "a failed pool write must leave the pool as it was")
	_, err = backend.GetAllocation(ctx, ip)
	require.Error(t, err, "the address must not stay allocated")

	got, err := backend.AllocateSpecific(ctx, &ipam.AllocationRequest{PoolID: "pool-t", DeviceID: "dev-2", RequestedIP: ip})
	require.NoError(t, err)
	require.Equal(t, "dev-2", got.DeviceID)
}
