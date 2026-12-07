package backends

import (
	"context"
	"errors"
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
