package backends

import (
	"context"
	"net/netip"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
)

// TestQuicBaaSBackend_EntityExpireInactive_LeavesPool: on the entity store
// the pool holds no allocation state, so expiring an inactive allocation
// changes the allocation entity only and writes no pool record.
func TestQuicBaaSBackend_EntityExpireInactive_LeavesPool(t *testing.T) {
	ctx := context.Background()
	backend, _ := newEntityPoolBackend(t)
	require.NoError(t, backend.CreatePool(ctx, entityTestPool("pool-x", "expire", "10.58.0.0/24")))

	before, err := backend.GetPool(ctx, "pool-x")
	require.NoError(t, err)

	stale := netip.MustParseAddr("10.58.0.10")
	fresh := netip.MustParseAddr("10.58.0.11")
	now := time.Now()
	require.NoError(t, backend.allocs.create(ctx, &ipam.Allocation{IP: stale, PoolID: "pool-x", DeviceID: "dev-1", Status: ipam.AllocationStatusActive, LastSeen: now.Add(-2 * defaultInactivityPeriod)}))
	require.NoError(t, backend.allocs.create(ctx, &ipam.Allocation{IP: fresh, PoolID: "pool-x", DeviceID: "dev-2", Status: ipam.AllocationStatusActive, LastSeen: now}))

	expired, err := backend.ExpireInactive(ctx, "pool-x")
	require.NoError(t, err)
	require.Len(t, expired, 1)
	require.Equal(t, stale, expired[0].IP)

	got, err := backend.GetAllocation(ctx, stale)
	require.NoError(t, err)
	require.Equal(t, ipam.AllocationStatusExpired, got.Status)
	kept, err := backend.GetAllocation(ctx, fresh)
	require.NoError(t, err)
	require.Equal(t, ipam.AllocationStatusActive, kept.Status)

	after, err := backend.GetPool(ctx, "pool-x")
	require.NoError(t, err)
	require.Equal(t, before, after, "expiring an allocation must not rewrite the pool")
}

// TestQuicBaaSBackend_EntityExpireInactive_FailedSaveReported: an expiry
// whose allocation save fails is reported, not skipped, and the allocation
// stays active.
func TestQuicBaaSBackend_EntityExpireInactive_FailedSaveReported(t *testing.T) {
	ctx := context.Background()
	store := &failingAllocStore{MemoryKVStore: qrdbsdk.NewMemoryKVStore()}
	backend, err := NewQuicBaaSBackend(NewMockQuicBaaSClient(), &QuicBaaSBackendConfig{Store: store})
	require.NoError(t, err)
	require.NoError(t, backend.CreatePool(ctx, entityTestPool("pool-y", "expirefail", "10.59.0.0/24")))

	ip := netip.MustParseAddr("10.59.0.10")
	require.NoError(t, backend.allocs.create(ctx, &ipam.Allocation{IP: ip, PoolID: "pool-y", DeviceID: "dev-1", Status: ipam.AllocationStatusActive, LastSeen: time.Now().Add(-2 * defaultInactivityPeriod)}))

	store.failAllocs.Store(true)
	expired, err := backend.ExpireInactive(ctx, "pool-y")
	require.ErrorIs(t, err, errInjectedAllocWrite)
	require.Empty(t, expired)
	store.failAllocs.Store(false)

	got, err := backend.GetAllocation(ctx, ip)
	require.NoError(t, err)
	require.Equal(t, ipam.AllocationStatusActive, got.Status)

	expired, err = backend.ExpireInactive(ctx, "pool-y")
	require.NoError(t, err)
	require.Len(t, expired, 1)
}
