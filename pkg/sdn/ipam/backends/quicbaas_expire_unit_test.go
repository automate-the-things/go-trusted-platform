package backends

import (
	"context"
	"github.com/stretchr/testify/require"
	"net/netip"
	"testing"
	"time"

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
	store := &failingAllocStore{memKV: newMemKV()}
	backend, err := NewQuicBaaSBackend(NewMockQuicBaaSClient(), &QuicBaaSBackendConfig{Store: toQRDBStore(store)})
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

// TestQuicBaaSBackend_EntityAllocate_ReusesExpiredAddress: an expired
// record keeps its entity, and with it the unique Address index entry.
// Allocate hands the address out again: the expired record gives way before
// the claim, so the address is neither lost nor the pool reported exhausted.
func TestQuicBaaSBackend_EntityAllocate_ReusesExpiredAddress(t *testing.T) {
	ctx := context.Background()

	expireAll := func(t *testing.T, backend *QuicBaaSBackend, poolID string, want netip.Addr) {
		t.Helper()
		time.Sleep(2 * time.Millisecond)
		expired, err := backend.ExpireInactive(ctx, poolID)
		require.NoError(t, err)
		require.Len(t, expired, 1)
		require.Equal(t, want, expired[0].IP)
		got, err := backend.GetAllocation(ctx, want)
		require.NoError(t, err)
		require.Equal(t, ipam.AllocationStatusExpired, got.Status)
	}

	t.Run("small window", func(t *testing.T) {
		backend, _ := newEntityPoolBackend(t)
		pool := entityTestPool("pool-r", "reuse", "10.59.0.0/24")
		pool.RangeStart = netip.MustParseAddr("10.59.0.10")
		pool.RangeEnd = netip.MustParseAddr("10.59.0.12")
		pool.InactivityTimeout = time.Millisecond
		require.NoError(t, backend.CreatePool(ctx, pool))

		first, err := backend.Allocate(ctx, &ipam.AllocationRequest{PoolID: "pool-r", DeviceID: "dev-1"})
		require.NoError(t, err)
		expireAll(t, backend, "pool-r", first.IP)

		again, err := backend.Allocate(ctx, &ipam.AllocationRequest{PoolID: "pool-r", DeviceID: "dev-2"})
		require.NoError(t, err)
		require.Equal(t, first.IP, again.IP, "the expired address is the first free one")
		got, err := backend.GetAllocation(ctx, first.IP)
		require.NoError(t, err)
		require.Equal(t, ipam.AllocationStatusActive, got.Status)
		require.Equal(t, "dev-2", got.DeviceID)
	})

	t.Run("one-address window", func(t *testing.T) {
		backend, _ := newEntityPoolBackend(t)
		pool := entityTestPool("pool-o", "one", "10.60.0.0/24")
		pool.RangeStart = netip.MustParseAddr("10.60.0.10")
		pool.RangeEnd = netip.MustParseAddr("10.60.0.10")
		pool.InactivityTimeout = time.Millisecond
		require.NoError(t, backend.CreatePool(ctx, pool))

		first, err := backend.Allocate(ctx, &ipam.AllocationRequest{PoolID: "pool-o", DeviceID: "dev-1"})
		require.NoError(t, err)
		expireAll(t, backend, "pool-o", first.IP)

		again, err := backend.Allocate(ctx, &ipam.AllocationRequest{PoolID: "pool-o", DeviceID: "dev-2"})
		require.NoError(t, err, "the only address is expired, not taken")
		require.Equal(t, first.IP, again.IP)
		got, err := backend.GetAllocation(ctx, first.IP)
		require.NoError(t, err)
		require.Equal(t, ipam.AllocationStatusActive, got.Status)
		require.Equal(t, "dev-2", got.DeviceID)
	})
}
