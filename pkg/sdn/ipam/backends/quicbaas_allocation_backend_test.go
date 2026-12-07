package backends

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
)

func TestQuicBaaSBackend_EntityAllocations_ReadsThroughStore(t *testing.T) {
	ctx := context.Background()
	backend, client := newEntityPoolBackend(t)
	require.NotNil(t, backend.allocs, "Store set: allocations live in the entity store")
	require.NoError(t, backend.CreatePool(ctx, entityTestPool("pool-a", "alpha", "10.50.0.0/24")))
	require.NoError(t, backend.CreatePool(ctx, entityTestPool("pool-b", "beta", "10.51.0.0/24")))

	a1 := &ipam.Allocation{IP: netip.MustParseAddr("10.50.0.10"), PoolID: "pool-a", DeviceID: "dev-1", Status: ipam.AllocationStatusActive}
	a2 := &ipam.Allocation{IP: netip.MustParseAddr("10.50.0.11"), PoolID: "pool-a", DeviceID: "dev-2", Status: ipam.AllocationStatusActive}
	b1 := &ipam.Allocation{IP: netip.MustParseAddr("10.51.0.10"), PoolID: "pool-b", DeviceID: "dev-3", Status: ipam.AllocationStatusActive}
	for _, a := range []*ipam.Allocation{a1, a2, b1} {
		require.NoError(t, backend.allocs.create(ctx, a))
	}

	got, err := backend.GetAllocation(ctx, a1.IP)
	require.NoError(t, err)
	require.Equal(t, "dev-1", got.DeviceID)
	require.Equal(t, "pool-a", got.PoolID)

	_, err = backend.GetAllocation(ctx, netip.MustParseAddr("10.50.0.99"))
	require.True(t, errors.Is(err, ipam.ErrAllocationNotFound), "free address: %v", err)
	_, err = backend.GetAllocation(ctx, netip.Addr{})
	require.True(t, errors.Is(err, ipam.ErrInvalidIP), "invalid address: %v", err)

	inA, err := backend.GetAllocationsByPool(ctx, "pool-a")
	require.NoError(t, err)
	require.Len(t, inA, 2)
	devices := map[string]bool{}
	for _, a := range inA {
		require.Equal(t, "pool-a", a.PoolID)
		devices[a.DeviceID] = true
	}
	require.Equal(t, map[string]bool{"dev-1": true, "dev-2": true}, devices)

	inB, err := backend.GetAllocationsByPool(ctx, "pool-b")
	require.NoError(t, err)
	require.Len(t, inB, 1)

	_, err = backend.GetAllocationsByPool(ctx, "")
	require.True(t, errors.Is(err, ipam.ErrInvalidPoolID), "empty pool ID: %v", err)

	// The reads go through the PoolID index: no raw allocation row exists.
	require.Zero(t, countRows(t, client, entityTypeAllocation))
}

// TestQuicBaaSBackend_NoStore_ByDeviceRefused: the legacy raw-KV scan of
// allocation rows is retired for the by-device reads. A backend built
// without an entity store refuses them rather than reading rows that
// MigrateLegacy has not yet moved into the store.
func TestQuicBaaSBackend_NoStore_ByDeviceRefused(t *testing.T) {
	ctx := context.Background()
	client := NewMockQuicBaaSClient()
	backend, err := NewQuicBaaSBackend(client, nil)
	require.NoError(t, err)
	seedRawPool(t, client, entityTestPool("pool-raw", "raw", "10.52.0.0/24"))
	seedLegacyIPAM(t, client, nil, []*ipam.Allocation{{
		ID: "alloc-raw", PoolID: "pool-raw", DeviceID: "dev-raw",
		IP: netip.MustParseAddr("10.52.0.10"), Status: ipam.AllocationStatusActive,
	}})

	_, err = backend.GetAllocationsByDevice(ctx, "dev-raw")
	require.True(t, errors.Is(err, ipam.ErrBackendUnavailable), "by-device read without a store: %v", err)
	_, err = backend.ReleaseByDeviceID(ctx, "dev-raw")
	require.True(t, errors.Is(err, ipam.ErrBackendUnavailable), "by-device release without a store: %v", err)
}

// TestQuicBaaSBackend_NoStore_AllocateRefused: the raw-KV allocate paths,
// which wrote the pool record and then a raw allocation row as two
// non-atomic Puts, are retired. A backend built without an entity store
// refuses Allocate and AllocateSpecific and writes nothing: no allocation
// row, and the raw pool record keeps its counters.
func TestQuicBaaSBackend_NoStore_AllocateRefused(t *testing.T) {
	ctx := context.Background()
	client := NewMockQuicBaaSClient()
	backend, err := NewQuicBaaSBackend(client, nil)
	require.NoError(t, err)
	seedRawPool(t, client, entityTestPool("pool-raw", "raw", "10.57.0.0/24"))
	before, err := backend.GetPool(ctx, "pool-raw")
	require.NoError(t, err)

	alloc, err := backend.Allocate(ctx, &ipam.AllocationRequest{PoolID: "pool-raw", DeviceID: "dev-1"})
	require.Nil(t, alloc)
	require.True(t, errors.Is(err, ipam.ErrBackendUnavailable), "allocate without a store: %v", err)

	alloc, err = backend.AllocateSpecific(ctx, &ipam.AllocationRequest{
		PoolID: "pool-raw", DeviceID: "dev-1", RequestedIP: netip.MustParseAddr("10.57.0.20"),
	})
	require.Nil(t, alloc)
	require.True(t, errors.Is(err, ipam.ErrBackendUnavailable), "allocate-specific without a store: %v", err)

	require.Zero(t, countRows(t, client, entityTypeAllocation))
	after, err := backend.GetPool(ctx, "pool-raw")
	require.NoError(t, err)
	require.Equal(t, before.AllocatedIPs, after.AllocatedIPs)
	require.Equal(t, before.AvailableIPs, after.AvailableIPs)

	// Argument checks still come first.
	_, err = backend.Allocate(ctx, nil)
	require.ErrorIs(t, err, ipam.ErrPoolIDRequired)
	_, err = backend.AllocateSpecific(ctx, &ipam.AllocationRequest{PoolID: "pool-raw", DeviceID: "dev-1"})
	require.ErrorIs(t, err, ipam.ErrInvalidIP)
}

// TestQuicBaaSBackend_NoStore_ReleaseRenewExpireRefused: the raw-KV
// release, renew and expire writes of allocation rows (and the pool counter
// writes beside them) are retired. A backend built without an entity store
// refuses all three and leaves the legacy allocation row and the raw pool
// record for MigrateLegacy as they were.
func TestQuicBaaSBackend_NoStore_ReleaseRenewExpireRefused(t *testing.T) {
	ctx := context.Background()
	client := NewMockQuicBaaSClient()
	backend, err := NewQuicBaaSBackend(client, nil)
	require.NoError(t, err)
	seedRawPool(t, client, entityTestPool("pool-raw", "raw", "10.58.0.0/24"))
	ip := netip.MustParseAddr("10.58.0.10")
	lastSeen := time.Now().Add(-365 * 24 * time.Hour)
	seedLegacyIPAM(t, client, nil, []*ipam.Allocation{{
		ID: "alloc-raw", PoolID: "pool-raw", DeviceID: "dev-raw", IP: ip,
		Status: ipam.AllocationStatusActive, LastSeen: lastSeen,
	}})
	before, err := backend.GetPool(ctx, "pool-raw")
	require.NoError(t, err)

	err = backend.Release(ctx, ip)
	require.True(t, errors.Is(err, ipam.ErrBackendUnavailable), "release without a store: %v", err)
	err = backend.Renew(ctx, ip)
	require.True(t, errors.Is(err, ipam.ErrBackendUnavailable), "renew without a store: %v", err)
	expired, err := backend.ExpireInactive(ctx, "pool-raw")
	require.Empty(t, expired)
	require.True(t, errors.Is(err, ipam.ErrBackendUnavailable), "expire without a store: %v", err)

	got, err := backend.GetAllocation(ctx, ip)
	require.NoError(t, err)
	require.Equal(t, ipam.AllocationStatusActive, got.Status)
	require.True(t, got.LastSeen.Equal(lastSeen), "last seen moved: %v", got.LastSeen)
	after, err := backend.GetPool(ctx, "pool-raw")
	require.NoError(t, err)
	require.Equal(t, before.AllocatedIPs, after.AllocatedIPs)
	require.Equal(t, before.AvailableIPs, after.AvailableIPs)

	// Argument checks still come first.
	require.ErrorIs(t, backend.Release(ctx, netip.Addr{}), ipam.ErrInvalidIP)
	require.ErrorIs(t, backend.Renew(ctx, netip.Addr{}), ipam.ErrInvalidIP)
}

func TestQuicBaaSBackend_EntityRelease_FreesAddress(t *testing.T) {
	ctx := context.Background()
	backend, client := newEntityPoolBackend(t)
	require.NoError(t, backend.CreatePool(ctx, entityTestPool("pool-a", "alpha", "10.52.0.0/24")))

	ip := netip.MustParseAddr("10.52.0.10")
	other := netip.MustParseAddr("10.52.0.11")
	require.NoError(t, backend.allocs.create(ctx, &ipam.Allocation{IP: ip, PoolID: "pool-a", DeviceID: "dev-1", Status: ipam.AllocationStatusActive}))
	require.NoError(t, backend.allocs.create(ctx, &ipam.Allocation{IP: other, PoolID: "pool-a", DeviceID: "dev-2", Status: ipam.AllocationStatusActive}))

	require.NoError(t, backend.Release(ctx, ip))

	// A released address keeps no allocation record.
	_, err := backend.GetAllocation(ctx, ip)
	require.True(t, errors.Is(err, ipam.ErrAllocationNotFound), "released address: %v", err)
	left, err := backend.GetAllocationsByPool(ctx, "pool-a")
	require.NoError(t, err)
	require.Len(t, left, 1)
	require.Equal(t, "dev-2", left[0].DeviceID)

	// A second release finds nothing to free.
	err = backend.Release(ctx, ip)
	require.True(t, errors.Is(err, ipam.ErrAllocationNotFound), "second release: %v", err)
	err = backend.Release(ctx, netip.Addr{})
	require.True(t, errors.Is(err, ipam.ErrInvalidIP), "invalid address: %v", err)

	// The freed address can be handed out again.
	require.NoError(t, backend.allocs.create(ctx, &ipam.Allocation{IP: ip, PoolID: "pool-a", DeviceID: "dev-3", Status: ipam.AllocationStatusActive}))
	got, err := backend.GetAllocation(ctx, ip)
	require.NoError(t, err)
	require.Equal(t, "dev-3", got.DeviceID)

	require.Zero(t, countRows(t, client, entityTypeAllocation))
}

// TestQuicBaaSBackend_EntityDeletePool_DropsAllocations checks that deleting
// a pool on the entity store also deletes its expired allocation entities, so
// no record of the pool is left and its addresses are free for a new pool on
// the same CIDR.
func TestQuicBaaSBackend_EntityDeletePool_DropsAllocations(t *testing.T) {
	ctx := context.Background()
	backend, client := newEntityPoolBackend(t)
	require.NoError(t, backend.CreatePool(ctx, entityTestPool("pool-a", "alpha", "10.53.0.0/24")))
	require.NoError(t, backend.CreatePool(ctx, entityTestPool("pool-b", "beta", "10.54.0.0/24")))

	ip := netip.MustParseAddr("10.53.0.10")
	kept := netip.MustParseAddr("10.54.0.10")
	require.NoError(t, backend.allocs.create(ctx, &ipam.Allocation{IP: ip, PoolID: "pool-a", DeviceID: "dev-1", Status: ipam.AllocationStatusExpired}))
	require.NoError(t, backend.allocs.create(ctx, &ipam.Allocation{IP: kept, PoolID: "pool-b", DeviceID: "dev-2", Status: ipam.AllocationStatusActive}))

	require.NoError(t, backend.DeletePool(ctx, "pool-a"))

	_, err := backend.GetAllocation(ctx, ip)
	require.True(t, errors.Is(err, ipam.ErrAllocationNotFound), "allocation of the deleted pool: %v", err)
	other, err := backend.GetAllocation(ctx, kept)
	require.NoError(t, err)
	require.Equal(t, "pool-b", other.PoolID)

	// A new pool on the same CIDR can hand the address out again.
	require.NoError(t, backend.CreatePool(ctx, entityTestPool("pool-c", "gamma", "10.53.0.0/24")))
	require.NoError(t, backend.allocs.create(ctx, &ipam.Allocation{IP: ip, PoolID: "pool-c", DeviceID: "dev-3", Status: ipam.AllocationStatusActive}))

	require.Zero(t, countRows(t, client, entityTypeAllocation))
}
