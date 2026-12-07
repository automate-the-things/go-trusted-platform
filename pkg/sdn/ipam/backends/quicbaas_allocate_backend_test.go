package backends

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
)

func TestQuicBaaSBackend_EntityAllocate_SavesInStore(t *testing.T) {
	ctx := context.Background()
	backend, client := newEntityPoolBackend(t)
	require.NoError(t, backend.CreatePool(ctx, entityTestPool("pool-a", "alpha", "10.53.0.0/24")))

	first, err := backend.Allocate(ctx, &ipam.AllocationRequest{PoolID: "pool-a", DeviceID: "dev-1"})
	require.NoError(t, err)
	second, err := backend.Allocate(ctx, &ipam.AllocationRequest{PoolID: "pool-a", DeviceID: "dev-2"})
	require.NoError(t, err)
	require.NotEqual(t, first.IP, second.IP)

	got, err := backend.GetAllocation(ctx, first.IP)
	require.NoError(t, err)
	require.Equal(t, "dev-1", got.DeviceID)
	inPool, err := backend.GetAllocationsByPool(ctx, "pool-a")
	require.NoError(t, err)
	require.Len(t, inPool, 2)

	// The allocation is an entity: no raw allocation row is written.
	require.Zero(t, countRows(t, client, entityTypeAllocation))
}

func TestQuicBaaSBackend_EntityAllocate_ConcurrentAddressesUnique(t *testing.T) {
	ctx := context.Background()
	backend, _ := newEntityPoolBackend(t)
	require.NoError(t, backend.CreatePool(ctx, entityTestPool("pool-a", "alpha", "10.54.0.0/24")))

	const workers = 16
	var wg sync.WaitGroup
	results := make([]*ipam.Allocation, workers)
	errs := make([]error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i], errs[i] = backend.Allocate(ctx, &ipam.AllocationRequest{PoolID: "pool-a", DeviceID: fmt.Sprintf("dev-%d", i)})
		}(i)
	}
	wg.Wait()

	seen := map[string]string{}
	for i := 0; i < workers; i++ {
		require.NoError(t, errs[i], "worker %d", i)
		addr := results[i].IP.String()
		require.NotContains(t, seen, addr, "address %s handed out twice", addr)
		seen[addr] = results[i].DeviceID
	}
	inPool, err := backend.GetAllocationsByPool(ctx, "pool-a")
	require.NoError(t, err)
	require.Len(t, inPool, workers)
}

func TestQuicBaaSBackend_EntityAllocateSpecific_OneHolderPerAddress(t *testing.T) {
	ctx := context.Background()
	backend, client := newEntityPoolBackend(t)
	require.NoError(t, backend.CreatePool(ctx, entityTestPool("pool-a", "alpha", "10.55.0.0/24")))
	ip := netip.MustParseAddr("10.55.0.20")

	const workers = 8
	var wg sync.WaitGroup
	errs := make([]error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, errs[i] = backend.AllocateSpecific(ctx, &ipam.AllocationRequest{PoolID: "pool-a", DeviceID: fmt.Sprintf("dev-%d", i), RequestedIP: ip})
		}(i)
	}
	wg.Wait()

	won := 0
	for i := 0; i < workers; i++ {
		if errs[i] == nil {
			won++
			continue
		}
		var conflict *ipam.ErrIPConflict
		require.True(t, errors.As(errs[i], &conflict), "worker %d: %v", i, errs[i])
	}
	require.Equal(t, 1, won, "exactly one request holds the address")

	got, err := backend.GetAllocation(ctx, ip)
	require.NoError(t, err)
	require.Equal(t, ip, got.IP)
	inPool, err := backend.GetAllocationsByPool(ctx, "pool-a")
	require.NoError(t, err)
	require.Len(t, inPool, 1)

	// A released address can be requested again.
	require.NoError(t, backend.Release(ctx, ip))
	again, err := backend.AllocateSpecific(ctx, &ipam.AllocationRequest{PoolID: "pool-a", DeviceID: "dev-new", RequestedIP: ip})
	require.NoError(t, err)
	require.Equal(t, "dev-new", again.DeviceID)

	require.Zero(t, countRows(t, client, entityTypeAllocation))
}

func TestQuicBaaSBackend_EntityDeviceAllocations_ListAndRelease(t *testing.T) {
	ctx := context.Background()
	backend, client := newEntityPoolBackend(t)
	// Page past one DAO page so the listing must follow the pages.
	backend.allocs.pageSize = 2
	require.NoError(t, backend.CreatePool(ctx, entityTestPool("pool-a", "alpha", "10.56.0.0/24")))
	require.NoError(t, backend.CreatePool(ctx, entityTestPool("pool-b", "beta", "10.57.0.0/24")))

	for i, a := range []*ipam.Allocation{
		{IP: netip.MustParseAddr("10.56.0.10"), PoolID: "pool-a", DeviceID: "dev-1"},
		{IP: netip.MustParseAddr("10.56.0.11"), PoolID: "pool-a", DeviceID: "dev-2"},
		{IP: netip.MustParseAddr("10.56.0.12"), PoolID: "pool-a", DeviceID: "dev-1"},
		{IP: netip.MustParseAddr("10.57.0.10"), PoolID: "pool-b", DeviceID: "dev-1"},
		{IP: netip.MustParseAddr("10.57.0.11"), PoolID: "pool-b", DeviceID: "dev-3"},
	} {
		a.Status = ipam.AllocationStatusActive
		require.NoError(t, backend.allocs.create(ctx, a), "allocation %d", i)
	}

	mine, err := backend.GetAllocationsByDevice(ctx, "dev-1")
	require.NoError(t, err)
	require.Len(t, mine, 3)
	for _, a := range mine {
		require.Equal(t, "dev-1", a.DeviceID)
	}
	_, err = backend.GetAllocationsByDevice(ctx, "")
	require.True(t, errors.Is(err, ipam.ErrDeviceIDRequired), "empty device: %v", err)

	released, err := backend.ReleaseByDeviceID(ctx, "dev-1")
	require.NoError(t, err)
	require.Equal(t, 3, released)
	mine, err = backend.GetAllocationsByDevice(ctx, "dev-1")
	require.NoError(t, err)
	require.Empty(t, mine)
	others, err := backend.GetAllocationsByDevice(ctx, "dev-2")
	require.NoError(t, err)
	require.Len(t, others, 1)

	require.Zero(t, countRows(t, client, entityTypeAllocation))
}
