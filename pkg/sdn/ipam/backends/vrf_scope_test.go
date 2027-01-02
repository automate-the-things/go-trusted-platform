// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package backends

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
)

const vrfTestCIDR = "198.18.0.0/24"

func vrfPool(id, vrf, cidr string) *ipam.Pool {
	return &ipam.Pool{ID: id, Name: id, VRF: vrf, CIDR: netip.MustParsePrefix(cidr)}
}

func newVRFQuicBaaSBackend(t *testing.T) (*QuicBaaSBackend, *MockQuicBaaSClient) {
	t.Helper()
	client := NewMockQuicBaaSClient()
	backend, err := NewQuicBaaSBackend(client, nil)
	require.NoError(t, err)
	return backend, client
}

// forEachVRFBackend runs one test against both backends.
func forEachVRFBackend(t *testing.T, run func(t *testing.T, backend ipam.Allocator)) {
	t.Helper()
	t.Run("memory", func(t *testing.T) { run(t, NewMemoryBackend()) })
	t.Run("quicbaas", func(t *testing.T) {
		backend, _ := newVRFQuicBaaSBackend(t)
		run(t, backend)
	})
}

// assertOverlapInSameVRFRefused creates a pool in tenant-a and verifies that
// every overlapping CIDR is refused there and nothing of it is stored.
func assertOverlapInSameVRFRefused(t *testing.T, backend ipam.Allocator) {
	t.Helper()
	ctx := context.Background()
	require.NoError(t, backend.CreatePool(ctx, vrfPool("base", "tenant-a", vrfTestCIDR)))

	for _, tc := range []struct{ name, cidr string }{
		{"same CIDR", vrfTestCIDR},
		{"inside", "198.18.0.128/25"},
		{"around", "198.18.0.0/16"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := backend.CreatePool(ctx, vrfPool("other", "tenant-a", tc.cidr))
			require.ErrorIs(t, err, ipam.ErrPoolCIDROverlaps)
			_, err = backend.GetPool(ctx, "other")
			assert.ErrorIs(t, err, ipam.ErrPoolNotFound)
		})
	}
	require.NoError(t, backend.CreatePool(ctx, vrfPool("beside", "tenant-a", "198.18.1.0/24")),
		"a disjoint pool of the same VRF is accepted")
}

// assertUpdateOverlapScopedByVRF verifies that an update moves a pool only
// into a VRF where nothing overlaps it, and never while it holds addresses.
func assertUpdateOverlapScopedByVRF(t *testing.T, backend ipam.Allocator) {
	t.Helper()
	ctx := context.Background()
	require.NoError(t, backend.CreatePool(ctx, vrfPool("a", "tenant-a", vrfTestCIDR)))
	require.NoError(t, backend.CreatePool(ctx, vrfPool("b", "tenant-b", "198.18.0.0/25")))

	// Overlaps in other VRFs do not hold back an update in its own.
	update := vrfPool("b", "tenant-b", "198.18.0.0/25")
	update.Description = "changed"
	require.NoError(t, backend.UpdatePool(ctx, update))

	// Into the VRF of the overlapping pool: refused, also with a rename,
	// and nothing changes.
	bad := vrfPool("b", "tenant-a", "198.18.0.0/25")
	bad.Name = "renamed"
	require.ErrorIs(t, backend.UpdatePool(ctx, bad), ipam.ErrPoolCIDROverlaps)
	got, err := backend.GetPoolByName(ctx, "b")
	require.NoError(t, err)
	assert.Equal(t, "tenant-b", got.VRF)
	_, err = backend.GetPoolByName(ctx, "renamed")
	require.ErrorIs(t, err, ipam.ErrPoolNotFound)

	// While the pool holds an address its VRF is fixed.
	alloc, err := backend.Allocate(ctx, &ipam.AllocationRequest{PoolID: "b", DeviceID: "dev-b"})
	require.NoError(t, err)
	require.ErrorIs(t, backend.UpdatePool(ctx, vrfPool("b", "", "198.18.0.0/25")), ipam.ErrPoolHasAllocations)
	n, err := backend.ReleaseByDeviceID(ctx, "dev-b")
	require.NoError(t, err)
	require.Equal(t, 1, n)

	// Into the platform scope, which is free: accepted, and both the CIDR
	// lookup and the overlap rule follow the pool.
	require.NoError(t, backend.UpdatePool(ctx, vrfPool("b", "", "198.18.0.0/25")))
	got, err = backend.GetPoolByCIDR(ctx, netip.MustParsePrefix("198.18.0.0/25"))
	require.NoError(t, err)
	assert.Equal(t, "b", got.ID)
	require.NoError(t, backend.CreatePool(ctx, vrfPool("c", "tenant-b", "198.18.0.0/25")),
		"the VRF the pool left is free again")
	require.ErrorIs(t, backend.CreatePool(ctx, vrfPool("d", "", "198.18.0.0/26")), ipam.ErrPoolCIDROverlaps)

	// The released record of the old VRF did not stay behind.
	allocs, err := backend.GetAllocationsByPool(ctx, "b")
	require.NoError(t, err)
	assert.Empty(t, allocs)
	again, err := backend.Allocate(ctx, &ipam.AllocationRequest{PoolID: "b", DeviceID: "dev-b"})
	require.NoError(t, err)
	assert.Equal(t, alloc.IP, again.IP)
	held, err := backend.GetAllocation(ctx, again.IP)
	require.NoError(t, err)
	assert.Equal(t, again.ID, held.ID)

	// Out of the platform scope: its CIDR lookup no longer answers.
	require.NoError(t, backend.Release(ctx, again.IP))
	require.NoError(t, backend.UpdatePool(ctx, vrfPool("b", "tenant-c", "198.18.0.0/25")))
	_, err = backend.GetPoolByCIDR(ctx, netip.MustParsePrefix("198.18.0.0/25"))
	require.ErrorIs(t, err, ipam.ErrPoolNotFound)
}

func TestMemoryBackend_CreatePool_OverlapInSameVRFRefused(t *testing.T) {
	assertOverlapInSameVRFRefused(t, NewMemoryBackend())
}

func TestMemoryBackend_CreatePool_SameCIDRInTwoVRFs(t *testing.T) {
	ctx := context.Background()
	backend := NewMemoryBackend()
	cidr := netip.MustParsePrefix(vrfTestCIDR)
	require.NoError(t, backend.CreatePool(ctx, vrfPool("a", "tenant-a", vrfTestCIDR)))
	require.NoError(t, backend.CreatePool(ctx, vrfPool("b", "tenant-b", vrfTestCIDR)))

	_, err := backend.GetPoolByCIDR(ctx, cidr)
	require.ErrorIs(t, err, ipam.ErrPoolNotFound, "the CIDR lookup answers the empty VRF only")
	require.NoError(t, backend.CreatePool(ctx, vrfPool("platform", "", vrfTestCIDR)))
	got, err := backend.GetPoolByCIDR(ctx, cidr)
	require.NoError(t, err)
	assert.Equal(t, "platform", got.ID)

	// Deleting one leaves the CIDR taken in the other VRFs.
	require.NoError(t, backend.DeletePool(ctx, "a"))
	got, err = backend.GetPoolByCIDR(ctx, cidr)
	require.NoError(t, err)
	assert.Equal(t, "platform", got.ID)
	require.ErrorIs(t, backend.CreatePool(ctx, vrfPool("b2", "tenant-b", vrfTestCIDR)), ipam.ErrPoolCIDROverlaps)
	require.NoError(t, backend.CreatePool(ctx, vrfPool("a2", "tenant-a", vrfTestCIDR)))
}

func TestMemoryBackend_CreatePool_EmptyVRFUnchanged(t *testing.T) {
	ctx := context.Background()
	backend := NewMemoryBackend()
	require.NoError(t, backend.CreatePool(ctx, vrfPool("base", "", vrfTestCIDR)))

	require.ErrorIs(t, backend.CreatePool(ctx, vrfPool("same", "", vrfTestCIDR)), ipam.ErrPoolAlreadyExists)
	require.ErrorIs(t, backend.CreatePool(ctx, vrfPool("inside", "", "198.18.0.0/25")), ipam.ErrPoolCIDROverlaps)
	got, err := backend.GetPoolByCIDR(ctx, netip.MustParsePrefix(vrfTestCIDR))
	require.NoError(t, err)
	assert.Equal(t, "base", got.ID)
	assert.Empty(t, got.VRF)
}

func TestMemoryBackend_UpdatePool_OverlapScopedByVRF(t *testing.T) {
	assertUpdateOverlapScopedByVRF(t, NewMemoryBackend())
}

func TestQuicBaaSBackend_CreatePool_OverlapScopedByVRF(t *testing.T) {
	ctx := context.Background()
	backend, _ := newVRFQuicBaaSBackend(t)
	assertOverlapInSameVRFRefused(t, backend)

	require.NoError(t, backend.CreatePool(ctx, vrfPool("b", "tenant-b", vrfTestCIDR)))
	cidr := netip.MustParsePrefix(vrfTestCIDR)
	_, err := backend.GetPoolByCIDR(ctx, cidr)
	require.ErrorIs(t, err, ipam.ErrPoolNotFound, "the CIDR lookup answers the empty VRF only")

	require.NoError(t, backend.CreatePool(ctx, vrfPool("platform", "", vrfTestCIDR)))
	require.NoError(t, backend.DeletePool(ctx, "b"))
	got, err := backend.GetPoolByCIDR(ctx, cidr)
	require.NoError(t, err)
	assert.Equal(t, "platform", got.ID)
}

func TestQuicBaaSBackend_UpdatePool_OverlapScopedByVRF(t *testing.T) {
	backend, _ := newVRFQuicBaaSBackend(t)
	assertUpdateOverlapScopedByVRF(t, backend)
}

// TestQuicBaaSBackend_UpdatePool_FailedMoveKeepsIndex verifies that a move
// whose pool write fails leaves the CIDR lookup and the records of released
// addresses as they were, and that the move can be repeated.
func TestQuicBaaSBackend_UpdatePool_FailedMoveKeepsIndex(t *testing.T) {
	ctx := context.Background()
	backend, client := newIndexDriftBackend(t)
	require.NoError(t, backend.CreatePool(ctx, vrfPool("a", "tenant-a", vrfTestCIDR)))
	alloc, err := backend.Allocate(ctx, &ipam.AllocationRequest{PoolID: "a", DeviceID: "dev"})
	require.NoError(t, err)
	released, err := backend.ReleaseByDeviceID(ctx, "dev")
	require.NoError(t, err)
	require.Equal(t, 1, released)
	client.failPool.Store(true)
	require.Error(t, backend.UpdatePool(ctx, vrfPool("a", "", vrfTestCIDR)))
	client.failPool.Store(false)

	assertNoIndexRow(t, client, driftCIDRKey(vrfTestCIDR))
	got, err := backend.GetPool(ctx, "a")
	require.NoError(t, err)
	assert.Equal(t, "tenant-a", got.VRF)
	allocs, err := backend.GetAllocationsByPool(ctx, "a")
	require.NoError(t, err)
	require.Len(t, allocs, 1, "the record of the released address is kept")
	assert.Equal(t, alloc.ID, allocs[0].ID)
	assert.Equal(t, ipam.AllocationStatusReleased, allocs[0].Status)

	require.NoError(t, backend.UpdatePool(ctx, vrfPool("a", "", vrfTestCIDR)))
	allocs, err = backend.GetAllocationsByPool(ctx, "a")
	require.NoError(t, err)
	assert.Empty(t, allocs)
}

// TestQuicBaaSBackend_UpdatePool_MoveStoredWhenCleanupFails verifies that a
// record the move could not delete neither fails the stored move nor holds
// its address in either VRF.
func TestQuicBaaSBackend_UpdatePool_MoveStoredWhenCleanupFails(t *testing.T) {
	ctx := context.Background()
	backend, client := newVRFQuicBaaSBackend(t)
	require.NoError(t, backend.CreatePool(ctx, vrfPool("a", "tenant-a", vrfTestCIDR)))
	addr := netip.MustParseAddr("198.18.0.10")
	req := &ipam.AllocationRequest{PoolID: "a", DeviceID: "dev", RequestedIP: addr}
	_, err := backend.AllocateSpecific(ctx, req)
	require.NoError(t, err)
	_, err = backend.ReleaseByDeviceID(ctx, "dev")
	require.NoError(t, err)

	client.SetDeleteError(errors.New("delete failure"))
	require.NoError(t, backend.UpdatePool(ctx, vrfPool("a", "tenant-b", vrfTestCIDR)))
	client.SetDeleteError(nil)

	got, err := backend.GetPool(ctx, "a")
	require.NoError(t, err)
	assert.Equal(t, "tenant-b", got.VRF)
	_, err = backend.AllocateSpecific(ctx, req)
	require.NoError(t, err)
	require.NoError(t, backend.CreatePool(ctx, vrfPool("b", "tenant-a", vrfTestCIDR)))
	_, err = backend.AllocateSpecific(ctx, &ipam.AllocationRequest{PoolID: "b", DeviceID: "dev-b", RequestedIP: addr})
	require.NoError(t, err)
}

// TestQuicBaaSBackend_Allocate_PoolNotMovedUntilStored parks an allocation
// before its record is written and verifies that its pool is not moved to
// another VRF in the meantime.
func TestQuicBaaSBackend_Allocate_PoolNotMovedUntilStored(t *testing.T) {
	ctx := context.Background()
	addr := netip.MustParseAddr("198.18.0.10")
	for name, allocate := range map[string]func(*QuicBaaSBackend) error{
		"next": func(b *QuicBaaSBackend) error {
			_, err := b.Allocate(ctx, &ipam.AllocationRequest{PoolID: "a", DeviceID: "dev"})
			return err
		},
		"specific": func(b *QuicBaaSBackend) error {
			_, err := b.AllocateSpecific(ctx, &ipam.AllocationRequest{PoolID: "a", DeviceID: "dev", RequestedIP: addr})
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			client := newPausingClient(func(op, entityType string) bool {
				return op == "put" && entityType == entityTypeAllocation
			})
			backend, err := NewQuicBaaSBackend(client, nil)
			require.NoError(t, err)
			require.NoError(t, backend.CreatePool(ctx, vrfPool("a", "tenant-a", vrfTestCIDR)))

			allocErr, moveErr := runDuringPause(t, client,
				func() error { return allocate(backend) },
				func() error { return backend.UpdatePool(ctx, vrfPool("a", "tenant-b", vrfTestCIDR)) })
			require.NoError(t, allocErr)
			require.ErrorIs(t, moveErr, ipam.ErrPoolHasAllocations)

			got, err := backend.GetPool(ctx, "a")
			require.NoError(t, err)
			assert.Equal(t, "tenant-a", got.VRF)
			released, err := backend.ReleaseByDeviceID(ctx, "dev")
			require.NoError(t, err)
			assert.Equal(t, 1, released, "the allocation is found in the VRF of its pool")
		})
	}
}

func TestQuicBaaSBackend_Pool_VRFRoundTrip(t *testing.T) {
	ctx := context.Background()
	backend, client := newVRFQuicBaaSBackend(t)

	require.NoError(t, backend.CreatePool(ctx, vrfPool("a", "tenant-a", vrfTestCIDR)))
	got, err := backend.GetPool(ctx, "a")
	require.NoError(t, err)
	assert.Equal(t, "tenant-a", got.VRF)
	got, err = backend.GetPoolByName(ctx, "a")
	require.NoError(t, err)
	assert.Equal(t, "tenant-a", got.VRF)

	// A pool of the empty VRF is stored without the field, as before.
	require.NoError(t, backend.CreatePool(ctx, vrfPool("platform", "", "198.18.1.0/24")))
	data, found, err := client.Get(ctx, entityTypePool, stringToID("platform"))
	require.NoError(t, err)
	require.True(t, found)
	var fields map[string]any
	require.NoError(t, json.Unmarshal(data, &fields))
	assert.NotContains(t, fields, "vrf")

	// So a record written before the field existed reads as the empty VRF.
	got, err = backend.GetPool(ctx, "platform")
	require.NoError(t, err)
	assert.Empty(t, got.VRF)
	require.ErrorIs(t, backend.CreatePool(ctx, vrfPool("x", "", "198.18.1.0/25")), ipam.ErrPoolCIDROverlaps)
}

// TestQuicBaaSBackend_Allocation_EmptyVRFKeyUnchanged verifies that an
// allocation of a pool without a VRF stays under the key that names the
// address alone, and that a record found there is read.
func TestQuicBaaSBackend_Allocation_EmptyVRFKeyUnchanged(t *testing.T) {
	ctx := context.Background()
	backend, client := newVRFQuicBaaSBackend(t)
	require.NoError(t, backend.CreatePool(ctx, vrfPool("platform", "", vrfTestCIDR)))
	alloc, err := backend.Allocate(ctx, &ipam.AllocationRequest{PoolID: "platform", DeviceID: "dev"})
	require.NoError(t, err)
	_, found, err := client.Get(ctx, entityTypeAllocation, stringToID(alloc.IP.String()))
	require.NoError(t, err)
	assert.True(t, found)

	old := &ipam.Allocation{
		ID: "old", PoolID: "platform", DeviceID: "old-dev",
		IP: netip.MustParseAddr("198.18.0.77"), Status: ipam.AllocationStatusActive,
	}
	data, err := json.Marshal(old)
	require.NoError(t, err)
	require.NoError(t, client.Put(ctx, entityTypeAllocation, stringToID("198.18.0.77"), data))
	got, err := backend.GetAllocation(ctx, old.IP)
	require.NoError(t, err)
	assert.Equal(t, "old", got.ID)
	require.NoError(t, backend.Release(ctx, old.IP))
}

// TestBackends_AllocationsScopedByVRF verifies that the same address held in
// two VRFs and in the platform scope is three independent allocations.
func TestBackends_AllocationsScopedByVRF(t *testing.T) {
	addr := netip.MustParseAddr("198.18.0.10")

	// setup allocates addr in all three pools.
	setup := func(t *testing.T, backend ipam.Allocator) {
		t.Helper()
		ctx := context.Background()
		for id, vrf := range map[string]string{"a": "tenant-a", "b": "tenant-b", "platform": ""} {
			pool := vrfPool(id, vrf, vrfTestCIDR)
			pool.InactivityTimeout = time.Nanosecond
			require.NoError(t, backend.CreatePool(ctx, pool))
			_, err := backend.AllocateSpecific(ctx, &ipam.AllocationRequest{
				PoolID: id, DeviceID: "dev-" + id, RequestedIP: addr,
			})
			require.NoError(t, err, "pool %s", id)
		}
	}
	// active asserts which pools still hold addr, by pool and by device.
	active := func(t *testing.T, backend ipam.Allocator, want ...string) {
		t.Helper()
		ctx := context.Background()
		for _, id := range []string{"a", "b", "platform"} {
			allocs, err := backend.GetAllocationsByPool(ctx, id)
			if err != nil {
				require.ErrorIs(t, err, ipam.ErrPoolNotFound)
			}
			byDevice, err := backend.GetAllocationsByDevice(ctx, "dev-"+id)
			require.NoError(t, err)
			held := len(allocs) == 1 && allocs[0].IP == addr && allocs[0].Status == ipam.AllocationStatusActive
			heldByDevice := len(byDevice) == 1 && byDevice[0].PoolID == id &&
				byDevice[0].Status == ipam.AllocationStatusActive
			assert.Equal(t, held, heldByDevice, "pool %s: the lookups by pool and by device agree", id)
			if held {
				assert.Contains(t, want, id, "pool %s holds the address", id)
			} else {
				assert.NotContains(t, want, id, "pool %s lost the address", id)
			}
		}
	}

	for _, tc := range []struct {
		name string
		act  func(t *testing.T, backend ipam.Allocator)
		want []string
	}{
		{"allocate", func(t *testing.T, backend ipam.Allocator) {}, []string{"a", "b", "platform"}},
		{"taken address refused in its own VRF", func(t *testing.T, backend ipam.Allocator) {
			_, err := backend.AllocateSpecific(context.Background(), &ipam.AllocationRequest{
				PoolID: "a", DeviceID: "thief", RequestedIP: addr,
			})
			var conflict *ipam.ErrIPConflict
			require.ErrorAs(t, err, &conflict)
			assert.Equal(t, "dev-a", conflict.DeviceID)
		}, []string{"a", "b", "platform"}},
		{"by address is the platform scope", func(t *testing.T, backend ipam.Allocator) {
			ctx := context.Background()
			got, err := backend.GetAllocation(ctx, addr)
			require.NoError(t, err)
			assert.Equal(t, "platform", got.PoolID)
			require.NoError(t, backend.Renew(ctx, addr))
			require.NoError(t, backend.Release(ctx, addr))
			require.ErrorIs(t, backend.Release(ctx, addr), ipam.ErrAllocationReleased)
		}, []string{"a", "b"}},
		{"release by device", func(t *testing.T, backend ipam.Allocator) {
			n, err := backend.ReleaseByDeviceID(context.Background(), "dev-a")
			require.NoError(t, err)
			assert.Equal(t, 1, n)
		}, []string{"b", "platform"}},
		{"expire", func(t *testing.T, backend ipam.Allocator) {
			<-time.After(time.Millisecond)
			expired, err := backend.ExpireInactive(context.Background(), "b")
			require.NoError(t, err)
			assert.Len(t, expired, 1)
		}, []string{"a", "platform"}},
		{"delete pool", func(t *testing.T, backend ipam.Allocator) {
			ctx := context.Background()
			_, err := backend.ReleaseByDeviceID(ctx, "dev-a")
			require.NoError(t, err)
			require.NoError(t, backend.DeletePool(ctx, "a"))
			left, err := backend.GetAllocationsByDevice(ctx, "dev-a")
			require.NoError(t, err)
			assert.Empty(t, left, "the pool's records go with it")
		}, []string{"b", "platform"}},
		{"address free again after release", func(t *testing.T, backend ipam.Allocator) {
			ctx := context.Background()
			_, err := backend.ReleaseByDeviceID(ctx, "dev-a")
			require.NoError(t, err)
			_, err = backend.AllocateSpecific(ctx, &ipam.AllocationRequest{
				PoolID: "a", DeviceID: "dev-a", RequestedIP: addr,
			})
			require.NoError(t, err)
		}, []string{"a", "b", "platform"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			forEachVRFBackend(t, func(t *testing.T, backend ipam.Allocator) {
				synctest.Test(t, func(t *testing.T) {
					setup(t, backend)
					tc.act(t, backend)
					active(t, backend, tc.want...)
					for _, id := range tc.want {
						stats, err := backend.GetPoolStats(context.Background(), id)
						require.NoError(t, err)
						assert.Equal(t, uint64(1), stats.AllocatedIPs, "pool %s", id)
					}
				})
			})
		})
	}
}

// TestMemoryBackend_ReservationsScopedByVRF verifies that a reservation in
// one VRF neither blocks nor is undone by one of another.
func TestMemoryBackend_ReservationsScopedByVRF(t *testing.T) {
	ctx := context.Background()
	addr := netip.MustParseAddr("198.18.0.10")
	backend := NewMemoryBackend()
	for id, vrf := range map[string]string{"a": "tenant-a", "platform": ""} {
		require.NoError(t, backend.CreatePool(ctx, vrfPool(id, vrf, vrfTestCIDR)))
		require.NoError(t, backend.Reserve(ctx, id, addr, id))
		require.ErrorIs(t, backend.Reserve(ctx, id, addr, id), ipam.ErrIPAlreadyAllocated)
	}
	require.ErrorIs(t, backend.UpdatePool(ctx, vrfPool("a", "tenant-c", vrfTestCIDR)), ipam.ErrPoolHasAllocations)
	require.NoError(t, backend.Unreserve(ctx, addr))

	reserved, err := backend.ListReservations(ctx, "platform")
	require.NoError(t, err)
	assert.Empty(t, reserved)
	reserved, err = backend.ListReservations(ctx, "a")
	require.NoError(t, err)
	require.Len(t, reserved, 1)
	assert.Equal(t, addr, reserved[0].IP)
}

// TestMemoryBackend_UnreserveInPool removes the reservation of a pool with a
// VRF and keeps the platform's reservation of the same address.
func TestMemoryBackend_UnreserveInPool(t *testing.T) {
	ctx := context.Background()
	addr := netip.MustParseAddr("198.18.0.10")
	backend := NewMemoryBackend()
	require.NoError(t, backend.CreatePool(ctx, vrfPool("a", "tenant-a", vrfTestCIDR)))
	require.NoError(t, backend.CreatePool(ctx, vrfPool("a2", "tenant-a", "198.18.1.0/24")))
	require.NoError(t, backend.CreatePool(ctx, vrfPool("platform", "", vrfTestCIDR)))
	require.NoError(t, backend.Reserve(ctx, "a", addr, "tenant"))
	require.ErrorIs(t, backend.Unreserve(ctx, addr), ipam.ErrAllocationNotFound, "an address alone is the platform's")
	require.NoError(t, backend.Reserve(ctx, "platform", addr, "platform"))

	require.ErrorIs(t, backend.UnreserveInPool(ctx, "a", netip.Addr{}), ipam.ErrInvalidIP)
	require.ErrorIs(t, backend.UnreserveInPool(ctx, "none", addr), ipam.ErrPoolNotFound)
	require.ErrorIs(t, backend.UnreserveInPool(ctx, "a2", addr), ipam.ErrAllocationNotFound, "another pool of the VRF")
	require.NoError(t, backend.UnreserveInPool(ctx, "a", addr))
	require.ErrorIs(t, backend.UnreserveInPool(ctx, "a", addr), ipam.ErrAllocationNotFound)

	for id, want := range map[string]int{"a": 0, "platform": 1} {
		reserved, err := backend.ListReservations(ctx, id)
		require.NoError(t, err)
		assert.Lenf(t, reserved, want, "pool %s", id)
		pool, err := backend.GetPool(ctx, id)
		require.NoError(t, err)
		assert.Equalf(t, uint64(want), pool.AllocatedIPs, "pool %s", id)
	}

	// The address is free in the tenant's pool; an allocation is no
	// reservation.
	_, err := backend.AllocateSpecific(ctx, &ipam.AllocationRequest{PoolID: "a", DeviceID: "dev", RequestedIP: addr})
	require.NoError(t, err)
	var status *ipam.ErrInvalidAllocationStatus
	require.ErrorAs(t, backend.UnreserveInPool(ctx, "a", addr), &status)

	require.NoError(t, backend.UnreserveInPool(ctx, "platform", addr))
	require.NoError(t, backend.Close())
	require.ErrorIs(t, backend.UnreserveInPool(ctx, "platform", addr), ipam.ErrBackendUnavailable)
}

// TestQuicBaaSBackend_AllocationWrite_ExcludesDeletePool parks each call that
// writes an allocation before that write and deletes the pool meanwhile: no
// allocation may be reported, or stored, for a pool that is gone.
func TestQuicBaaSBackend_AllocationWrite_ExcludesDeletePool(t *testing.T) {
	ctx := context.Background()
	addr := netip.MustParseAddr("198.18.0.10")
	req := &ipam.AllocationRequest{PoolID: "a", DeviceID: "dev", RequestedIP: addr}
	for _, tc := range []struct {
		name, vrf string
		held      bool // the address is allocated before the call
		act       func(b *QuicBaaSBackend) error
		wantDel   error
	}{
		{"allocate", "tenant-a", false, func(b *QuicBaaSBackend) error {
			_, err := b.Allocate(ctx, &ipam.AllocationRequest{PoolID: "a", DeviceID: "dev"})
			return err
		}, ipam.ErrPoolHasAllocations},
		{"allocate specific", "tenant-a", false, func(b *QuicBaaSBackend) error {
			_, err := b.AllocateSpecific(ctx, req)
			return err
		}, ipam.ErrPoolHasAllocations},
		{"renew", "", true, func(b *QuicBaaSBackend) error { return b.Renew(ctx, addr) }, ipam.ErrPoolHasAllocations},
		{"release", "", true, func(b *QuicBaaSBackend) error { return b.Release(ctx, addr) }, nil},
		{"release by device", "tenant-a", true, func(b *QuicBaaSBackend) error {
			_, err := b.ReleaseByDeviceID(ctx, "dev")
			return err
		}, nil},
		{"expire", "tenant-a", true, func(b *QuicBaaSBackend) error {
			_, err := b.ExpireInactive(ctx, "a")
			return err
		}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var armed atomic.Bool
			client := newPausingClient(func(op, entityType string) bool {
				return armed.Load() && op == "put" && entityType == entityTypeAllocation
			})
			backend, err := NewQuicBaaSBackend(client, nil)
			require.NoError(t, err)
			pool := vrfPool("a", tc.vrf, vrfTestCIDR)
			pool.InactivityTimeout = time.Nanosecond
			require.NoError(t, backend.CreatePool(ctx, pool))
			if tc.held {
				_, err := backend.AllocateSpecific(ctx, req)
				require.NoError(t, err)
			}

			armed.Store(true)
			actErr, delErr := runDuringPause(t, client,
				func() error { return tc.act(backend) },
				func() error { return backend.DeletePool(ctx, "a") })
			require.NoError(t, actErr)
			require.ErrorIs(t, delErr, tc.wantDel)

			records, err := backend.GetAllocationsByPool(ctx, "a")
			require.NoError(t, err)
			_, err = backend.GetPool(ctx, "a")
			if tc.wantDel == nil {
				require.ErrorIs(t, err, ipam.ErrPoolNotFound)
				assert.Empty(t, records, "no record outlives its pool")
				return
			}
			require.NoError(t, err, "the pool of a held address is kept")
			assert.Len(t, records, 1)
		})
	}
}
