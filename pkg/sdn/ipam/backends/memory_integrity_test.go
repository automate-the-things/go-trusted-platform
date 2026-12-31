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
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
)

// TestMemoryBackend_AllocateSpecificKeepsAReservation pins that a refused
// request for a reserved address leaves the reservation in place.
func TestMemoryBackend_AllocateSpecificKeepsAReservation(t *testing.T) {
	ctx := context.Background()
	backend := NewMemoryBackend()
	defer backend.Close()
	require.NoError(t, backend.CreatePool(ctx, &ipam.Pool{
		ID: "pool-1", Name: "pool-1", CIDR: netip.MustParsePrefix("192.0.2.0/29"),
	}))
	ip := netip.MustParseAddr("192.0.2.3")
	require.NoError(t, backend.Reserve(ctx, "pool-1", ip, "printer"))

	_, err := backend.AllocateSpecific(ctx, &ipam.AllocationRequest{
		PoolID: "pool-1", DeviceID: "device-1", RequestedIP: ip,
	})
	require.ErrorIs(t, err, ipam.ErrIPAlreadyAllocated)

	reservations, err := backend.ListReservations(ctx, "pool-1")
	require.NoError(t, err)
	require.Len(t, reservations, 1)
	assert.NoError(t, backend.Unreserve(ctx, ip))
}

// TestMemoryBackend_AvailableStopsAtZero pins that the count of available
// addresses never passes 0 when a pool update reserved allocated addresses.
func TestMemoryBackend_AvailableStopsAtZero(t *testing.T) {
	ctx := context.Background()
	backend := NewMemoryBackend()
	defer backend.Close()
	require.NoError(t, backend.CreatePool(ctx, &ipam.Pool{
		ID: "pool-1", Name: "pool-1", CIDR: netip.MustParsePrefix("192.0.2.0/29"),
	}))
	allocate := func() error {
		_, err := backend.Allocate(ctx, &ipam.AllocationRequest{PoolID: "pool-1", DeviceID: "device-1"})
		return err
	}
	available := func() uint64 {
		pool, err := backend.GetPool(ctx, "pool-1")
		require.NoError(t, err)
		return pool.AvailableIPs
	}
	for range 3 {
		require.NoError(t, allocate())
	}

	// 192.0.2.2 and .3 are allocated: 4 addresses are left to the pool, and
	// 3 of its 6 addresses are in use.
	pool, err := backend.GetPool(ctx, "pool-1")
	require.NoError(t, err)
	pool.Reserved = []netip.Prefix{netip.MustParsePrefix("192.0.2.2/31")}
	require.NoError(t, backend.UpdatePool(ctx, pool))

	require.NoError(t, allocate())
	require.Zero(t, available())
	require.NoError(t, allocate())
	assert.Zero(t, available())

	// 5 addresses are in use: one release still leaves none available.
	require.NoError(t, backend.Release(ctx, netip.MustParseAddr("192.0.2.4")))
	assert.Zero(t, available())
	require.NoError(t, backend.Release(ctx, netip.MustParseAddr("192.0.2.5")))
	assert.Equal(t, uint64(1), available())
}

// TestMemoryBackend_CreatePoolWhileClosing pins that a call that waits for
// the lock while the backend closes is refused.
func TestMemoryBackend_CreatePoolWhileClosing(t *testing.T) {
	backend := NewMemoryBackend()
	backend.mu.Lock()

	created := make(chan error, 1)
	go func() {
		created <- backend.CreatePool(context.Background(), &ipam.Pool{
			ID: "pool-1", Name: "pool-1", CIDR: netip.MustParsePrefix("192.0.2.0/29"),
		})
	}()
	time.Sleep(20 * time.Millisecond) // the call passes its first check

	closed := make(chan error, 1)
	go func() { closed <- backend.Close() }()
	require.Eventually(t, backend.closed.Load, 5*time.Second, time.Millisecond)
	backend.mu.Unlock()

	require.NoError(t, <-closed)
	assert.ErrorIs(t, <-created, ipam.ErrBackendUnavailable)
}
