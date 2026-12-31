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
