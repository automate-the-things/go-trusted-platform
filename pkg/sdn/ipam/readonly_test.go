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

package ipam_test

import (
	"context"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam/backends"
)

// TestWithReadOnlyPools refuses to change or delete a read-only pool, still
// allocates from it, and leaves every other pool writable.
func TestWithReadOnlyPools(t *testing.T) {
	ctx := context.Background()
	backend := backends.NewMemoryBackend()
	for id, cidr := range map[string]string{"plan": "198.51.100.0/24", "lab": "203.0.113.0/24"} {
		require.NoError(t, backend.CreatePool(ctx, &ipam.Pool{ID: id, Name: id, CIDR: netip.MustParsePrefix(cidr)}))
	}
	alloc := ipam.WithReadOnlyPools(backend, []string{"plan"})

	plan, err := alloc.GetPool(ctx, "plan")
	require.NoError(t, err)
	plan.Description = "changed"
	err = alloc.UpdatePool(ctx, plan)
	require.ErrorIs(t, err, ipam.ErrPoolReadOnly)
	var refused *ipam.ErrPoolOperationFailed
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, "plan", refused.PoolID)
	_, err = alloc.ModifyPool(ctx, "plan", func(p *ipam.Pool) error {
		t.Error("change ran on a read-only pool")
		p.Description = "changed"
		return nil
	})
	require.ErrorIs(t, err, ipam.ErrPoolReadOnly)
	require.ErrorIs(t, alloc.DeletePool(ctx, "plan"), ipam.ErrPoolReadOnly)

	stored, err := backend.GetPool(ctx, "plan")
	require.NoError(t, err)
	assert.Empty(t, stored.Description, "a refused update changes nothing")
	_, err = alloc.Allocate(ctx, &ipam.AllocationRequest{PoolID: "plan", DeviceID: "node-1"})
	require.NoError(t, err)

	lab, err := alloc.GetPool(ctx, "lab")
	require.NoError(t, err)
	lab.Description = "changed"
	require.NoError(t, alloc.UpdatePool(ctx, lab))
	lab, err = alloc.ModifyPool(ctx, "lab", func(p *ipam.Pool) error {
		p.Description = "modified"
		return nil
	})
	require.NoError(t, err)
	assert.Equal(t, "modified", lab.Description)
	require.NoError(t, alloc.DeletePool(ctx, "lab"))
	require.ErrorIs(t, alloc.DeletePool(ctx, "lab"), ipam.ErrPoolNotFound)
}
