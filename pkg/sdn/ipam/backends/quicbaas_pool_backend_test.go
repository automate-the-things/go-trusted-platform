package backends

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
)

// newEntityPoolBackend returns a backend whose pools live in a qrdb entity
// store, next to the raw client that still carries the other records.
func newEntityPoolBackend(t *testing.T) (*QuicBaaSBackend, *MockQuicBaaSClient) {
	t.Helper()
	client := NewMockQuicBaaSClient()
	backend, err := NewQuicBaaSBackend(client, &QuicBaaSBackendConfig{Store: qrdbsdk.NewMemoryKVStore()})
	require.NoError(t, err)
	return backend, client
}

func TestQuicBaaSBackend_EntityPools_CreateResolvesWithoutIndexRows(t *testing.T) {
	ctx := context.Background()
	backend, client := newEntityPoolBackend(t)

	pool := entityTestPool("pool-a", "alpha", "10.40.0.0/24")
	require.NoError(t, backend.CreatePool(ctx, pool))

	got, err := backend.GetPool(ctx, "pool-a")
	require.NoError(t, err)
	require.Equal(t, "alpha", got.Name)
	require.Equal(t, pool.AllocatableIPs(), got.TotalIPs)

	byName, err := backend.GetPoolByName(ctx, "alpha")
	require.NoError(t, err)
	require.Equal(t, "pool-a", byName.ID)

	byCIDR, err := backend.GetPoolByCIDR(ctx, netip.MustParsePrefix("10.40.0.0/24"))
	require.NoError(t, err)
	require.Equal(t, "pool-a", byCIDR.ID)

	pools, err := backend.ListPools(ctx)
	require.NoError(t, err)
	require.Len(t, pools, 1)

	// The store keeps the indexes: no raw pool record, no ipam_index row.
	require.Zero(t, countRows(t, client, entityTypePool))
	require.Zero(t, countRows(t, client, entityTypeIndex))
}

func TestQuicBaaSBackend_EntityPools_CreateRefusesConflicts(t *testing.T) {
	ctx := context.Background()
	backend, _ := newEntityPoolBackend(t)
	require.NoError(t, backend.CreatePool(ctx, entityTestPool("pool-a", "alpha", "10.41.0.0/24")))

	err := backend.CreatePool(ctx, entityTestPool("pool-a", "other", "10.42.0.0/24"))
	require.True(t, errors.Is(err, ipam.ErrPoolAlreadyExists), "same ID: %v", err)

	err = backend.CreatePool(ctx, entityTestPool("pool-b", "alpha", "10.43.0.0/24"))
	require.True(t, errors.Is(err, ipam.ErrPoolNameExists), "same name: %v", err)

	err = backend.CreatePool(ctx, entityTestPool("pool-c", "gamma", "10.41.0.128/25"))
	require.True(t, errors.Is(err, ipam.ErrPoolCIDROverlaps), "overlap: %v", err)

	_, err = backend.GetPoolByName(ctx, "other")
	require.True(t, errors.Is(err, ipam.ErrPoolNotFound), "refused pool resolves: %v", err)
	pools, err := backend.ListPools(ctx)
	require.NoError(t, err)
	require.Len(t, pools, 1)
}
