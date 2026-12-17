package backends

import (
	"context"
	"encoding/json"
	"github.com/stretchr/testify/require"
	"net/netip"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
)

// seedLegacyIPAM writes pools and allocations in the retired raw-KV format:
// pool records and ipam_index rows, allocation records as raw rows. The
// no-store tests use them to show a backend without an entity store
// refuses every call and leaves the raw rows as they were.
func seedLegacyIPAM(t *testing.T, client *MockQuicBaaSClient, pools []*ipam.Pool, allocs []*ipam.Allocation) {
	t.Helper()
	ctx := context.Background()
	for _, p := range pools {
		seedRawPool(t, client, p)
	}
	for _, a := range allocs {
		data, err := json.Marshal(a)
		require.NoError(t, err)
		require.NoError(t, client.Put(ctx, entityTypeAllocation, stringToID(a.IP.String()), data))
	}
}

// seedRawPool writes a pool in the legacy raw-KV format, as the retired
// raw-KV CreatePool did: the name and CIDR ipam_index rows, then the pool
// record with its statistics set. Only a store-backed backend creates
// pools now, so legacy rows come from here.
func seedRawPool(t *testing.T, client QuicBaaSClient, pool *ipam.Pool) {
	t.Helper()
	ctx := context.Background()
	pool.TotalIPs = pool.AllocatableIPs()
	pool.AvailableIPs = pool.TotalIPs
	pool.AllocatedIPs = 0
	now := time.Now()
	pool.CreatedAt = now
	pool.UpdatedAt = now
	data, err := json.Marshal(pool)
	require.NoError(t, err)
	require.NoError(t, client.Put(ctx, entityTypeIndex, nameIndexKey(pool.Name), []byte(pool.ID)))
	require.NoError(t, client.Put(ctx, entityTypeIndex, cidrIndexKey(pool.CIDR), []byte(pool.ID)))
	require.NoError(t, client.Put(ctx, entityTypePool, stringToID(pool.ID), data))
}

func countRows(t *testing.T, client *MockQuicBaaSClient, entityType string) int {
	t.Helper()
	rows, _, err := client.List(context.Background(), entityType, 100, "")
	require.NoError(t, err)
	return len(rows)
}

// nameIndexKey is the legacy ipam_index row ID of a pool name. The backend
// no longer writes or reads these rows; tests seed them only as raw-KV fixtures.
func nameIndexKey(name string) uint64 {
	return stringToID("name:" + name)
}

// cidrIndexKey is the legacy ipam_index row ID of a pool CIDR.
func cidrIndexKey(cidr netip.Prefix) uint64 {
	return stringToID("cidr:" + cidr.String())
}

// rawPoolRow reads the legacy raw pool row of id straight from the client.
func rawPoolRow(t *testing.T, client QuicBaaSClient, id string) *ipam.Pool {
	t.Helper()
	data, found, err := client.Get(context.Background(), entityTypePool, stringToID(id))
	require.NoError(t, err)
	require.True(t, found, "raw pool row %q missing", id)
	var pool ipam.Pool
	require.NoError(t, json.Unmarshal(data, &pool))
	return &pool
}

// rawAllocationRow reads the legacy raw allocation row of ip straight from
// the client.
func rawAllocationRow(t *testing.T, client QuicBaaSClient, ip netip.Addr) *ipam.Allocation {
	t.Helper()
	data, found, err := client.Get(context.Background(), entityTypeAllocation, stringToID(ip.String()))
	require.NoError(t, err)
	require.True(t, found, "raw allocation row %s missing", ip)
	var alloc ipam.Allocation
	require.NoError(t, json.Unmarshal(data, &alloc))
	return &alloc
}
