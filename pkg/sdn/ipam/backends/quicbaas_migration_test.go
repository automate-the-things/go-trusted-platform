package backends

import (
	"context"
	"encoding/json"
	"net/netip"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
)

// seedLegacyIPAM writes pools and allocations in today's format: pool
// records and ipam_index rows through the legacy backend, allocation
// records as the backend stores them.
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

func newMigrationStores(t *testing.T) (*poolEntityStore, *allocationEntityStore) {
	t.Helper()
	kv := qrdbsdk.NewMemoryKVStore()
	pools, err := newPoolEntityStore(kv)
	require.NoError(t, err)
	allocs, err := newAllocationEntityStore(kv)
	require.NoError(t, err)
	return pools, allocs
}

func countRows(t *testing.T, client *MockQuicBaaSClient, entityType string) int {
	t.Helper()
	rows, _, err := client.List(context.Background(), entityType, 100, "")
	require.NoError(t, err)
	return len(rows)
}

// nameIndexKey is the legacy ipam_index row ID of a pool name. The backend
// no longer writes or reads these rows; tests seed them in today's format so
// MigrateLegacy has something to delete.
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

func TestMigrateLegacyIPAM_EntitiesResolveAndSecondRunChangesNothing(t *testing.T) {
	ctx := context.Background()
	client := NewMockQuicBaaSClient()
	legacyPools := []*ipam.Pool{
		entityTestPool("pool-a", "alpha", "10.10.0.0/24"),
		entityTestPool("pool-b", "beta", "10.20.0.0/24"),
	}
	legacyAllocs := []*ipam.Allocation{
		{IP: netip.MustParseAddr("10.10.0.5"), PoolID: "pool-a", DeviceID: "dev-1"},
		{IP: netip.MustParseAddr("10.20.0.7"), PoolID: "pool-b", DeviceID: "dev-2"},
	}
	seedLegacyIPAM(t, client, legacyPools, legacyAllocs)
	require.Equal(t, 4, countRows(t, client, entityTypeIndex), "seed writes a name and a CIDR row per pool")

	pools, allocs := newMigrationStores(t)
	first, err := migrateLegacyIPAM(ctx, client, pools, allocs)
	require.NoError(t, err)
	require.Equal(t, ipamMigrationResult{Pools: 2, Allocations: 2, IndexRowsDeleted: 4}, first)

	for _, want := range legacyPools {
		byName, err := pools.getByName(ctx, want.Name)
		require.NoError(t, err)
		require.Equal(t, want.ID, byName.ID)
		byCIDR, err := pools.getByCIDR(ctx, want.CIDR)
		require.NoError(t, err)
		require.Equal(t, want.ID, byCIDR.ID)
	}
	for _, want := range legacyAllocs {
		got, err := allocs.get(ctx, want.IP)
		require.NoError(t, err)
		require.Equal(t, want.PoolID, got.PoolID)
		require.Equal(t, want.DeviceID, got.DeviceID)
	}
	require.Zero(t, countRows(t, client, entityTypeIndex), "ipam_index rows are deleted")

	second, err := migrateLegacyIPAM(ctx, client, pools, allocs)
	require.NoError(t, err)
	require.Equal(t, ipamMigrationResult{}, second, "a second run changes nothing")

	listed, err := pools.list(ctx)
	require.NoError(t, err)
	require.Len(t, listed, 2)
	inA, err := allocs.listByPool(ctx, "pool-a")
	require.NoError(t, err)
	require.Len(t, inA, 1)
}

func TestMigrateLegacyIPAM_ConflictingPoolKeepsIndexRows(t *testing.T) {
	ctx := context.Background()
	client := NewMockQuicBaaSClient()
	seedLegacyIPAM(t, client, []*ipam.Pool{entityTestPool("pool-a", "alpha", "10.10.0.0/24")}, nil)

	pools, allocs := newMigrationStores(t)
	// A different pool already holds the name in the entity store.
	require.NoError(t, pools.create(ctx, entityTestPool("pool-x", "alpha", "10.99.0.0/24")))

	_, err := migrateLegacyIPAM(ctx, client, pools, allocs)
	require.ErrorIs(t, err, ipam.ErrPoolNameExists)
	require.Equal(t, 2, countRows(t, client, entityTypeIndex), "a failed migration keeps the index rows")
}

func TestQuicBaaSBackend_MigrateLegacy_ServesLegacyPoolsFromStore(t *testing.T) {
	ctx := context.Background()
	client := NewMockQuicBaaSClient()
	seedLegacyIPAM(t, client,
		[]*ipam.Pool{entityTestPool("pool-a", "alpha", "10.60.0.0/24")},
		[]*ipam.Allocation{{IP: netip.MustParseAddr("10.60.0.5"), PoolID: "pool-a", DeviceID: "dev-1", Status: ipam.AllocationStatusActive}})

	backend, err := NewQuicBaaSBackend(client, &QuicBaaSBackendConfig{Store: qrdbsdk.NewMemoryKVStore()})
	require.NoError(t, err)
	require.NoError(t, backend.MigrateLegacy(ctx))
	require.NoError(t, backend.MigrateLegacy(ctx), "a second run is a no-op")

	byName, err := backend.GetPoolByName(ctx, "alpha")
	require.NoError(t, err)
	require.Equal(t, "pool-a", byName.ID)
	got, err := backend.GetAllocation(ctx, netip.MustParseAddr("10.60.0.5"))
	require.NoError(t, err)
	require.Equal(t, "dev-1", got.DeviceID)
	require.Zero(t, countRows(t, client, entityTypeIndex))

	// Without a Store there is nothing to migrate into.
	legacy, err := NewQuicBaaSBackend(client, nil)
	require.NoError(t, err)
	require.ErrorIs(t, legacy.MigrateLegacy(ctx), ipam.ErrBackendUnavailable)
}
