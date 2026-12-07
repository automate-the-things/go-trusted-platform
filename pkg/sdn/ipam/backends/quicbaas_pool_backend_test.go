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
// entityStoreConfig returns a backend config on a fresh in-memory qrdb
// entity store: pools are created only on the store.
func entityStoreConfig() *QuicBaaSBackendConfig {
	return &QuicBaaSBackendConfig{Store: qrdbsdk.NewMemoryKVStore()}
}

func newEntityPoolBackend(t *testing.T) (*QuicBaaSBackend, *MockQuicBaaSClient) {
	t.Helper()
	client := NewMockQuicBaaSClient()
	backend, err := NewQuicBaaSBackend(client, &QuicBaaSBackendConfig{Store: qrdbsdk.NewMemoryKVStore()})
	require.NoError(t, err)
	return backend, client
}

// TestQuicBaaSBackend_PingNeedsEntityStore: every pool and allocation call
// runs only on the qrdb entity store, so a backend built without one is not
// healthy even when its raw client is started.
func TestQuicBaaSBackend_PingNeedsEntityStore(t *testing.T) {
	ctx := context.Background()

	client := NewMockQuicBaaSClient()
	client.SetStarted(true)
	raw, err := NewQuicBaaSBackend(client, nil)
	require.NoError(t, err)
	require.ErrorIs(t, raw.Ping(ctx), ipam.ErrBackendUnavailable)

	backend, entityClient := newEntityPoolBackend(t)
	entityClient.SetStarted(true)
	require.NoError(t, backend.Ping(ctx))

	entityClient.SetStarted(false)
	require.ErrorIs(t, backend.Ping(ctx), ipam.ErrBackendUnavailable)

	entityClient.SetStarted(true)
	require.NoError(t, backend.Close())
	require.ErrorIs(t, backend.Ping(ctx), ipam.ErrBackendUnavailable)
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

func TestQuicBaaSBackend_EntityPools_UpdateRenamesThroughStore(t *testing.T) {
	ctx := context.Background()
	backend, client := newEntityPoolBackend(t)
	require.NoError(t, backend.CreatePool(ctx, entityTestPool("pool-a", "alpha", "10.44.0.0/24")))
	require.NoError(t, backend.CreatePool(ctx, entityTestPool("pool-b", "beta", "10.45.0.0/24")))

	renamed := entityTestPool("pool-a", "alpha-2", "10.44.0.0/24")
	renamed.Description = "renamed"
	require.NoError(t, backend.UpdatePool(ctx, renamed))

	got, err := backend.GetPoolByName(ctx, "alpha-2")
	require.NoError(t, err)
	require.Equal(t, "pool-a", got.ID)
	require.Equal(t, "renamed", got.Description)
	_, err = backend.GetPoolByName(ctx, "alpha")
	require.True(t, errors.Is(err, ipam.ErrPoolNotFound), "old name resolves: %v", err)
	byCIDR, err := backend.GetPoolByCIDR(ctx, netip.MustParsePrefix("10.44.0.0/24"))
	require.NoError(t, err)
	require.Equal(t, "alpha-2", byCIDR.Name)

	// A rename onto another pool's name is refused and changes nothing.
	err = backend.UpdatePool(ctx, entityTestPool("pool-a", "beta", "10.44.0.0/24"))
	require.True(t, errors.Is(err, ipam.ErrPoolNameExists), "taken name: %v", err)
	got, err = backend.GetPool(ctx, "pool-a")
	require.NoError(t, err)
	require.Equal(t, "alpha-2", got.Name)
	byName, err := backend.GetPoolByName(ctx, "beta")
	require.NoError(t, err)
	require.Equal(t, "pool-b", byName.ID)

	// An unknown pool is not created by an update.
	err = backend.UpdatePool(ctx, entityTestPool("pool-z", "zeta", "10.46.0.0/24"))
	require.True(t, errors.Is(err, ipam.ErrPoolNotFound), "unknown pool: %v", err)

	require.Zero(t, countRows(t, client, entityTypePool))
	require.Zero(t, countRows(t, client, entityTypeIndex))
}

// On the entity store a rename checks the name through the store's Name
// index alone: it reads no ipam_index row, so a raw client that cannot be
// read does not fail the update.
func TestQuicBaaSBackend_EntityPools_UpdateRenameReadsNoIndexRows(t *testing.T) {
	ctx := context.Background()
	backend, client := newEntityPoolBackend(t)
	require.NoError(t, backend.CreatePool(ctx, entityTestPool("pool-a", "alpha", "10.47.0.0/24")))
	require.NoError(t, backend.CreatePool(ctx, entityTestPool("pool-b", "beta", "10.48.0.0/24")))

	client.SetGetError(errors.New("raw kv read refused"))

	require.NoError(t, backend.UpdatePool(ctx, entityTestPool("pool-a", "alpha-2", "10.47.0.0/24")))
	got, err := backend.GetPoolByName(ctx, "alpha-2")
	require.NoError(t, err)
	require.Equal(t, "pool-a", got.ID)

	err = backend.UpdatePool(ctx, entityTestPool("pool-a", "beta", "10.47.0.0/24"))
	require.True(t, errors.Is(err, ipam.ErrPoolNameExists), "taken name: %v", err)
	got, err = backend.GetPool(ctx, "pool-a")
	require.NoError(t, err)
	require.Equal(t, "alpha-2", got.Name)
}

func TestQuicBaaSBackend_EntityPools_DeleteFreesNameAndCIDR(t *testing.T) {
	ctx := context.Background()
	backend, client := newEntityPoolBackend(t)
	require.NoError(t, backend.CreatePool(ctx, entityTestPool("pool-a", "alpha", "10.47.0.0/24")))
	require.NoError(t, backend.CreatePool(ctx, entityTestPool("pool-b", "beta", "10.48.0.0/24")))

	require.NoError(t, backend.DeletePool(ctx, "pool-a"))

	_, err := backend.GetPool(ctx, "pool-a")
	require.True(t, errors.Is(err, ipam.ErrPoolNotFound), "deleted pool by ID: %v", err)
	_, err = backend.GetPoolByName(ctx, "alpha")
	require.True(t, errors.Is(err, ipam.ErrPoolNotFound), "deleted pool by name: %v", err)
	_, err = backend.GetPoolByCIDR(ctx, netip.MustParsePrefix("10.47.0.0/24"))
	require.True(t, errors.Is(err, ipam.ErrPoolNotFound), "deleted pool by CIDR: %v", err)

	pools, err := backend.ListPools(ctx)
	require.NoError(t, err)
	require.Len(t, pools, 1)
	require.Equal(t, "pool-b", pools[0].ID)

	// The store dropped the Name and CIDR index entries with the pool, so
	// both are free for a new pool.
	require.NoError(t, backend.CreatePool(ctx, entityTestPool("pool-c", "alpha", "10.47.0.0/24")))
	got, err := backend.GetPoolByName(ctx, "alpha")
	require.NoError(t, err)
	require.Equal(t, "pool-c", got.ID)

	// An unknown pool is reported, and a second delete of one is too.
	err = backend.DeletePool(ctx, "pool-a")
	require.True(t, errors.Is(err, ipam.ErrPoolNotFound), "second delete: %v", err)

	require.Zero(t, countRows(t, client, entityTypePool))
	require.Zero(t, countRows(t, client, entityTypeIndex))
}

// TestQuicBaaSBackend_NoStore_PoolLookupsRefused: the by-name and by-CIDR
// lookups no longer read ipam_index rows. A backend built without an entity
// store refuses them rather than resolving through rows MigrateLegacy has
// not yet moved into the store.
func TestQuicBaaSBackend_NoStore_PoolLookupsRefused(t *testing.T) {
	ctx := context.Background()
	client := NewMockQuicBaaSClient()
	backend, err := NewQuicBaaSBackend(client, nil)
	require.NoError(t, err)
	seedRawPool(t, client, entityTestPool("pool-raw", "raw", "10.53.0.0/24"))

	_, err = backend.GetPoolByName(ctx, "raw")
	require.True(t, errors.Is(err, ipam.ErrBackendUnavailable), "by-name lookup without a store: %v", err)
	_, err = backend.GetPoolByCIDR(ctx, netip.MustParsePrefix("10.53.0.0/24"))
	require.True(t, errors.Is(err, ipam.ErrBackendUnavailable), "by-CIDR lookup without a store: %v", err)

	// Argument checks still come first.
	_, err = backend.GetPoolByName(ctx, "")
	require.ErrorIs(t, err, ipam.ErrInvalidPoolName)
	_, err = backend.GetPoolByCIDR(ctx, netip.Prefix{})
	require.ErrorIs(t, err, ipam.ErrInvalidCIDR)
}

// A backend without an entity store creates no pool: the raw-KV create,
// with its hand-written ipam_index rows, is retired, so no pool record and
// no index row is written.
func TestQuicBaaSBackend_NoStore_CreatePoolRefused(t *testing.T) {
	ctx := context.Background()
	client := NewMockQuicBaaSClient()
	backend, err := NewQuicBaaSBackend(client, nil)
	require.NoError(t, err)

	err = backend.CreatePool(ctx, entityTestPool("pool-raw", "raw", "10.54.0.0/24"))
	require.True(t, errors.Is(err, ipam.ErrBackendUnavailable), "create without a store: %v", err)
	require.Zero(t, countRows(t, client, entityTypePool))
	require.Zero(t, countRows(t, client, entityTypeIndex))

	// Argument checks still come first.
	require.ErrorIs(t, backend.CreatePool(ctx, nil), ipam.ErrInvalidPoolID)
	require.ErrorIs(t, backend.CreatePool(ctx, &ipam.Pool{ID: "p"}), ipam.ErrInvalidPoolName)
}

// TestQuicBaaSBackend_NoStore_UpdatePoolRefused checks that the raw-KV
// rename, with its hand-written ipam_index name rows, is retired: a backend
// with no qrdb entity store refuses a rename and leaves the pool record and
// the index rows as they were. A same-name update is refused as well.
func TestQuicBaaSBackend_NoStore_UpdatePoolRefused(t *testing.T) {
	ctx := context.Background()
	client := NewMockQuicBaaSClient()
	backend, err := NewQuicBaaSBackend(client, nil)
	require.NoError(t, err)
	seedRawPool(t, client, entityTestPool("pool-raw", "raw", "10.55.0.0/24"))
	indexRows := countRows(t, client, entityTypeIndex)

	renamed := entityTestPool("pool-raw", "raw-2", "10.55.0.0/24")
	err = backend.UpdatePool(ctx, renamed)
	require.True(t, errors.Is(err, ipam.ErrBackendUnavailable), "rename without a store: %v", err)

	got := rawPoolRow(t, client, "pool-raw")
	require.Equal(t, "raw", got.Name)
	require.Equal(t, indexRows, countRows(t, client, entityTypeIndex))

	// A same-name update is refused too: the raw allocate and release paths
	// that wrote the pool counters through it are retired, and no raw pool
	// record is written.
	same := entityTestPool("pool-raw", "raw", "10.55.0.0/24")
	same.Description = "kept name"
	err = backend.UpdatePool(ctx, same)
	require.True(t, errors.Is(err, ipam.ErrBackendUnavailable), "same-name update without a store: %v", err)
	got = rawPoolRow(t, client, "pool-raw")
	require.Empty(t, got.Description)
	require.Equal(t, indexRows, countRows(t, client, entityTypeIndex))

	// Argument checks still come first.
	require.ErrorIs(t, backend.UpdatePool(ctx, nil), ipam.ErrInvalidPoolID)
	require.ErrorIs(t, backend.UpdatePool(ctx, &ipam.Pool{}), ipam.ErrInvalidPoolID)
}

// TestQuicBaaSBackend_NoStore_DeletePoolRefused checks that the raw-KV
// delete, with its hand cleanup of the ipam_index rows, is retired: a
// backend with no qrdb entity store refuses it and the pool record and its
// index rows stay for MigrateLegacy.
func TestQuicBaaSBackend_NoStore_DeletePoolRefused(t *testing.T) {
	ctx := context.Background()
	client := NewMockQuicBaaSClient()
	backend, err := NewQuicBaaSBackend(client, nil)
	require.NoError(t, err)
	seedRawPool(t, client, entityTestPool("pool-raw", "raw", "10.56.0.0/24"))
	indexRows := countRows(t, client, entityTypeIndex)

	err = backend.DeletePool(ctx, "pool-raw")
	require.True(t, errors.Is(err, ipam.ErrBackendUnavailable), "delete without a store: %v", err)

	got := rawPoolRow(t, client, "pool-raw")
	require.Equal(t, "raw", got.Name)
	require.Equal(t, indexRows, countRows(t, client, entityTypeIndex))

	// Argument checks still come first.
	require.ErrorIs(t, backend.DeletePool(ctx, ""), ipam.ErrInvalidPoolID)
}

// TestQuicBaaSBackend_NoStore_ReadsRefused: the by-ID, list and stats reads
// run only on the qrdb entity store. A backend built without one (raw rows
// not yet moved by MigrateLegacy) refuses them instead of reading the raw
// pool and allocation rows.
func TestQuicBaaSBackend_NoStore_ReadsRefused(t *testing.T) {
	ctx := context.Background()
	client := NewMockQuicBaaSClient()
	backend, err := NewQuicBaaSBackend(client, nil)
	require.NoError(t, err)
	seedRawPool(t, client, entityTestPool("pool-raw", "raw", "10.59.0.0/24"))
	ip := netip.MustParseAddr("10.59.0.10")
	seedLegacyIPAM(t, client, nil, []*ipam.Allocation{{
		ID: "alloc-raw", PoolID: "pool-raw", DeviceID: "dev-raw", IP: ip,
		Status: ipam.AllocationStatusActive,
	}})

	_, err = backend.GetPool(ctx, "pool-raw")
	require.True(t, errors.Is(err, ipam.ErrBackendUnavailable), "get pool without a store: %v", err)
	_, err = backend.ListPools(ctx)
	require.True(t, errors.Is(err, ipam.ErrBackendUnavailable), "list pools without a store: %v", err)
	_, err = backend.ListPoolsByZone(ctx, "zone-a")
	require.True(t, errors.Is(err, ipam.ErrBackendUnavailable), "list pools by zone without a store: %v", err)
	_, err = backend.GetPoolStats(ctx, "pool-raw")
	require.True(t, errors.Is(err, ipam.ErrBackendUnavailable), "pool stats without a store: %v", err)
	_, err = backend.GetAllocation(ctx, ip)
	require.True(t, errors.Is(err, ipam.ErrBackendUnavailable), "get allocation without a store: %v", err)
	_, err = backend.GetAllocationsByPool(ctx, "pool-raw")
	require.True(t, errors.Is(err, ipam.ErrBackendUnavailable), "by-pool read without a store: %v", err)

	// Argument checks still come first.
	_, err = backend.GetPool(ctx, "")
	require.ErrorIs(t, err, ipam.ErrInvalidPoolID)
	_, err = backend.GetAllocation(ctx, netip.Addr{})
	require.ErrorIs(t, err, ipam.ErrInvalidIP)
	_, err = backend.GetAllocationsByPool(ctx, "")
	require.ErrorIs(t, err, ipam.ErrInvalidPoolID)
}

// Concurrent creates of one name on the entity store leave exactly one
// pool: the store's unique Name index decides, with no index row to drift.
func TestQuicBaaSBackend_EntityPools_ConcurrentSameNameOneWins(t *testing.T) {
	ctx := context.Background()
	backend, _ := newEntityPoolBackend(t)

	const n = 8
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		go func(i int) {
			cidr := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 55, byte(i), 0}), 24)
			errs <- backend.CreatePool(ctx, &ipam.Pool{ID: "p-" + string(rune('a'+i)), Name: "same", CIDR: cidr})
		}(i)
	}
	wins := 0
	for i := 0; i < n; i++ {
		if err := <-errs; err == nil {
			wins++
		} else {
			require.ErrorIs(t, err, ipam.ErrPoolNameExists)
		}
	}
	require.Equal(t, 1, wins, "exactly one create may take the name")
	pools, err := backend.ListPools(ctx)
	require.NoError(t, err)
	require.Len(t, pools, 1)
}
