// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package daemon

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"

	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/proxy"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// fakePersistence records what the store wrote through and can fail on
// demand, so the store's ordering (persist before mutate) is observable.
type fakePersistence struct {
	routes   map[string]proxy.RouteConfig
	pools    map[string]proxy.BackendPoolConfig
	loadErr  error
	saveErr  error
	delErr   error
	saves    int
	deletes  int
	loadOnce int
}

func newFakePersistence() *fakePersistence {
	return &fakePersistence{routes: map[string]proxy.RouteConfig{}, pools: map[string]proxy.BackendPoolConfig{}}
}

func (f *fakePersistence) Load(context.Context) ([]proxy.RouteConfig, []proxy.BackendPoolConfig, error) {
	f.loadOnce++
	if f.loadErr != nil {
		return nil, nil, f.loadErr
	}
	var rs []proxy.RouteConfig
	for _, r := range f.routes {
		rs = append(rs, r)
	}
	var ps []proxy.BackendPoolConfig
	for _, p := range f.pools {
		ps = append(ps, p)
	}
	return rs, ps, nil
}

func (f *fakePersistence) SaveRoute(_ context.Context, r proxy.RouteConfig) error {
	if f.saveErr != nil {
		return f.saveErr
	}
	f.saves++
	f.routes[r.ID] = r
	return nil
}

func (f *fakePersistence) DeleteRoute(_ context.Context, id string) error {
	if f.delErr != nil {
		return f.delErr
	}
	f.deletes++
	delete(f.routes, id)
	return nil
}

func (f *fakePersistence) SavePool(_ context.Context, p proxy.BackendPoolConfig) error {
	if f.saveErr != nil {
		return f.saveErr
	}
	f.saves++
	f.pools[p.ID] = p
	return nil
}

func (f *fakePersistence) DeletePool(_ context.Context, id string) error {
	if f.delErr != nil {
		return f.delErr
	}
	f.deletes++
	delete(f.pools, id)
	return nil
}

func TestNewPersistentProxyStore_RequiresABackend(t *testing.T) {
	_, err := NewPersistentProxyStore(context.Background(), nil)
	var want ErrProxyPersistenceRequired
	assert.True(t, errors.As(err, &want))
}

func TestNewPersistentProxyStore_LoadsAndVersions(t *testing.T) {
	ctx := context.Background()
	p := newFakePersistence()
	p.pools["p"] = testPool("p")
	p.routes["r"] = testRoute("r", "p")

	store, err := NewPersistentProxyStore(ctx, p)
	require.NoError(t, err)
	routes, version, err := store.Routes(ctx)
	require.NoError(t, err)
	assert.Len(t, routes, 1)
	assert.Equal(t, uint64(1), version, "a non-empty load starts at version 1")
	assert.Equal(t, 1, p.loadOnce)

	empty, err := NewPersistentProxyStore(ctx, newFakePersistence())
	require.NoError(t, err)
	_, version, _ = empty.Routes(ctx)
	assert.Equal(t, uint64(0), version)
}

func TestNewPersistentProxyStore_RefusesABadSet(t *testing.T) {
	ctx := context.Background()
	t.Run("load error", func(t *testing.T) {
		p := newFakePersistence()
		p.loadErr = errors.New("db down")
		_, err := NewPersistentProxyStore(ctx, p)
		var want ErrProxyStoreLoad
		require.True(t, errors.As(err, &want))
		assert.ErrorIs(t, err, p.loadErr)
	})
	t.Run("route references a pool that is gone", func(t *testing.T) {
		p := newFakePersistence()
		p.routes["r"] = testRoute("r", "missing")
		_, err := NewPersistentProxyStore(ctx, p)
		var want ErrProxyStoreLoad
		require.True(t, errors.As(err, &want))
		assert.ErrorIs(t, err, proxy.ErrUnknownPoolID)
	})
}

// TestProxyStore_WritesThroughBeforeMutating pins the contract: a mutation
// the backend refuses leaves the working set untouched and the version
// unchanged; an accepted one is in the backend before the caller sees it.
func TestProxyStore_WritesThroughBeforeMutating(t *testing.T) {
	ctx := context.Background()
	p := newFakePersistence()
	store, err := NewPersistentProxyStore(ctx, p)
	require.NoError(t, err)

	_, v1, err := store.CreatePool(ctx, testPool("p"))
	require.NoError(t, err)
	_, v2, err := store.CreateRoute(ctx, testRoute("r", "p"))
	require.NoError(t, err)
	assert.Greater(t, v2, v1)
	assert.Equal(t, 2, p.saves)
	assert.Equal(t, []string{"example.com"}, p.routes["r"].Hosts, "the normalized route is what gets persisted")

	p.saveErr = errors.New("write refused")
	_, _, err = store.UpdateRoute(ctx, testRoute("r", "p"))
	var persistErr ErrProxyPersist
	require.True(t, errors.As(err, &persistErr))
	assert.Equal(t, "route", persistErr.Kind)
	_, _, err = store.CreatePool(ctx, testPool("q"))
	require.True(t, errors.As(err, &persistErr))
	_, _, err = store.UpdatePool(ctx, testPool("p"))
	require.True(t, errors.As(err, &persistErr))
	_, vAfter, _ := store.Routes(ctx)
	assert.Equal(t, v2, vAfter, "a refused write does not bump the version")
	_, err = store.Pool(ctx, "q")
	assert.Error(t, err, "the refused pool never entered the working set")

	p.saveErr = nil
	p.delErr = errors.New("delete refused")
	_, err = store.DeleteRoute(ctx, "r")
	require.True(t, errors.As(err, &persistErr))
	_, err = store.Route(ctx, "r")
	assert.NoError(t, err, "the route stays when the backend refuses the delete")

	p.delErr = nil
	_, err = store.DeleteRoute(ctx, "r")
	require.NoError(t, err)
	_, err = store.DeletePool(ctx, "p")
	require.NoError(t, err)
	assert.Equal(t, 2, p.deletes)
	assert.Empty(t, p.routes)
	assert.Empty(t, p.pools)
}

func TestProxyStore_SeedFromConfig(t *testing.T) {
	ctx := context.Background()
	p := newFakePersistence()
	p.pools["api"] = testPool("api")
	existing := testRoute("console", "api")
	existing.PathPrefix = "/stored"
	p.routes["console"] = existing
	store, err := NewPersistentProxyStore(ctx, p)
	require.NoError(t, err)

	fromFile := testRoute("console", "api")
	fromFile.PathPrefix = "/from-file"
	cfg := &proxy.ControlPlaneConfig{
		Pools:  []proxy.BackendPoolConfig{testPool("api"), testPool("registry")},
		Routes: []proxy.RouteConfig{fromFile, testRoute("registry", "registry")},
	}
	added, err := store.SeedFromConfig(ctx, cfg)
	require.NoError(t, err)
	assert.Equal(t, 2, added, "one new pool and one new route")

	kept, err := store.Route(ctx, "console")
	require.NoError(t, err)
	assert.Equal(t, "/stored", kept.PathPrefix, "an API-authored record wins over the file")
	_, err = store.Route(ctx, "registry")
	assert.NoError(t, err)
	assert.Contains(t, p.pools, "registry")

	again, err := store.SeedFromConfig(ctx, cfg)
	require.NoError(t, err)
	assert.Equal(t, 0, again, "seeding is idempotent")

	added, err = store.SeedFromConfig(ctx, nil)
	require.NoError(t, err)
	assert.Equal(t, 0, added)
}

func TestProxyStore_SeedFromConfig_FailsClosed(t *testing.T) {
	ctx := context.Background()
	store := NewProxyStore()
	bad := &proxy.ControlPlaneConfig{Routes: []proxy.RouteConfig{testRoute("r", "nope")}}
	_, err := store.SeedFromConfig(ctx, bad)
	assert.ErrorIs(t, err, proxy.ErrUnknownPoolID)
	routes, _, _ := store.Routes(ctx)
	assert.Empty(t, routes, "nothing from a refused section is seeded")

	p := newFakePersistence()
	pstore, err := NewPersistentProxyStore(ctx, p)
	require.NoError(t, err)
	p.saveErr = errors.New("write refused")
	_, err = pstore.SeedFromConfig(ctx, &proxy.ControlPlaneConfig{Pools: []proxy.BackendPoolConfig{testPool("p")}})
	var seedErr ErrProxySeed
	require.True(t, errors.As(err, &seedErr))
	assert.Equal(t, "pool", seedErr.Kind)
}

func TestProxyErrors_Messages(t *testing.T) {
	cause := errors.New("cause")
	assert.Contains(t, ErrProxyStoreLoad{Cause: cause}.Error(), "cause")
	assert.ErrorIs(t, ErrProxyStoreLoad{Cause: cause}, cause)
	assert.Contains(t, ErrProxyPersist{Kind: "pool", ID: "p", Cause: cause}.Error(), `pool "p"`)
	assert.ErrorIs(t, ErrProxyPersist{Cause: cause}, cause)
	assert.Contains(t, ErrProxySeed{Kind: "route", ID: "r", Cause: cause}.Error(), `route "r"`)
	assert.ErrorIs(t, ErrProxySeed{Cause: cause}, cause)
	assert.NotEmpty(t, ErrProxyPersistenceRequired{}.Error())
}

// --- quicbaas backend over the mock Storage ---

func newQuicBaaSPersistenceForTest(t *testing.T) (*QuicBaaSProxyPersistence, *quicbaas.MockStorage) {
	t.Helper()
	storage := quicbaas.NewMockStorage()
	require.NoError(t, storage.Start(context.Background()))
	return NewQuicBaaSProxyPersistence(storage, logging.DefaultLogger()), storage
}

func TestQuicBaaSProxyPersistence_RoundTrip(t *testing.T) {
	ctx := context.Background()
	p, storage := newQuicBaaSPersistenceForTest(t)

	require.NoError(t, p.SavePool(ctx, testPool("api")))
	r := testRoute("console", "api")
	r.Auth = proxy.AuthRequirements{Mode: proxy.AuthModeMTLS, AllowedZones: []string{"control-plane"}}
	require.NoError(t, p.SaveRoute(ctx, r))
	assert.Equal(t, 1, storage.Count(entityTypeProxyRoute))
	assert.Equal(t, 1, storage.Count(entityTypeProxyPool))

	// Saving the same ID again is an upsert, not a second record.
	r.PathPrefix = "/v2"
	require.NoError(t, p.SaveRoute(ctx, r))
	assert.Equal(t, 1, storage.Count(entityTypeProxyRoute))

	routes, pools, err := p.Load(ctx)
	require.NoError(t, err)
	require.Len(t, routes, 1)
	require.Len(t, pools, 1)
	assert.Equal(t, "/v2", routes[0].PathPrefix)
	assert.Equal(t, []string{"control-plane"}, routes[0].Auth.AllowedZones)
	assert.Equal(t, "api", pools[0].ID)

	require.NoError(t, p.DeleteRoute(ctx, "console"))
	require.NoError(t, p.DeletePool(ctx, "api"))
	routes, pools, err = p.Load(ctx)
	require.NoError(t, err)
	assert.Empty(t, routes)
	assert.Empty(t, pools)
}

// TestQuicBaaSProxyPersistence_ReloadReadsBackInIDOrder saves several routes
// and pools under their FNV entity IDs and checks that Load returns every
// record with equal fields, in ascending entity-ID order as paged by the
// DAO (Load does no sort of its own).
func TestQuicBaaSProxyPersistence_ReloadReadsBackInIDOrder(t *testing.T) {
	ctx := context.Background()
	p, _ := newQuicBaaSPersistenceForTest(t)

	names := []string{"zeta", "alpha", "mid", "beta", "omega", "gamma"}
	wantRoutes := map[string]proxy.RouteConfig{}
	wantPools := map[string]proxy.BackendPoolConfig{}
	for i, n := range names {
		pool := testPool(n)
		require.NoError(t, p.SavePool(ctx, pool))
		wantPools[n] = pool
		r := testRoute(n, n)
		r.PathPrefix = "/" + n
		r.Auth = proxy.AuthRequirements{Mode: proxy.AuthModeMTLS, AllowedZones: []string{fmt.Sprintf("zone-%d", i)}}
		require.NoError(t, p.SaveRoute(ctx, r))
		wantRoutes[n] = r
	}

	routes, pools, err := p.Load(ctx)
	require.NoError(t, err)
	require.Len(t, routes, len(names))
	require.Len(t, pools, len(names))

	var routeIDs, poolIDs []uint64
	for _, r := range routes {
		assert.Equal(t, wantRoutes[r.ID], r, "route %q reloads with equal fields", r.ID)
		routeIDs = append(routeIDs, proxyEntityID(r.ID))
	}
	for _, pl := range pools {
		assert.Equal(t, wantPools[pl.ID], pl, "pool %q reloads with equal fields", pl.ID)
		poolIDs = append(poolIDs, proxyEntityID(pl.ID))
	}
	assert.True(t, slices.IsSorted(routeIDs), "routes reload in entity-ID order: %v", routeIDs)
	assert.True(t, slices.IsSorted(poolIDs), "pools reload in entity-ID order: %v", poolIDs)
	// The names were saved out of ID order, so a pass proves the DAO sorted.
	var savedIDs []uint64
	for _, n := range names {
		savedIDs = append(savedIDs, proxyEntityID(n))
	}
	require.False(t, slices.IsSorted(savedIDs), "fixture must save out of ID order")
}

func TestQuicBaaSProxyPersistence_PropagatesStorageErrors(t *testing.T) {
	ctx := context.Background()
	p, storage := newQuicBaaSPersistenceForTest(t)
	storage.PutError = errors.New("put failed")
	assert.Error(t, p.SaveRoute(ctx, testRoute("r", "p")))
	assert.Error(t, p.SavePool(ctx, testPool("p")))
	storage.PutError = nil
	storage.ListError = errors.New("list failed")
	_, _, err := p.Load(ctx)
	assert.Error(t, err)
	storage.ListError = nil
	storage.DeleteError = errors.New("delete failed")
	assert.Error(t, p.DeleteRoute(ctx, "r"))
	assert.Error(t, p.DeletePool(ctx, "p"))
}

// A failed ownership lookup must stop the mutation: every save and delete
// returns the lookup error and the stored record survives unchanged.
func TestQuicBaaSProxyPersistence_FailedOwnershipLookupRefused(t *testing.T) {
	ctx := context.Background()
	p, storage := newQuicBaaSPersistenceForTest(t)
	require.NoError(t, p.SaveRoute(ctx, testRoute("r", "p")))
	require.NoError(t, p.SavePool(ctx, testPool("p")))

	lookupErr := errors.New("get failed")
	storage.GetError = lookupErr
	changed := testRoute("r", "other")
	assert.ErrorIs(t, p.SaveRoute(ctx, changed), lookupErr)
	assert.ErrorIs(t, p.DeleteRoute(ctx, "r"), lookupErr)
	changedPool := testPool("p")
	changedPool.Backends = []proxy.BackendConfig{{URL: "https://198.18.0.99:8443", Weight: 2}}
	assert.ErrorIs(t, p.SavePool(ctx, changedPool), lookupErr)
	assert.ErrorIs(t, p.DeletePool(ctx, "p"), lookupErr)
	storage.GetError = nil

	route, err := p.routes.Get(ctx, proxyEntityID("r"))
	require.NoError(t, err)
	assert.Equal(t, testRoute("r", "p"), route.Route)
	pool, err := p.pools.Get(ctx, proxyEntityID("p"))
	require.NoError(t, err)
	assert.Equal(t, testPool("p"), pool.Pool)
}

// Only the DAO's confirmed entity miss (found=false) authorises a write
// into an empty slot. A storage-layer "not found" error code from the
// lookup (a missing shard or route, not the entity) is ambiguous: the
// mutation is refused and another owner's record survives.
func TestQuicBaaSProxyPersistence_AmbiguousNotFoundLookupRefused(t *testing.T) {
	ctx := context.Background()
	p, storage := newQuicBaaSPersistenceForTest(t)
	require.NoError(t, p.routes.Save(ctx, &ProxyRouteEntity{ID: proxyEntityID("a"), RouteID: "b", Route: testRoute("b", "p")}))
	require.NoError(t, p.pools.Save(ctx, &ProxyPoolEntity{ID: proxyEntityID("a"), PoolID: "b", Pool: testPool("b")}))

	storage.GetError = quicbaassdk.NewDatabaseError(quicbaassdk.ErrNotFound, "service.Get", "shard not found")
	require.True(t, quicbaas.IsNotFound(storage.GetError))
	assert.Error(t, p.SaveRoute(ctx, testRoute("a", "p")))
	assert.Error(t, p.DeleteRoute(ctx, "a"))
	assert.Error(t, p.SavePool(ctx, testPool("a")))
	assert.Error(t, p.DeletePool(ctx, "a"))
	storage.GetError = nil

	route, err := p.routes.Get(ctx, proxyEntityID("a"))
	require.NoError(t, err)
	assert.Equal(t, "b", route.RouteID)
	pool, err := p.pools.Get(ctx, proxyEntityID("a"))
	require.NoError(t, err)
	assert.Equal(t, "b", pool.PoolID)
}

// foldingStorage behaves like the production quicbaas.Client: its Get folds
// every not-found-shaped error (a missing shard or route as well as a missing
// entity) into found=false, while the strict lookup it inherits from
// MockStorage reports the failed lookup.
type foldingStorage struct {
	*quicbaas.MockStorage
}

func (s foldingStorage) Get(ctx context.Context, entityType string, id uint64, shardID uint64) ([]byte, bool, error) {
	data, found, err := s.MockStorage.Get(ctx, entityType, id, shardID)
	if err != nil && quicbaas.IsNotFound(err) {
		return nil, false, nil
	}
	return data, found, err
}

// The ownership lookup goes through the storage's strict lookup, so a
// "shard not found" that the production Get folds into an empty slot still
// refuses the mutation.
func TestQuicBaaSProxyPersistence_FoldedNotFoundLookupRefused(t *testing.T) {
	ctx := context.Background()
	mock := quicbaas.NewMockStorage()
	require.NoError(t, mock.Start(ctx))
	p := NewQuicBaaSProxyPersistence(foldingStorage{mock}, logging.DefaultLogger())
	require.NoError(t, p.routes.Save(ctx, &ProxyRouteEntity{ID: proxyEntityID("a"), RouteID: "b", Route: testRoute("b", "p")}))
	require.NoError(t, p.pools.Save(ctx, &ProxyPoolEntity{ID: proxyEntityID("a"), PoolID: "b", Pool: testPool("b")}))

	mock.GetError = quicbaassdk.NewDatabaseError(quicbaassdk.ErrNotFound, "service.Get", "shard not found")
	assert.Error(t, p.SaveRoute(ctx, testRoute("a", "p")))
	assert.Error(t, p.DeleteRoute(ctx, "a"))
	assert.Error(t, p.SavePool(ctx, testPool("a")))
	assert.Error(t, p.DeletePool(ctx, "a"))
	mock.GetError = nil

	route, err := p.routes.Get(ctx, proxyEntityID("a"))
	require.NoError(t, err)
	assert.Equal(t, "b", route.RouteID)
	pool, err := p.pools.Get(ctx, proxyEntityID("a"))
	require.NoError(t, err)
	assert.Equal(t, "b", pool.PoolID)

	// A confirmed miss still lets a new name in.
	require.NoError(t, p.SaveRoute(ctx, testRoute("c", "p")))
}

// A route or pool ID that is not valid UTF-8 cannot be persisted
// losslessly (encoding/json replaces the bad bytes), so it would collide
// with itself on the next mutation: it is refused before anything is stored.
func TestQuicBaaSProxyPersistence_InvalidUTF8IDRefused(t *testing.T) {
	ctx := context.Background()
	p, storage := newQuicBaaSPersistenceForTest(t)
	bad := "r\xff"

	err := p.SaveRoute(ctx, testRoute(bad, "p"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "UTF-8")
	require.Error(t, p.SavePool(ctx, testPool(bad)))
	assert.Equal(t, 0, storage.Count(entityTypeProxyRoute))
	assert.Equal(t, 0, storage.Count(entityTypeProxyPool))

	// Deleting an ID that was never stored is a no-op, not an error.
	require.NoError(t, p.DeleteRoute(ctx, bad))
	require.NoError(t, p.DeletePool(ctx, bad))
}

// A record saved before the UTF-8 guard sits under the hash of its original
// bytes, while JSON replaced the invalid bytes in its stored ID. The caller's
// original bytes still delete it, after the ownership check.
func TestQuicBaaSProxyPersistence_LegacyNonUTF8DeletedByOriginalID(t *testing.T) {
	ctx := context.Background()
	p, storage := newQuicBaaSPersistenceForTest(t)
	bad := "r\xff"
	require.NoError(t, p.routes.Save(ctx, &ProxyRouteEntity{ID: proxyEntityID(bad), RouteID: bad, Route: testRoute(bad, "p")}))
	require.NoError(t, p.pools.Save(ctx, &ProxyPoolEntity{ID: proxyEntityID(bad), Pool: testPool(bad)}))

	require.NoError(t, p.DeleteRoute(ctx, bad))
	require.NoError(t, p.DeletePool(ctx, bad))
	assert.Equal(t, 0, storage.Count(entityTypeProxyRoute))
	assert.Equal(t, 0, storage.Count(entityTypeProxyPool))
}

// The ID Load returns for such a record (invalid bytes replaced) deletes the
// record under its original hash, and a save under that ID migrates it to
// its own slot instead of leaving a duplicate.
func TestQuicBaaSProxyPersistence_LegacyNonUTF8DeletedByLoadedID(t *testing.T) {
	ctx := context.Background()
	p, storage := newQuicBaaSPersistenceForTest(t)
	bad := "r\xff"
	require.NoError(t, p.routes.Save(ctx, &ProxyRouteEntity{ID: proxyEntityID(bad), RouteID: bad, Route: testRoute(bad, "p")}))
	require.NoError(t, p.pools.Save(ctx, &ProxyPoolEntity{ID: proxyEntityID(bad), PoolID: bad, Pool: testPool(bad)}))

	routes, pools, err := p.Load(ctx)
	require.NoError(t, err)
	require.Len(t, routes, 1)
	require.Len(t, pools, 1)
	loaded := routes[0].ID
	require.NotEqual(t, bad, loaded)
	require.Equal(t, loaded, pools[0].ID)

	require.NoError(t, p.DeleteRoute(ctx, loaded))
	assert.Equal(t, 0, storage.Count(entityTypeProxyRoute))

	require.NoError(t, p.SavePool(ctx, testPool(loaded)))
	_, pools, err = p.Load(ctx)
	require.NoError(t, err)
	require.Len(t, pools, 1)
	assert.Equal(t, loaded, pools[0].ID)
	require.NoError(t, p.DeletePool(ctx, loaded))
	assert.Equal(t, 0, storage.Count(entityTypeProxyPool))
}

func TestProxyEntityID_IsDeterministicAndNeverZero(t *testing.T) {
	assert.Equal(t, proxyEntityID("console"), proxyEntityID("console"))
	assert.NotEqual(t, proxyEntityID("console"), proxyEntityID("registry"))
	assert.NotZero(t, proxyEntityID(""))
	e := &ProxyRouteEntity{}
	e.SetEntityID(7)
	assert.Equal(t, uint64(7), e.EntityID())
	pe := &ProxyPoolEntity{}
	pe.SetEntityID(9)
	assert.Equal(t, uint64(9), pe.EntityID())
}

func TestQuicBaaSProxyPersistence_LegacyRecordReloads(t *testing.T) {
	ctx := context.Background()
	p, _ := newQuicBaaSPersistenceForTest(t)

	// Records saved before the natural-key fields existed carry no
	// RouteID/PoolID; they must reload unchanged and resolve their key from
	// the embedded config.
	r := testRoute("console", "api")
	pool := testPool("api")
	require.NoError(t, p.routes.Save(ctx, &ProxyRouteEntity{ID: proxyEntityID("console"), Route: r}))
	require.NoError(t, p.pools.Save(ctx, &ProxyPoolEntity{ID: proxyEntityID("api"), Pool: pool}))

	routes, pools, err := p.Load(ctx)
	require.NoError(t, err)
	require.Len(t, routes, 1)
	require.Len(t, pools, 1)
	assert.Equal(t, r, routes[0])
	assert.Equal(t, pool, pools[0])

	re, err := p.routes.Get(ctx, proxyEntityID("console"))
	require.NoError(t, err)
	assert.Empty(t, re.RouteID)
	assert.Equal(t, "console", re.naturalKey())
	pe, err := p.pools.Get(ctx, proxyEntityID("api"))
	require.NoError(t, err)
	assert.Empty(t, pe.PoolID)
	assert.Equal(t, "api", pe.naturalKey())

	// A legacy record is its own key: saving and deleting it again works,
	// and a save stamps the natural key.
	require.NoError(t, p.SaveRoute(ctx, r))
	require.NoError(t, p.SavePool(ctx, pool))
	re, err = p.routes.Get(ctx, proxyEntityID("console"))
	require.NoError(t, err)
	assert.Equal(t, "console", re.RouteID)
	pe, err = p.pools.Get(ctx, proxyEntityID("api"))
	require.NoError(t, err)
	assert.Equal(t, "api", pe.PoolID)
	require.NoError(t, p.DeleteRoute(ctx, "console"))
	require.NoError(t, p.DeletePool(ctx, "api"))
}

// A save of a record Load found in a legacy slot updates that slot in place:
// a failed cleanup (or a stop between two writes) cannot leave the same ID in
// two slots, which would refuse the next startup.
func TestQuicBaaSProxyPersistence_LegacySaveSurvivesCleanupFailureAndRestart(t *testing.T) {
	ctx := context.Background()
	p, storage := newQuicBaaSPersistenceForTest(t)
	pool := testPool("p")
	route := testRoute("r", "p")
	require.NoError(t, p.pools.Save(ctx, &ProxyPoolEntity{ID: 777, PoolID: "p", Pool: pool}))
	require.NoError(t, p.routes.Save(ctx, &ProxyRouteEntity{ID: 778, RouteID: "r", Route: route}))
	_, _, err := p.Load(ctx)
	require.NoError(t, err)

	storage.DeleteError = errors.New("delete refused")
	pool.Backends = append(pool.Backends, proxy.BackendConfig{URL: "https://198.18.0.9:8443", Weight: 1})
	route.Hosts = []string{"changed.example"}
	assert.NoError(t, p.SavePool(ctx, pool))
	assert.NoError(t, p.SaveRoute(ctx, route))
	storage.DeleteError = nil

	assert.Equal(t, 1, storage.Count(entityTypeProxyPool))
	assert.Equal(t, 1, storage.Count(entityTypeProxyRoute))
	restarted, err := NewPersistentProxyStore(ctx, NewQuicBaaSProxyPersistence(storage, logging.DefaultLogger()))
	require.NoError(t, err)
	got, err := restarted.Route(ctx, "r")
	require.NoError(t, err)
	assert.Equal(t, []string{"changed.example"}, got.Hosts)
	gotPool, err := restarted.Pool(ctx, "p")
	require.NoError(t, err)
	assert.Len(t, gotPool.Backends, len(pool.Backends))
}

// The legacy slot Load noted for a decoded ID is reachable by that decoded ID
// only: an invalid UTF-8 ID that JSON would decode to the same string (r\xfe
// and r\xff both become r�) addresses only the hash of its own bytes.
func TestQuicBaaSProxyPersistence_InvalidUTF8DeleteSparesOtherLegacyRecord(t *testing.T) {
	ctx := context.Background()
	p, storage := newQuicBaaSPersistenceForTest(t)
	stored := "r\xff"
	require.NoError(t, p.routes.Save(ctx, &ProxyRouteEntity{ID: proxyEntityID(stored), RouteID: stored, Route: testRoute(stored, "p")}))
	require.NoError(t, p.pools.Save(ctx, &ProxyPoolEntity{ID: proxyEntityID(stored), PoolID: stored, Pool: testPool(stored)}))
	_, _, err := p.Load(ctx)
	require.NoError(t, err)

	other := "r\xfe"
	_ = p.DeleteRoute(ctx, other)
	_ = p.DeletePool(ctx, other)
	assert.Equal(t, 1, storage.Count(entityTypeProxyRoute))
	assert.Equal(t, 1, storage.Count(entityTypeProxyPool))
}

func TestQuicBaaSProxyPersistence_ForgedRouteIDCollisionRefused(t *testing.T) {
	ctx := context.Background()
	p, storage := newQuicBaaSPersistenceForTest(t)

	// Plant route "b" under the entity ID of route "a", as an FNV collision
	// between the two names would.
	planted := &ProxyRouteEntity{ID: proxyEntityID("a"), RouteID: "b", Route: testRoute("b", "p")}
	require.NoError(t, p.routes.Save(ctx, planted))

	var collision ErrNaturalKeyCollision
	err := p.SaveRoute(ctx, testRoute("a", "p"))
	require.ErrorAs(t, err, &collision)
	assert.Equal(t, entityTypeProxyRoute, collision.EntityType)
	assert.Equal(t, "a", collision.RequestedID)
	assert.Equal(t, "b", collision.StoredID)
	require.ErrorAs(t, p.DeleteRoute(ctx, "a"), &collision)

	stored, err := p.routes.Get(ctx, proxyEntityID("a"))
	require.NoError(t, err)
	assert.Equal(t, "b", stored.RouteID)
	assert.Equal(t, testRoute("b", "p"), stored.Route)
	assert.Equal(t, 1, storage.Count(entityTypeProxyRoute))
}

func TestQuicBaaSProxyPersistence_ForgedPoolIDCollisionRefused(t *testing.T) {
	ctx := context.Background()
	p, storage := newQuicBaaSPersistenceForTest(t)

	planted := &ProxyPoolEntity{ID: proxyEntityID("a"), PoolID: "b", Pool: testPool("b")}
	require.NoError(t, p.pools.Save(ctx, planted))

	var collision ErrNaturalKeyCollision
	err := p.SavePool(ctx, testPool("a"))
	require.ErrorAs(t, err, &collision)
	assert.Equal(t, entityTypeProxyPool, collision.EntityType)
	assert.Equal(t, "a", collision.RequestedID)
	assert.Equal(t, "b", collision.StoredID)
	require.ErrorAs(t, p.DeletePool(ctx, "a"), &collision)

	stored, err := p.pools.Get(ctx, proxyEntityID("a"))
	require.NoError(t, err)
	assert.Equal(t, "b", stored.PoolID)
	assert.Equal(t, testPool("b"), stored.Pool)
	assert.Equal(t, 1, storage.Count(entityTypeProxyPool))

	// A legacy record (no PoolID) whose pool name differs collides too.
	legacy := &ProxyPoolEntity{ID: proxyEntityID("c"), Pool: testPool("d")}
	require.NoError(t, p.pools.Save(ctx, legacy))
	require.ErrorAs(t, p.SavePool(ctx, testPool("c")), &collision)
	assert.Equal(t, "d", collision.StoredID)
}

// Two persistences over one backend, as two daemon instances sharing a
// datastore: the second writer reaches the same slot after the first has
// found it empty but before the first has written. Exactly one claim wins,
// and the slot holds the winner's record.
func TestQuicBaaSProxyPersistence_TwoWritersSharingABackendCannotBothClaimASlot(t *testing.T) {
	ctx := context.Background()
	first, storage := newQuicBaaSPersistenceForTest(t)
	second := NewQuicBaaSProxyPersistence(storage, logging.DefaultLogger())
	id := proxyEntityID("a")

	var secondErr error
	secondDone := make(chan struct{})
	first.afterOwnershipCheck = func() {
		first.afterOwnershipCheck = nil
		go func() {
			secondErr = second.saveRoute(ctx, id, testRoute("b", "p"))
			close(secondDone)
		}()
		select {
		case <-secondDone:
		case <-time.After(200 * time.Millisecond):
		}
	}
	require.NoError(t, first.saveRoute(ctx, id, testRoute("a", "p")))
	<-secondDone

	var collision ErrNaturalKeyCollision
	require.ErrorAs(t, secondErr, &collision)
	assert.Equal(t, "a", collision.StoredID)
	stored, found, err := first.lookupRoute(ctx, id)
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, "a", stored.RouteID)
}

func TestErrNaturalKeyCollision_Message(t *testing.T) {
	err := ErrNaturalKeyCollision{EntityType: entityTypeProxyRoute, RequestedID: "a", StoredID: "b"}
	assert.Contains(t, err.Error(), "ProxyRoute")
	assert.Contains(t, err.Error(), `"a"`)
	assert.Contains(t, err.Error(), `"b"`)
}

func TestBuildProxyStore_InMemoryWithoutAFactory(t *testing.T) {
	logger := logging.DefaultLogger()
	store, err := buildProxyStore(nil, logger)
	require.NoError(t, err)
	assert.NotNil(t, store)
	assert.Nil(t, store.persist)

	store, err = buildProxyStore(&Config{}, logger)
	require.NoError(t, err)
	assert.Nil(t, store.persist)
	assert.Nil(t, platformStorage(nil))
	assert.Nil(t, platformStorage(&Config{}))
}

func TestBuildProxyStore_SeedsFromTheAppSection(t *testing.T) {
	ctx := context.Background()
	app := &app.App{Proxy: &proxy.ControlPlaneConfig{
		Pools:  []proxy.BackendPoolConfig{testPool("console")},
		Routes: []proxy.RouteConfig{testRoute("console", "console")},
	}}
	store, err := buildProxyStore(&Config{App: app}, logging.DefaultLogger())
	require.NoError(t, err)
	routes, _, err := store.Routes(ctx)
	require.NoError(t, err)
	assert.Len(t, routes, 1)

	app.Proxy = &proxy.ControlPlaneConfig{Routes: []proxy.RouteConfig{testRoute("r", "nope")}}
	_, err = buildProxyStore(&Config{App: app}, logging.DefaultLogger())
	assert.ErrorIs(t, err, proxy.ErrUnknownPoolID, "a refused section is a startup error")
}

// TestNewProxyGRPCServiceWithStore_WritesThrough proves the shared gRPC
// service — the one instance behind gRPC TCP/UDS, REST, QUIC, MCP and the
// embedded SDK — writes every accepted mutation through the persistent
// store, and that a second daemon built over the same backend serves what
// the first accepted.
func TestNewProxyGRPCServiceWithStore_WritesThrough(t *testing.T) {
	ctx := context.Background()
	persist, storage := newQuicBaaSPersistenceForTest(t)
	store, err := NewPersistentProxyStore(ctx, persist)
	require.NoError(t, err)
	svc := NewProxyGRPCServiceWithStore(logging.DefaultLogger(), store, nil)

	_, err = svc.CreatePool(ctx, &platformv1.CreateProxyPoolRequest{Pool: &platformv1.ProxyPool{
		Id: "web-pool", Backends: []*platformv1.ProxyBackend{{Url: "https://198.18.0.10:8443", Weight: 1}},
	}})
	require.NoError(t, err)
	_, err = svc.CreateRoute(ctx, &platformv1.CreateProxyRouteRequest{Route: &platformv1.ProxyRoute{
		Id: "web", PathPrefix: "/", PoolId: "web-pool",
		Auth: &platformv1.ProxyAuthRequirements{Mode: proxy.AuthModeMTLS},
	}})
	require.NoError(t, err)
	assert.Equal(t, 1, storage.Count(entityTypeProxyRoute))
	assert.Equal(t, 1, storage.Count(entityTypeProxyPool))

	// A restart: a new store over the same backend serves the same set.
	restarted, err := NewPersistentProxyStore(ctx, NewQuicBaaSProxyPersistence(storage, logging.DefaultLogger()))
	require.NoError(t, err)
	route, err := restarted.Route(ctx, "web")
	require.NoError(t, err)
	assert.Equal(t, proxy.AuthModeMTLS, route.Auth.Mode)
	_, version, _ := restarted.Routes(ctx)
	assert.Equal(t, uint64(1), version)

	_, err = svc.DeleteRoute(ctx, &platformv1.DeleteProxyRouteRequest{Id: "web"})
	require.NoError(t, err)
	assert.Equal(t, 0, storage.Count(entityTypeProxyRoute))
}
