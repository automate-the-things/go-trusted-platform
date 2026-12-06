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
	"hash/fnv"
	"unicode/utf8"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/proxy"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
)

// Entity type names the proxy records are stored under. They are part of
// the persisted key layout; renaming one orphans every existing record.
const (
	entityTypeProxyRoute = "ProxyRoute"
	entityTypeProxyPool  = "ProxyPool"
)

// proxyPersistencePageSize bounds one Load page; the whole set is walked.
const proxyPersistencePageSize = 500

// ProxyRouteEntity is a persisted proxy route. The entity ID is derived
// from the route's string ID so the same route always lands on the same
// record; the route itself is stored with its json tags. RouteID is the
// route's natural key, stamped on every save; records written before it
// existed carry it only inside Route, so read it through naturalKey.
//
// TODO(#2735, #2412): declare RouteID/PoolID index:"unique" and list with Find().OrderBy("ID") once go-quicbaas is bumped; drop the in-memory sort in proxy_store.go then.
type ProxyRouteEntity struct {
	ID      uint64            `json:"id"`
	RouteID string            `json:"route_id"`
	Route   proxy.RouteConfig `json:"route"`

	entities.KeyValueEntity `json:"-"`
}

// EntityID returns the entity's unique identifier.
func (e *ProxyRouteEntity) EntityID() uint64 { return e.ID }

// SetEntityID sets the entity's unique identifier.
func (e *ProxyRouteEntity) SetEntityID(id uint64) { e.ID = id }

// naturalKey returns the route ID the record belongs to, falling back to
// the embedded route for legacy records saved without RouteID.
func (e *ProxyRouteEntity) naturalKey() string {
	if e.RouteID != "" {
		return e.RouteID
	}
	return e.Route.ID
}

// ProxyPoolEntity is a persisted backend pool. PoolID is the pool's natural
// key, stamped on every save (see ProxyRouteEntity).
//
// TODO(#2735, #2412): declare RouteID/PoolID index:"unique" and list with Find().OrderBy("ID") once go-quicbaas is bumped; drop the in-memory sort in proxy_store.go then.
type ProxyPoolEntity struct {
	ID     uint64                  `json:"id"`
	PoolID string                  `json:"pool_id"`
	Pool   proxy.BackendPoolConfig `json:"pool"`

	entities.KeyValueEntity `json:"-"`
}

// EntityID returns the entity's unique identifier.
func (e *ProxyPoolEntity) EntityID() uint64 { return e.ID }

// SetEntityID sets the entity's unique identifier.
func (e *ProxyPoolEntity) SetEntityID(id uint64) { e.ID = id }

// naturalKey returns the pool ID the record belongs to, falling back to the
// embedded pool for legacy records saved without PoolID.
func (e *ProxyPoolEntity) naturalKey() string {
	if e.PoolID != "" {
		return e.PoolID
	}
	return e.Pool.ID
}

// ErrNaturalKeyCollision is returned when the entity ID derived from a
// route or pool ID already holds a record for a different ID: two names
// whose FNV-1a hashes collide. The write or delete is refused, so neither
// record is overwritten.
type ErrNaturalKeyCollision struct {
	EntityType  string
	RequestedID string
	StoredID    string
}

func (e ErrNaturalKeyCollision) Error() string {
	return fmt.Sprintf("%s %q collides with stored %q on the same entity ID", e.EntityType, e.RequestedID, e.StoredID)
}

// checkProxyNaturalKey loads the record under id and refuses when it
// belongs to a natural key other than requested. A missing record is no
// collision.
// ErrProxyIDNotUTF8 is returned when a route or pool ID is not valid UTF-8.
// The record is JSON-encoded, which replaces invalid bytes, while the
// entity ID hashes the original bytes: such an ID would collide with its
// own stored record on the next mutation, so it is refused up front.
type ErrProxyIDNotUTF8 struct {
	EntityType string
	ID         string
}

func (e ErrProxyIDNotUTF8) Error() string {
	return fmt.Sprintf("%s ID %q is not valid UTF-8", e.EntityType, e.ID)
}

// proxySlot validates id and returns its entity ID.
func proxySlot(entityType, id string) (uint64, error) {
	if !utf8.ValidString(id) {
		return 0, ErrProxyIDNotUTF8{EntityType: entityType, ID: id}
	}
	return proxyEntityID(id), nil
}

func checkProxyNaturalKey[E interface{ naturalKey() string }](ctx context.Context, get func(context.Context, uint64) (E, error), entityType string, id uint64, requested string) error {
	stored, err := get(ctx, id)
	if err != nil {
		// Only GenericDAO.Get's own ErrNotFound — the storage answered
		// found=false for this entity — is a confirmed empty slot. Any
		// other error, including a storage-layer "not found" code (a
		// missing shard or route), leaves the owner unknown, so the
		// mutation is refused with it.
		var notFound quicbaas.ErrNotFound
		if errors.As(err, &notFound) {
			return nil
		}
		return err
	}
	if key := stored.naturalKey(); key != requested {
		return ErrNaturalKeyCollision{EntityType: entityType, RequestedID: requested, StoredID: key}
	}
	return nil
}

// proxyEntityID maps a route or pool string ID onto the entity keyspace
// deterministically (FNV-1a 64), so Save is an upsert and Delete needs no
// lookup. Zero is reserved by the DAO layer as "unassigned", so it is
// avoided.
func proxyEntityID(id string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(id))
	sum := h.Sum64()
	if sum == 0 {
		return 1
	}
	return sum
}

// QuicBaaSProxyPersistence persists routes and pools through the platform's
// quicbaas DAO adapter — two entity types, one record per ID — the same
// seam every other platform entity (EAB credentials, device profiles,
// registrations) uses. It lives in the daemon, not in pkg/proxy, so the
// gatewayd import closure stays free of the SDK client.
type QuicBaaSProxyPersistence struct {
	routes *quicbaas.GenericDAO[*ProxyRouteEntity]
	pools  *quicbaas.GenericDAO[*ProxyPoolEntity]
}

// NewQuicBaaSProxyPersistence builds the backend over a quicbaas Storage.
func NewQuicBaaSProxyPersistence(storage quicbaas.Storage, logger *logging.Logger, opts ...quicbaas.DAOOption) *QuicBaaSProxyPersistence {
	return &QuicBaaSProxyPersistence{
		routes: quicbaas.NewGenericDAO[*ProxyRouteEntity](storage, entityTypeProxyRoute,
			func() *ProxyRouteEntity { return &ProxyRouteEntity{} }, logger, opts...),
		pools: quicbaas.NewGenericDAO[*ProxyPoolEntity](storage, entityTypeProxyPool,
			func() *ProxyPoolEntity { return &ProxyPoolEntity{} }, logger, opts...),
	}
}

// Load walks both entity types and returns every record.
func (p *QuicBaaSProxyPersistence) Load(ctx context.Context) ([]proxy.RouteConfig, []proxy.BackendPoolConfig, error) {
	var routes []proxy.RouteConfig
	err := p.routes.ForEachPage(ctx, datastore.PageQuery{Page: 1, PageSize: proxyPersistencePageSize},
		func(page datastore.PageResult[*ProxyRouteEntity]) error {
			for _, e := range page.Entities {
				// Legacy records carry the key only inside Route.
				route := e.Route
				route.ID = e.naturalKey()
				routes = append(routes, route)
			}
			return nil
		})
	if err != nil {
		return nil, nil, err
	}
	var pools []proxy.BackendPoolConfig
	err = p.pools.ForEachPage(ctx, datastore.PageQuery{Page: 1, PageSize: proxyPersistencePageSize},
		func(page datastore.PageResult[*ProxyPoolEntity]) error {
			for _, e := range page.Entities {
				pool := e.Pool
				pool.ID = e.naturalKey()
				pools = append(pools, pool)
			}
			return nil
		})
	if err != nil {
		return nil, nil, err
	}
	return routes, pools, nil
}

// SaveRoute upserts the route's record, refusing an entity ID collision.
func (p *QuicBaaSProxyPersistence) SaveRoute(ctx context.Context, route proxy.RouteConfig) error {
	id, err := proxySlot(entityTypeProxyRoute, route.ID)
	if err != nil {
		return err
	}
	if err := checkProxyNaturalKey(ctx, p.routes.Get, entityTypeProxyRoute, id, route.ID); err != nil {
		return err
	}
	return p.routes.Save(ctx, &ProxyRouteEntity{ID: id, RouteID: route.ID, Route: route})
}

// DeleteRoute removes the route's record, refusing an entity ID collision.
func (p *QuicBaaSProxyPersistence) DeleteRoute(ctx context.Context, routeID string) error {
	id, err := proxySlot(entityTypeProxyRoute, routeID)
	if err != nil {
		return err
	}
	if err := checkProxyNaturalKey(ctx, p.routes.Get, entityTypeProxyRoute, id, routeID); err != nil {
		return err
	}
	return p.routes.Delete(ctx, &ProxyRouteEntity{ID: id})
}

// SavePool upserts the pool's record, refusing an entity ID collision.
func (p *QuicBaaSProxyPersistence) SavePool(ctx context.Context, pool proxy.BackendPoolConfig) error {
	id, err := proxySlot(entityTypeProxyPool, pool.ID)
	if err != nil {
		return err
	}
	if err := checkProxyNaturalKey(ctx, p.pools.Get, entityTypeProxyPool, id, pool.ID); err != nil {
		return err
	}
	return p.pools.Save(ctx, &ProxyPoolEntity{ID: id, PoolID: pool.ID, Pool: pool})
}

// DeletePool removes the pool's record, refusing an entity ID collision.
func (p *QuicBaaSProxyPersistence) DeletePool(ctx context.Context, poolID string) error {
	id, err := proxySlot(entityTypeProxyPool, poolID)
	if err != nil {
		return err
	}
	if err := checkProxyNaturalKey(ctx, p.pools.Get, entityTypeProxyPool, id, poolID); err != nil {
		return err
	}
	return p.pools.Delete(ctx, &ProxyPoolEntity{ID: id})
}

// Compile-time check that the backend satisfies the seam.
var _ ProxyPersistence = (*QuicBaaSProxyPersistence)(nil)
