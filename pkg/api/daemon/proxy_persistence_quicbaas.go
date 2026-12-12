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
	"fmt"
	"hash/fnv"
	"reflect"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/jeremyhahn/go-trusted-platform/internal/storagelookup"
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
// errProxyIDNotUTF8 refuses a save of a route or pool ID that is not valid
// UTF-8: JSON would replace its invalid bytes, so the stored ID would not be
// the key it is stored under. It is internal; deletes take any bytes.
type errProxyIDNotUTF8 struct {
	entityType string
	id         string
}

func (e errProxyIDNotUTF8) Error() string {
	return fmt.Sprintf("%s ID %q is not valid UTF-8", e.entityType, e.id)
}

func checkProxyWriteID(entityType, id string) error {
	if !utf8.ValidString(id) {
		return errProxyIDNotUTF8{entityType: entityType, id: id}
	}
	return nil
}

// jsonStoredID is id as encoding/json stores it: each invalid UTF-8 byte
// replaced by U+FFFD.
func jsonStoredID(id string) string {
	if utf8.ValidString(id) {
		return id
	}
	var b strings.Builder
	for i := 0; i < len(id); {
		r, size := utf8.DecodeRuneInString(id[i:])
		if r == utf8.RuneError && size == 1 {
			b.WriteString("�")
		} else {
			b.WriteString(id[i : i+size])
		}
		i += size
	}
	return b.String()
}

// legacySlots records, from Load, the records stored under a slot other
// than the hash of their stored ID (saved before the UTF-8 guard under the
// hash of their original bytes), keyed by entity type and stored ID.
type legacySlots struct {
	mu    sync.Mutex
	slots map[string]uint64
}

func (l *legacySlots) key(entityType, id string) string { return entityType + "\x00" + id }

func (l *legacySlots) reset() {
	l.mu.Lock()
	l.slots = make(map[string]uint64)
	l.mu.Unlock()
}

func (l *legacySlots) note(entityType, id string, slot uint64) {
	if slot == proxyEntityID(id) {
		return
	}
	l.mu.Lock()
	if l.slots == nil {
		l.slots = make(map[string]uint64)
	}
	l.slots[l.key(entityType, id)] = slot
	l.mu.Unlock()
}

func (l *legacySlots) get(entityType, id string) (uint64, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	slot, ok := l.slots[l.key(entityType, id)]
	return slot, ok
}

func (l *legacySlots) drop(entityType, id string) {
	l.mu.Lock()
	delete(l.slots, l.key(entityType, id))
	l.mu.Unlock()
}

// slot returns the slot that holds id: the legacy slot Load found for it,
// else the hash of id's bytes. A save updates a legacy record in place
// rather than moving it, so no failure between two writes can leave the
// same ID in two slots (which would refuse the next startup).
//
// Only an ID Load returned (always valid UTF-8, as JSON decoded it) reaches
// a legacy slot. An invalid UTF-8 ID resolves to the hash of its own bytes:
// JSON replaces every invalid byte with U+FFFD, so "r\xfe" and "r\xff"
// decode alike, and a delete of one must never reach the other's record.
func (l *legacySlots) slot(entityType, id string) uint64 {
	if !utf8.ValidString(id) {
		return proxyEntityID(id)
	}
	if slot, ok := l.get(entityType, id); ok {
		return slot
	}
	return proxyEntityID(id)
}

func checkProxyNaturalKey[E interface{ naturalKey() string }](ctx context.Context, lookup func(context.Context, uint64) (E, bool, error), entityType string, id uint64, requested string) error {
	// The lookup goes through the storage's strict lookup: found=false
	// is the backend's answer that this entity is absent. A failed lookup,
	// including a not-found shard or route that Storage.Get would fold into
	// found=false, leaves the owner unknown, so the mutation is refused.
	stored, found, err := lookup(ctx, id)
	if err != nil {
		return err
	}
	if !found {
		return nil
	}
	// A record saved from non-UTF-8 bytes holds the JSON-replaced ID.
	if key := stored.naturalKey(); key != requested && key != jsonStoredID(requested) {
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
	legacy legacySlots

	// mu is shared by every persistence over the same Storage; each save
	// and delete holds it from its ownership check through its write.
	mu *sync.Mutex

	// afterOwnershipCheck, when set by a test, runs between a save's
	// ownership check and its write.
	afterOwnershipCheck func()
}

// NewQuicBaaSProxyPersistence builds the backend over a quicbaas Storage.
func NewQuicBaaSProxyPersistence(storage quicbaas.Storage, logger *logging.Logger, opts ...quicbaas.DAOOption) *QuicBaaSProxyPersistence {
	return &QuicBaaSProxyPersistence{
		routes: quicbaas.NewGenericDAO[*ProxyRouteEntity](storage, entityTypeProxyRoute,
			func() *ProxyRouteEntity { return &ProxyRouteEntity{} }, logger, opts...),
		pools: quicbaas.NewGenericDAO[*ProxyPoolEntity](storage, entityTypeProxyPool,
			func() *ProxyPoolEntity { return &ProxyPoolEntity{} }, logger, opts...),
		mu: proxyStorageLock(storage),
	}
}

// proxyStorageLocks holds one mutex per backing Storage, so every proxy
// persistence over the same backend in this process serialises its
// ownership check and the write it guards.
var proxyStorageLocks sync.Map

// proxyStorageLock returns the mutex shared by every proxy persistence
// over storage. The entity KV of the pinned go-quicbaas has no conditional
// put or delete, and its transaction client is a declared gap
// (go-quicbaas #1319), so the check and the write cannot be one datastore
// operation: writers in different processes are not serialised here.
func proxyStorageLock(storage quicbaas.Storage) *sync.Mutex {
	if storage == nil || !reflect.TypeOf(storage).Comparable() {
		return &sync.Mutex{}
	}
	mu, _ := proxyStorageLocks.LoadOrStore(storage, &sync.Mutex{})
	return mu.(*sync.Mutex)
}

// lookupRoute reads a route record through the storage's strict lookup.
func (p *QuicBaaSProxyPersistence) lookupRoute(ctx context.Context, id uint64) (*ProxyRouteEntity, bool, error) {
	return storagelookup.Lookup[*ProxyRouteEntity](ctx, p.routes, id)
}

// lookupPool reads a pool record through the storage's strict lookup.
func (p *QuicBaaSProxyPersistence) lookupPool(ctx context.Context, id uint64) (*ProxyPoolEntity, bool, error) {
	return storagelookup.Lookup[*ProxyPoolEntity](ctx, p.pools, id)
}

// proxyLoadQuery pages records in ascending entity-ID order: Load returns
// them in the order the DAO sorts them and does no sort of its own.
var proxyLoadQuery = datastore.PageQuery{Page: 1, PageSize: proxyPersistencePageSize, SortOrder: datastore.SortAscending}

// Load walks both entity types and returns every record, each type in
// ascending entity-ID order as the DAO pages it.
func (p *QuicBaaSProxyPersistence) Load(ctx context.Context) ([]proxy.RouteConfig, []proxy.BackendPoolConfig, error) {
	p.legacy.reset()
	var routes []proxy.RouteConfig
	err := p.routes.ForEachPage(ctx, proxyLoadQuery,
		func(page datastore.PageResult[*ProxyRouteEntity]) error {
			for _, e := range page.Entities {
				// Legacy records carry the key only inside Route.
				route := e.Route
				route.ID = e.naturalKey()
				p.legacy.note(entityTypeProxyRoute, route.ID, e.ID)
				routes = append(routes, route)
			}
			return nil
		})
	if err != nil {
		return nil, nil, err
	}
	var pools []proxy.BackendPoolConfig
	err = p.pools.ForEachPage(ctx, proxyLoadQuery,
		func(page datastore.PageResult[*ProxyPoolEntity]) error {
			for _, e := range page.Entities {
				pool := e.Pool
				pool.ID = e.naturalKey()
				p.legacy.note(entityTypeProxyPool, pool.ID, e.ID)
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
// A record Load found in a legacy slot is updated in that slot.
func (p *QuicBaaSProxyPersistence) SaveRoute(ctx context.Context, route proxy.RouteConfig) error {
	if err := checkProxyWriteID(entityTypeProxyRoute, route.ID); err != nil {
		return err
	}
	return p.saveRoute(ctx, p.legacy.slot(entityTypeProxyRoute, route.ID), route)
}

// saveRoute checks the owner of slot id and saves route there.
func (p *QuicBaaSProxyPersistence) saveRoute(ctx context.Context, id uint64, route proxy.RouteConfig) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := checkProxyNaturalKey(ctx, p.lookupRoute, entityTypeProxyRoute, id, route.ID); err != nil {
		return err
	}
	if p.afterOwnershipCheck != nil {
		p.afterOwnershipCheck()
	}
	return p.routes.Save(ctx, &ProxyRouteEntity{ID: id, RouteID: route.ID, Route: route})
}

// DeleteRoute removes a route by ID: the legacy record Load found for it,
// else the record under the hash of the ID's bytes.
func (p *QuicBaaSProxyPersistence) DeleteRoute(ctx context.Context, routeID string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	id := p.legacy.slot(entityTypeProxyRoute, routeID)
	if err := checkProxyNaturalKey(ctx, p.lookupRoute, entityTypeProxyRoute, id, routeID); err != nil {
		return err
	}
	if err := p.routes.Delete(ctx, &ProxyRouteEntity{ID: id}); err != nil {
		return err
	}
	p.legacy.drop(entityTypeProxyRoute, routeID)
	return nil
}

// SavePool persists a backend pool, as SaveRoute does a route.
func (p *QuicBaaSProxyPersistence) SavePool(ctx context.Context, pool proxy.BackendPoolConfig) error {
	if err := checkProxyWriteID(entityTypeProxyPool, pool.ID); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	id := p.legacy.slot(entityTypeProxyPool, pool.ID)
	if err := checkProxyNaturalKey(ctx, p.lookupPool, entityTypeProxyPool, id, pool.ID); err != nil {
		return err
	}
	return p.pools.Save(ctx, &ProxyPoolEntity{ID: id, PoolID: pool.ID, Pool: pool})
}

// DeletePool removes a backend pool by ID, as DeleteRoute does a route.
func (p *QuicBaaSProxyPersistence) DeletePool(ctx context.Context, poolID string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	id := p.legacy.slot(entityTypeProxyPool, poolID)
	if err := checkProxyNaturalKey(ctx, p.lookupPool, entityTypeProxyPool, id, poolID); err != nil {
		return err
	}
	if err := p.pools.Delete(ctx, &ProxyPoolEntity{ID: id}); err != nil {
		return err
	}
	p.legacy.drop(entityTypeProxyPool, poolID)
	return nil
}
