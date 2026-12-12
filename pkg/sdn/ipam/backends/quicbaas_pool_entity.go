package backends

import (
	"context"
	"fmt"
	"net/netip"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
)

// entityTypePoolEntity is the qrdb entity type of IPAM pools stored through
// the DAO (row 7 of ruling 1372, #2418). It is distinct from entityTypePool,
// the retired raw KV rows, which are not migrated (owner ruling 1872: a
// deployment is wiped and redeployed).
const entityTypePoolEntity = "ipam_pool_entity"

// defaultPoolPageSize is the DAO page size ListPools reads with.
const defaultPoolPageSize = 100

// poolEntity is an ipam.Pool as a qrdb entity. Name and CIDR carry unique
// secondary indexes maintained by the store on the same write as the pool,
// which replaces the hand ipam_index rows: no index can drift from its pool.
//
// Pools are system-tenant: they describe the platform's own address plan and
// carry no tenant field.
type poolEntity struct {
	ID   uint64     `json:"id"`
	Name string     `json:"name" index:"unique"`
	CIDR string     `json:"cidr" index:"unique"`
	Pool *ipam.Pool `json:"pool"`
}

// EntityID implements the qrdb Entity interface.
func (e *poolEntity) EntityID() uint64 { return e.ID }

// SetEntityID implements the qrdb Entity interface.
func (e *poolEntity) SetEntityID(id uint64) { e.ID = id }

// poolEntityStore keeps IPAM pools as qrdb entities. Its ID is the FNV hash
// of the pool ID (stringToID), the same key the raw rows use.
type poolEntityStore struct {
	dao      quicbaassdk.QRDBGenericDAO[*poolEntity]
	pageSize int
}

// newPoolEntityStore builds the pool DAO on store, registering the Name and
// CIDR indexes.
func newPoolEntityStore(store quicbaassdk.QRDBKVStore) (*poolEntityStore, error) {
	if store == nil {
		return nil, ipam.ErrBackendUnavailable
	}
	dao, err := quicbaassdk.NewDAO(store, entityTypePoolEntity, func() *poolEntity { return &poolEntity{} })
	if err != nil {
		return nil, fmt.Errorf("ipam: pool DAO: %w", err)
	}
	return &poolEntityStore{dao: dao, pageSize: defaultPoolPageSize}, nil
}

// create stores pool once. An existing pool ID is ErrPoolAlreadyExists, a
// name held by another pool ErrPoolNameExists and an identical CIDR
// ErrPoolCIDROverlaps (overlapping, non-identical CIDRs are the caller's
// check). The write is one atomic SaveIfAbsent, and the store keeps the Name
// and CIDR indexes unique on that same write, so of two racing creates
// exactly one is stored and a refused create leaves nothing behind.
func (s *poolEntityStore) create(ctx context.Context, pool *ipam.Pool) error {
	if pool == nil || pool.ID == "" {
		return ipam.ErrInvalidPoolID
	}
	e := &poolEntity{ID: stringToID(pool.ID), Name: pool.Name, CIDR: pool.CIDR.String(), Pool: pool}
	stored, err := s.dao.SaveIfAbsent(ctx, e)
	if err != nil {
		// The store refuses a write that breaks a unique index, with an
		// error whose type depends on the transport: name the conflict
		// from the indexes themselves.
		if conflict := s.uniqueConflict(ctx, e); conflict != nil {
			return conflict
		}
		return &ipam.ErrStorageOperation{Operation: "put", Key: pool.ID, Cause: err}
	}
	if !stored {
		return ipam.ErrPoolAlreadyExists
	}
	return nil
}

// update overwrites a stored pool in one Save; the store moves its Name and
// CIDR index entries on that same write, so a rename leaves no stale name
// behind and no window in which the pool resolves by neither name. A name or
// CIDR held by another pool is refused with ErrPoolNameExists or
// ErrPoolCIDROverlaps before the write. The caller has checked the pool
// exists and holds the backend's poolMu.
func (s *poolEntityStore) update(ctx context.Context, pool *ipam.Pool) error {
	if pool == nil || pool.ID == "" {
		return ipam.ErrInvalidPoolID
	}
	e := &poolEntity{ID: stringToID(pool.ID), Name: pool.Name, CIDR: pool.CIDR.String(), Pool: pool}
	if conflict := s.uniqueConflict(ctx, e); conflict != nil {
		return conflict
	}
	if err := s.dao.Save(ctx, e); err != nil {
		if conflict := s.uniqueConflict(ctx, e); conflict != nil {
			return conflict
		}
		return &ipam.ErrStorageOperation{Operation: "put", Key: pool.ID, Cause: err}
	}
	return nil
}

// delete removes the pool entity; the DAO drops its Name and CIDR index
// entries with it, so no index outlives the pool.
func (s *poolEntityStore) delete(ctx context.Context, pool *ipam.Pool) error {
	if pool == nil || pool.ID == "" {
		return ipam.ErrInvalidPoolID
	}
	e := &poolEntity{ID: stringToID(pool.ID), Name: pool.Name, CIDR: pool.CIDR.String(), Pool: pool}
	if err := s.dao.Delete(ctx, e); err != nil {
		if quicbaassdk.IsDAONotFound(err) {
			return ipam.ErrPoolNotFound
		}
		return &ipam.ErrStorageOperation{Operation: "delete", Key: pool.ID, Cause: err}
	}
	return nil
}

// uniqueConflict reports the error for a Name or CIDR held by a pool other
// than e, or nil when neither is. A failed index query is returned as an
// ipam.ErrStorageOperation, never read as "no conflict"; callers return
// any non-nil result as is.
func (s *poolEntityStore) uniqueConflict(ctx context.Context, e *poolEntity) error {
	for _, c := range []struct {
		field, value string
		err          error
	}{
		{"Name", e.Name, ipam.ErrPoolNameExists},
		{"CIDR", e.CIDR, ipam.ErrPoolCIDROverlaps},
	} {
		holders, err := s.dao.QueryByIndex(ctx, c.field, c.value)
		if err != nil {
			return &ipam.ErrStorageOperation{Operation: "query", Key: c.field, Cause: err}
		}
		for _, h := range holders {
			if h.ID != e.ID {
				return c.err
			}
		}
	}
	return nil
}

// get returns the pool with ID id, or ErrPoolNotFound.
func (s *poolEntityStore) get(ctx context.Context, id string) (*ipam.Pool, error) {
	e, err := s.dao.Get(ctx, stringToID(id))
	if err != nil {
		if quicbaassdk.IsDAONotFound(err) {
			return nil, ipam.ErrPoolNotFound
		}
		return nil, &ipam.ErrStorageOperation{Operation: "get", Key: id, Cause: err}
	}
	if e.Pool == nil || e.Pool.ID != id {
		return nil, ipam.ErrPoolNotFound
	}
	return e.Pool, nil
}

// getByName resolves a pool through the unique Name index.
func (s *poolEntityStore) getByName(ctx context.Context, name string) (*ipam.Pool, error) {
	return s.getByIndex(ctx, "Name", name)
}

// getByCIDR resolves a pool through the unique CIDR index.
func (s *poolEntityStore) getByCIDR(ctx context.Context, cidr netip.Prefix) (*ipam.Pool, error) {
	return s.getByIndex(ctx, "CIDR", cidr.String())
}

func (s *poolEntityStore) getByIndex(ctx context.Context, field, value string) (*ipam.Pool, error) {
	holders, err := s.dao.QueryByIndex(ctx, field, value)
	if err != nil {
		return nil, &ipam.ErrStorageOperation{Operation: "query", Key: field + ":" + value, Cause: err}
	}
	// The index is unique: at most one holder.
	for _, h := range holders {
		if h.Pool != nil {
			return h.Pool, nil
		}
	}
	return nil, ipam.ErrPoolNotFound
}

// list returns every pool, read page by page through the DAO pager.
func (s *poolEntityStore) list(ctx context.Context) ([]*ipam.Pool, error) {
	var pools []*ipam.Pool
	q := quicbaassdk.QRDBPageQuery{Page: 1, PageSize: s.pageSize}
	err := s.dao.ForEachPage(ctx, q, func(page quicbaassdk.QRDBPageResult[*poolEntity]) error {
		for _, e := range page.Entities {
			if e.Pool != nil {
				pools = append(pools, e.Pool)
			}
		}
		return nil
	})
	if err != nil {
		return nil, &ipam.ErrStorageOperation{Operation: "list", Key: entityTypePoolEntity, Cause: err}
	}
	return pools, nil
}
