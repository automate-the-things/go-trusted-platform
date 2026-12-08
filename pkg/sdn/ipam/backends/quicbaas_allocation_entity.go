package backends

import (
	"context"
	"fmt"
	"net/netip"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
)

// entityTypeAllocationEntity is the qrdb entity type of IPAM allocations
// stored through the DAO (row 7 of ruling 1372, #2418). It is distinct from
// entityTypeAllocation, the retired raw KV rows, which are not migrated (owner ruling
// 1872: a deployment is wiped and redeployed).
const entityTypeAllocationEntity = "ipam_allocation_entity"

// allocationEntity is an ipam.Allocation as a qrdb entity. Its ID is the FNV
// hash of the address (stringToID), the key the raw rows use, so one address
// holds at most one record; Address is also a unique index and PoolID an
// index the store keeps on the same write.
type allocationEntity struct {
	ID         uint64           `json:"id"`
	PoolID     string           `json:"pool_id" index:"true"`
	Address    string           `json:"address" index:"unique"`
	Allocation *ipam.Allocation `json:"allocation"`
}

// EntityID implements the qrdb Entity interface.
func (e *allocationEntity) EntityID() uint64 { return e.ID }

// SetEntityID implements the qrdb Entity interface.
func (e *allocationEntity) SetEntityID(id uint64) { e.ID = id }

// allocationEntityStore keeps IPAM allocations as qrdb entities.
type allocationEntityStore struct {
	dao      quicbaassdk.QRDBGenericDAO[*allocationEntity]
	pageSize int
}

// newAllocationEntityStore builds the allocation DAO on store, registering
// the PoolID and Address indexes.
func newAllocationEntityStore(store quicbaassdk.QRDBKVStore) (*allocationEntityStore, error) {
	if store == nil {
		return nil, ipam.ErrBackendUnavailable
	}
	dao, err := quicbaassdk.NewDAO(store, entityTypeAllocationEntity, func() *allocationEntity { return &allocationEntity{} })
	if err != nil {
		return nil, fmt.Errorf("ipam: allocation DAO: %w", err)
	}
	return &allocationEntityStore{dao: dao, pageSize: defaultPoolPageSize}, nil
}

// create stores alloc as the holder of its address. The write is one atomic
// SaveIfAbsent, so of racing creates for one address exactly one is stored
// and the others get ErrIPConflict, leaving the holder as it is.
//
// The store keeps only held addresses: release deletes the record, so a
// free address has none. A record is never removed to make room for a
// create, as a delete racing another create could drop the new holder.
func (s *allocationEntityStore) create(ctx context.Context, alloc *ipam.Allocation) error {
	if alloc == nil || !alloc.IP.IsValid() {
		return ipam.ErrInvalidIP
	}
	addr := alloc.IP.String()
	e := &allocationEntity{ID: stringToID(addr), PoolID: alloc.PoolID, Address: addr, Allocation: alloc}
	stored, err := s.dao.SaveIfAbsent(ctx, e)
	if err != nil {
		return &ipam.ErrStorageOperation{Operation: "put", Key: addr, Cause: err}
	}
	if stored {
		return nil
	}
	conflict := &ipam.ErrIPConflict{IP: alloc.IP}
	if holder, err := s.dao.Get(ctx, e.ID); err == nil && holder.Allocation != nil {
		conflict.DeviceID = holder.Allocation.DeviceID
	}
	return conflict
}

// save rewrites the allocation that holds alloc.IP (a renewal or a status
// change); the address and pool keep their index entries.
func (s *allocationEntityStore) save(ctx context.Context, alloc *ipam.Allocation) error {
	if alloc == nil || !alloc.IP.IsValid() {
		return ipam.ErrInvalidIP
	}
	addr := alloc.IP.String()
	e := &allocationEntity{ID: stringToID(addr), PoolID: alloc.PoolID, Address: addr, Allocation: alloc}
	if err := s.dao.Save(ctx, e); err != nil {
		return &ipam.ErrStorageOperation{Operation: "put", Key: addr, Cause: err}
	}
	return nil
}

// get returns the allocation holding ip, or ErrAllocationNotFound.
func (s *allocationEntityStore) get(ctx context.Context, ip netip.Addr) (*ipam.Allocation, error) {
	addr := ip.String()
	e, err := s.dao.Get(ctx, stringToID(addr))
	if err != nil {
		if quicbaassdk.IsDAONotFound(err) {
			return nil, ipam.ErrAllocationNotFound
		}
		return nil, &ipam.ErrStorageOperation{Operation: "get", Key: addr, Cause: err}
	}
	if e.Allocation == nil || e.Address != addr {
		return nil, ipam.ErrAllocationNotFound
	}
	return e.Allocation, nil
}

// listByPool returns the allocations of poolID through the PoolID index.
func (s *allocationEntityStore) listByPool(ctx context.Context, poolID string) ([]*ipam.Allocation, error) {
	holders, err := s.dao.QueryByIndex(ctx, "PoolID", poolID)
	if err != nil {
		return nil, &ipam.ErrStorageOperation{Operation: "query", Key: "PoolID:" + poolID, Cause: err}
	}
	allocs := make([]*ipam.Allocation, 0, len(holders))
	for _, h := range holders {
		if h.Allocation != nil {
			allocs = append(allocs, h.Allocation)
		}
	}
	return allocs, nil
}

// forEach pages through every allocation through the DAO.
func (s *allocationEntityStore) forEach(ctx context.Context, fn func(*ipam.Allocation) error) error {
	q := quicbaassdk.QRDBPageQuery{Page: 1, PageSize: s.pageSize}
	err := s.dao.ForEachPage(ctx, q, func(page quicbaassdk.QRDBPageResult[*allocationEntity]) error {
		for _, e := range page.Entities {
			if e.Allocation == nil {
				continue
			}
			if err := fn(e.Allocation); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return &ipam.ErrStorageOperation{Operation: "list", Key: entityTypeAllocationEntity, Cause: err}
	}
	return nil
}

// release removes the record holding ip, with its index entries; releasing a
// free address is a no-op.
func (s *allocationEntityStore) release(ctx context.Context, ip netip.Addr) error {
	addr := ip.String()
	e, err := s.dao.Get(ctx, stringToID(addr))
	if err != nil {
		if quicbaassdk.IsDAONotFound(err) {
			return nil
		}
		return &ipam.ErrStorageOperation{Operation: "get", Key: addr, Cause: err}
	}
	if err := s.dao.Delete(ctx, e); err != nil {
		return &ipam.ErrStorageOperation{Operation: "delete", Key: addr, Cause: err}
	}
	return nil
}
