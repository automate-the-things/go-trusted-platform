package vpn

import (
	"context"
	"errors"
	"strconv"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"

	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
)

const (
	// entityTypeStoreMarker records that the read-back of records written
	// before the indexed DAO has run, so it runs once.
	entityTypeStoreMarker = "VPNStoreMarker"
	storeMarkerID         = 1
	storeVersionIndexed   = 1
	readBackPageSize      = 1000
)

// storeMarker is the one record of entityTypeStoreMarker.
type storeMarker struct {
	ID      uint64 `json:"id"`
	Version int    `json:"version"`
}

// EntityID implements the DAO entity.
func (m *storeMarker) EntityID() uint64 { return m.ID }

// SetEntityID implements the DAO entity.
func (m *storeMarker) SetEntityID(id uint64) { m.ID = id }

// ReadBack makes the VPNPeer, VPNPosturePolicy and VPNLease records written
// through the platform Storage, before these types moved to the indexed qrdb
// DAO, load through the DAO with their indexes. For each old record it first
// claims the record once per cluster (readBackClaimKey, a guarded create on
// the platform store) and then: when the DAO has the record under its ID
// (the two stores may share a key) the DAO's own record is saved again,
// which writes its index entries; when the DAO has none, the old record is
// copied in only if this call made the claim. A record whose claim already
// exists was read back before, by this node or another, so its absence from
// the DAO means it was deleted since: it is never copied back, not by a
// second node still in its own read-back, and not after the marker is lost
// or its version bumped. A marker record then makes later builds skip the
// read-back. Before the marker it re-indexes every record the DAO already
// holds (Service.reindex), so a record the DAO stored before its type
// declared an index is listable too. Any error is returned before the marker
// is written: the caller must not serve a partial list.
func (s *Service) ReadBack(ctx context.Context, old quicbaas.Storage) error {
	if old == nil {
		return &ErrMissingDependency{Name: "the platform store"}
	}
	guard, ok := old.(quicbaas.GuardedCreator)
	if !ok {
		return &ErrMissingDependency{Name: "a guarded create on the platform store"}
	}
	marker, err := s.markers.Get(ctx, storeMarkerID)
	switch {
	case err == nil && marker.Version >= storeVersionIndexed:
		return nil
	case err != nil && !quicbaassdk.IsDAONotFound(err):
		return &ErrStoreUnavailable{Op: "get " + entityTypeStoreMarker, Cause: err}
	}
	if err := readBackType(ctx, old, guard, s.peers, entityTypePeer, func() *Peer { return &Peer{} }, nil); err != nil {
		return err
	}
	if err := readBackType(ctx, old, guard, s.policies, entityTypePosturePolicy, func() *PosturePolicy { return &PosturePolicy{} }, nil); err != nil {
		return err
	}
	if err := readBackType(ctx, old, guard, s.leases.leases, entityTypeLease, func() *Lease { return &Lease{} }, (*Lease).setExpiryKey); err != nil {
		return err
	}
	if err := s.reindex(ctx); err != nil {
		return err
	}
	if err := s.markers.Save(ctx, &storeMarker{ID: storeMarkerID, Version: storeVersionIndexed}); err != nil {
		return &ErrStoreUnavailable{Op: "save " + entityTypeStoreMarker, Cause: err}
	}
	return nil
}

// readBackClaimKey is the guarded key that records that the old record id of
// entityType was read back. It is never released once the record is copied.
func readBackClaimKey(entityType string, id uint64) string {
	return "/gtp/vpn/readback/" + entityType + "/" + strconv.FormatUint(id, 10)
}

// readBackType reads every old record of entityType and saves it, or the
// DAO's record under the same ID, through dao. fix, when set, fills the
// fields an index reads that the old record lacks.
func readBackType[E entities.KeyValueEntity](ctx context.Context, old quicbaas.Storage, guard quicbaas.GuardedCreator, dao quicbaassdk.QRDBGenericDAO[E], entityType string, newEntity func() E, fix func(E)) error {
	token := ""
	for {
		page, next, err := old.List(ctx, entityType, readBackPageSize, token, 0)
		if err != nil {
			return &ErrStoreUnavailable{Op: "read back " + entityType, Cause: err}
		}
		for _, entity := range page {
			if err := readBackRecord(ctx, guard, dao, entityType, entity.ID, entity.Data, newEntity, fix); err != nil {
				return err
			}
		}
		if next == "" || len(page) == 0 {
			return nil
		}
		token = next
	}
}

// readBackRecord reads back one old record: it claims the record, then saves
// the DAO's copy again or, when the DAO has none and this call made the claim,
// copies the old record in. A claim made by this call is released when the
// copy fails, so the next read-back tries the record again.
func readBackRecord[E entities.KeyValueEntity](ctx context.Context, guard quicbaas.GuardedCreator, dao quicbaassdk.QRDBGenericDAO[E], entityType string, id uint64, data []byte, newEntity func() E, fix func(E)) error {
	fail := func(cause error) error { return &ErrStoreUnavailable{Op: "read back " + entityType, Cause: cause} }
	key := readBackClaimKey(entityType, id)
	claimed, err := guard.PutIfAbsent(ctx, key, []byte(entityType))
	if err != nil {
		return fail(err)
	}
	record, err := dao.Get(ctx, id)
	switch {
	case err == nil:
	case !quicbaassdk.IsDAONotFound(err):
		return fail(errors.Join(err, release(ctx, guard, key, claimed)))
	case !claimed:
		return nil
	default:
		record = newEntity()
		if err := datastore.DecodeEntity(data, record); err != nil {
			return fail(errors.Join(err, release(ctx, guard, key, claimed)))
		}
		record.SetEntityID(id)
	}
	if fix != nil {
		fix(record)
	}
	if err := dao.Save(ctx, record); err != nil {
		return fail(errors.Join(err, release(ctx, guard, key, claimed)))
	}
	return nil
}

// release removes the claim key when this call made it.
func release(ctx context.Context, guard quicbaas.GuardedCreator, key string, claimed bool) error {
	if !claimed {
		return nil
	}
	return guard.ReleaseGuarded(ctx, key)
}
