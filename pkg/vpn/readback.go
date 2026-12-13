package vpn

import (
	"context"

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
// DAO, load through the DAO with their indexes. For each old record: when
// the DAO has no record under its ID the old record is copied in; when it
// has one (the two stores share a key) the DAO's own record is saved again,
// which writes its index entries. A marker record then makes later builds
// skip the read-back, so a record deleted through the DAO is never copied
// back. Before the marker it re-indexes every record the DAO already holds
// (Service.reindex), so a record the DAO stored before its type declared an
// index is listable too. Any error is returned before the marker is written: the caller must
// not serve a partial list.
func (s *Service) ReadBack(ctx context.Context, old quicbaas.Storage) error {
	if old == nil {
		return &ErrMissingDependency{Name: "the platform store"}
	}
	marker, err := s.markers.Get(ctx, storeMarkerID)
	switch {
	case err == nil && marker.Version >= storeVersionIndexed:
		return nil
	case err != nil && !quicbaassdk.IsDAONotFound(err):
		return &ErrStoreUnavailable{Op: "get " + entityTypeStoreMarker, Cause: err}
	}
	if err := readBackType(ctx, old, s.peers, entityTypePeer, func() *Peer { return &Peer{} }, nil); err != nil {
		return err
	}
	if err := readBackType(ctx, old, s.policies, entityTypePosturePolicy, func() *PosturePolicy { return &PosturePolicy{} }, nil); err != nil {
		return err
	}
	setExpiry := func(l *Lease) { l.ExpiresAtUnix = l.ExpiresAt.Unix() }
	if err := readBackType(ctx, old, s.leases.leases, entityTypeLease, func() *Lease { return &Lease{} }, setExpiry); err != nil {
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

// readBackType reads every old record of entityType and saves it, or the
// DAO's record under the same ID, through dao. fix, when set, fills the
// fields an index reads that the old record lacks.
func readBackType[E entities.KeyValueEntity](ctx context.Context, old quicbaas.Storage, dao quicbaassdk.QRDBGenericDAO[E], entityType string, newEntity func() E, fix func(E)) error {
	token := ""
	for {
		page, next, err := old.List(ctx, entityType, readBackPageSize, token, 0)
		if err != nil {
			return &ErrStoreUnavailable{Op: "read back " + entityType, Cause: err}
		}
		for _, entity := range page {
			record, err := dao.Get(ctx, entity.ID)
			switch {
			case err == nil:
			case quicbaassdk.IsDAONotFound(err):
				record = newEntity()
				if err := datastore.DecodeEntity(entity.Data, record); err != nil {
					return &ErrStoreUnavailable{Op: "read back " + entityType, Cause: err}
				}
				record.SetEntityID(entity.ID)
			default:
				return &ErrStoreUnavailable{Op: "read back " + entityType, Cause: err}
			}
			if fix != nil {
				fix(record)
			}
			if err := dao.Save(ctx, record); err != nil {
				return &ErrStoreUnavailable{Op: "read back " + entityType, Cause: err}
			}
		}
		if next == "" || len(page) == 0 {
			return nil
		}
		token = next
	}
}
