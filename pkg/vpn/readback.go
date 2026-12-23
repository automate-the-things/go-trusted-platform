package vpn

import (
	"context"
	"errors"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"

	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
)

const (
	// entityTypeStoreMarker records that the read-back of records written
	// before the indexed DAO has run, so it runs once. A later version may
	// re-index, but must never copy the old store again: that would bring back
	// every record deleted since.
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
// DAO, load through the DAO with their indexes. One node of the cluster runs
// it (claimReadBack): it copies every old record, re-indexes every record the
// DAO holds (Service.reindex) and then writes a marker record, after which no
// build reads the old store again. Every other node waits here for the marker,
// so no node serves, and none can delete a record, before the copy is
// complete: a record missing from the DAO before the marker was never copied,
// and one missing after it was deleted and is never copied back. A run that
// fails, times out or crashes writes no marker, so the next run copies every
// record again; the old store is the authority until the marker exists. Any
// error is returned: the caller must not serve a partial list.
//
// Nodes older than the indexed DAO read and write the old store alone, so they
// must all be stopped before the first node with it starts
// (docs/vpn/engineering.md §6).
func (s *Service) ReadBack(ctx context.Context, old quicbaas.Storage) error {
	if old == nil {
		return &ErrMissingDependency{Name: "the platform store"}
	}
	guard, ok := old.(quicbaas.GuardedCreator)
	if !ok {
		return &ErrMissingDependency{Name: "a guarded create on the platform store"}
	}
	if done, err := s.readBackDone(ctx); err != nil || done {
		return err
	}
	run, err := s.claimReadBack(ctx, guard)
	if err != nil || run == nil {
		return err
	}
	if err := run.do(ctx, func(ctx context.Context) error { return s.readBackAll(ctx, old, run) }); err != nil {
		return errors.Join(err, run.release(ctx))
	}
	return nil
}

// readBackDone reports whether the marker of a completed read-back exists.
func (s *Service) readBackDone(ctx context.Context) (bool, error) {
	marker, err := getRecord(ctx, s.markers, storeMarkerID)
	if err != nil {
		return false, err
	}
	return marker != nil && marker.Version >= storeVersionIndexed, nil
}

// readBackAll copies and re-indexes every record, then writes the marker.
func (s *Service) readBackAll(ctx context.Context, old quicbaas.Storage, run *readBackRun) error {
	// The run may have been claimed just after another completed.
	if done, err := s.readBackDone(ctx); err != nil || done {
		return err
	}
	if err := readBackType(ctx, old, s.peers, entityTypePeer, func() *Peer { return &Peer{} }, nil); err != nil {
		return err
	}
	if err := readBackType(ctx, old, s.policies, entityTypePosturePolicy, func() *PosturePolicy { return &PosturePolicy{} }, nil); err != nil {
		return err
	}
	if err := readBackType(ctx, old, s.leases.leases, entityTypeLease, func() *Lease { return &Lease{} }, (*Lease).setExpiryKey); err != nil {
		return err
	}
	if err := s.reindex(ctx); err != nil {
		return err
	}
	// Only the node that still holds the read-back says it is complete.
	if err := run.renew(ctx); err != nil {
		return &ErrStoreUnavailable{Op: "renew the read-back", Cause: err}
	}
	if err := s.markers.Save(ctx, &storeMarker{ID: storeMarkerID, Version: storeVersionIndexed}); err != nil {
		return &ErrStoreUnavailable{Op: "save " + entityTypeStoreMarker, Cause: err}
	}
	return nil
}

// readBackType copies every old record of entityType into dao. fix, when set,
// fills the fields an index reads that the old record lacks.
func readBackType[E entities.KeyValueEntity](ctx context.Context, old quicbaas.Storage, dao quicbaassdk.QRDBGenericDAO[E], entityType string, newEntity func() E, fix func(E)) error {
	fail := func(cause error) error { return &ErrStoreUnavailable{Op: "read back " + entityType, Cause: cause} }
	token := ""
	for {
		page, next, err := old.List(ctx, entityType, readBackPageSize, token, 0)
		if err != nil {
			return fail(err)
		}
		for _, stored := range page {
			record := newEntity()
			if err := datastore.DecodeEntity(stored.Data, record); err != nil {
				return fail(err)
			}
			record.SetEntityID(stored.ID)
			if fix != nil {
				fix(record)
			}
			if err := dao.Save(ctx, record); err != nil {
				return fail(err)
			}
		}
		if next == "" || len(page) == 0 {
			return nil
		}
		token = next
	}
}
