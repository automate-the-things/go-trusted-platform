package vpn

import (
	"context"
	"time"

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

	// entityTypeReadBackClaim is the claim one daemon of those sharing the
	// store holds while it runs the read-back. Record n is claim epoch n:
	// the first daemon creates epoch 1 with SaveIfAbsent, and a claim whose
	// owner stopped refreshing it is taken over by creating epoch n+1, so
	// exactly one daemon holds each epoch.
	entityTypeReadBackClaim = "VPNStoreReadBackClaim"
	// defaultReadBackClaimStale is how long a claim stays the owner's
	// without a refresh before another daemon may take it over.
	defaultReadBackClaimStale = 5 * time.Minute
	// defaultReadBackPoll is how often a daemon that does not hold the
	// claim checks for the marker.
	defaultReadBackPoll = 250 * time.Millisecond
)

// readBackClaim is one epoch of the read-back claim.
type readBackClaim struct {
	ID        uint64    `json:"id"`
	ClaimedAt time.Time `json:"claimed_at"`
}

// EntityID implements the DAO entity.
func (c *readBackClaim) EntityID() uint64 { return c.ID }

// SetEntityID implements the DAO entity.
func (c *readBackClaim) SetEntityID(id uint64) { c.ID = id }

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
// which writes its index entries. It then re-indexes every record the DAO
// holds (Service.reindex), so a record the DAO stored before its type
// declared an index is listable too, and writes a marker record that makes
// later builds skip the read-back, so a record deleted through the DAO is
// never copied back.
//
// Daemons sharing the store run it once between them: the one that creates
// the read-back claim runs it, and every other one waits for the marker
// before it returns, so none serves (or accepts a revocation) while another
// may still copy old records in. Any error is returned before the marker is
// written: the caller must not serve a partial list.
func (s *Service) ReadBack(ctx context.Context, old quicbaas.Storage) error {
	if old == nil {
		return &ErrMissingDependency{Name: "the platform store"}
	}
	for {
		done, err := s.readBackDone(ctx)
		if err != nil || done {
			return err
		}
		epoch, owned, err := s.claimReadBack(ctx)
		if err != nil {
			return err
		}
		if owned {
			return s.runReadBack(ctx, old, epoch)
		}
		select {
		case <-ctx.Done():
			return &ErrStoreUnavailable{Op: "wait for another daemon's " + entityTypeStoreMarker, Cause: ctx.Err()}
		case <-time.After(s.readBackPoll):
		}
	}
}

// readBackDone reports whether the marker of a finished read-back is stored.
func (s *Service) readBackDone(ctx context.Context) (bool, error) {
	marker, err := s.markers.Get(ctx, storeMarkerID)
	switch {
	case err == nil:
		return marker.Version >= storeVersionIndexed, nil
	case quicbaassdk.IsDAONotFound(err):
		return false, nil
	default:
		return false, &ErrStoreUnavailable{Op: "get " + entityTypeStoreMarker, Cause: err}
	}
}

// claimReadBack tries to take the read-back claim: epoch 1 when no daemon
// has claimed it, or the next epoch when the current claim is stale. It
// reports the epoch and whether this call created it; a live claim of
// another daemon, or a lost race for the next epoch, is owned=false.
func (s *Service) claimReadBack(ctx context.Context) (uint64, bool, error) {
	var current *readBackClaim
	for epoch := uint64(1); ; epoch++ {
		claim, err := s.claims.Get(ctx, epoch)
		if quicbaassdk.IsDAONotFound(err) {
			break
		}
		if err != nil {
			return 0, false, &ErrStoreUnavailable{Op: "get " + entityTypeReadBackClaim, Cause: err}
		}
		current = claim
	}
	next := uint64(1)
	if current != nil {
		if s.now().Sub(current.ClaimedAt) < s.readBackStale {
			return 0, false, nil
		}
		next = current.ID + 1
	}
	stored, err := s.claims.SaveIfAbsent(ctx, &readBackClaim{ID: next, ClaimedAt: s.now()})
	if err != nil {
		return 0, false, &ErrStoreUnavailable{Op: "claim " + entityTypeReadBackClaim, Cause: err}
	}
	return next, stored, nil
}

// refreshClaim keeps the owner's claim epoch from going stale.
func (s *Service) refreshClaim(ctx context.Context, epoch uint64) error {
	if err := s.claims.Save(ctx, &readBackClaim{ID: epoch, ClaimedAt: s.now()}); err != nil {
		return &ErrStoreUnavailable{Op: "refresh " + entityTypeReadBackClaim, Cause: err}
	}
	return nil
}

// runReadBack is the read-back by the holder of claim epoch. Before the
// marker it checks that no daemon took the claim over (epoch+1 absent): a
// taken-over owner returns ErrReadBackTakenOver and writes no marker.
func (s *Service) runReadBack(ctx context.Context, old quicbaas.Storage, epoch uint64) error {
	if err := readBackType(ctx, old, s.peers, entityTypePeer, func() *Peer { return &Peer{} }); err != nil {
		return err
	}
	if err := s.refreshClaim(ctx, epoch); err != nil {
		return err
	}
	if err := readBackType(ctx, old, s.policies, entityTypePosturePolicy, func() *PosturePolicy { return &PosturePolicy{} }); err != nil {
		return err
	}
	if err := s.refreshClaim(ctx, epoch); err != nil {
		return err
	}
	if err := readBackType(ctx, old, s.leases.leases, entityTypeLease, func() *Lease { return &Lease{} }); err != nil {
		return err
	}
	if err := s.refreshClaim(ctx, epoch); err != nil {
		return err
	}
	if err := s.reindex(ctx); err != nil {
		return err
	}
	_, err := s.claims.Get(ctx, epoch+1)
	switch {
	case err == nil:
		return &ErrReadBackTakenOver{Epoch: epoch}
	case !quicbaassdk.IsDAONotFound(err):
		return &ErrStoreUnavailable{Op: "get " + entityTypeReadBackClaim, Cause: err}
	}
	if err := s.markers.Save(ctx, &storeMarker{ID: storeMarkerID, Version: storeVersionIndexed}); err != nil {
		return &ErrStoreUnavailable{Op: "save " + entityTypeStoreMarker, Cause: err}
	}
	return nil
}

// readBackType reads every old record of entityType and saves it, or the
// DAO's record under the same ID, through dao.
func readBackType[E entities.KeyValueEntity](ctx context.Context, old quicbaas.Storage, dao quicbaassdk.QRDBGenericDAO[E], entityType string, newEntity func() E) error {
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
