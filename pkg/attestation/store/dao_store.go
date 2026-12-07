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

package store

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/manifest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
)

// Entity type names the attestation records are stored under. They are
// part of the persisted key layout; renaming one orphans every record.
const (
	entityTypeAttestationManifest = "AttestationManifest"
	entityTypeAttestationEvent    = "AttestationEvent"
	entityTypeAttestationReport   = "AttestationReport"
)

// daoStorePageSize bounds one storage List call; the whole set is walked
// by following List continuation tokens.
const daoStorePageSize = 500

// AttestationManifestEntity is a persisted host manifest. The lookup
// fields are copied out of the manifest so an index can be declared on
// them later.
type AttestationManifestEntity struct {
	ID         uint64                 `json:"id"`
	ManifestID string                 `json:"manifest_id"`
	HostID     string                 `json:"host_id"`
	At         time.Time              `json:"at"`
	Manifest   *manifest.HostManifest `json:"manifest"`

	entities.KeyValueEntity `json:"-"`
}

// EntityID returns the entity's unique identifier.
func (e *AttestationManifestEntity) EntityID() uint64 { return e.ID }

// SetEntityID sets the entity's unique identifier.
func (e *AttestationManifestEntity) SetEntityID(id uint64) { e.ID = id }

// AttestationEventEntity is a persisted attestation event.
type AttestationEventEntity struct {
	ID         uint64    `json:"id"`
	EventID    string    `json:"event_id"`
	HostID     string    `json:"host_id"`
	ManifestID string    `json:"manifest_id"`
	Kind       EventKind `json:"kind"`
	At         time.Time `json:"at"`
	Event      *Event    `json:"event"`

	entities.KeyValueEntity `json:"-"`
}

// EntityID returns the entity's unique identifier.
func (e *AttestationEventEntity) EntityID() uint64 { return e.ID }

// SetEntityID sets the entity's unique identifier.
func (e *AttestationEventEntity) SetEntityID(id uint64) { e.ID = id }

// attestationEntityID maps a manifest or event string ID onto the entity
// keyspace deterministically (FNV-1a 64), so Save is an upsert and a
// repeated import rewrites the same record. Zero is reserved by the DAO
// layer as "unassigned", so it is avoided.
func attestationEntityID(id string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(id))
	sum := h.Sum64()
	if sum == 0 {
		return 1
	}
	return sum
}

// DAOStore is the replicated Store: manifests and events live on the
// platform's quicbaas GenericDAO seam, so every HA node reads the same
// records. It is safe for concurrent use (the storage serialises).
type DAOStore struct {
	storage   quicbaas.Storage
	logger    *logging.Logger
	manifests *quicbaas.GenericDAO[*AttestationManifestEntity]
	events    *quicbaas.GenericDAO[*AttestationEventEntity]
	reports   *quicbaas.GenericDAO[*AttestationReportEntity]
}

var _ Store = (*DAOStore)(nil)

// NewDAOStore builds a DAOStore over a quicbaas Storage.
func NewDAOStore(storage quicbaas.Storage, logger *logging.Logger, opts ...quicbaas.DAOOption) (*DAOStore, error) {
	if storage == nil {
		return nil, errInvalidStoreConfig{Field: "storage", Reason: "nil"}
	}
	manifests := quicbaas.NewGenericDAO[*AttestationManifestEntity](storage, entityTypeAttestationManifest,
		func() *AttestationManifestEntity { return &AttestationManifestEntity{} }, logger, opts...)
	events := quicbaas.NewGenericDAO[*AttestationEventEntity](storage, entityTypeAttestationEvent,
		func() *AttestationEventEntity { return &AttestationEventEntity{} }, logger, opts...)
	reports := quicbaas.NewGenericDAO[*AttestationReportEntity](storage, entityTypeAttestationReport,
		func() *AttestationReportEntity { return &AttestationReportEntity{} }, logger, opts...)
	return &DAOStore{
		storage:   storage,
		logger:    logger,
		manifests: manifests,
		events:    events,
		reports:   reports,
	}, nil
}

// PutManifest upserts the manifest's record.
func (s *DAOStore) PutManifest(m *manifest.HostManifest) error {
	if m == nil {
		return errInvalidStoreConfig{Field: "manifest", Reason: "nil"}
	}
	if m.ID == "" {
		return errInvalidStoreConfig{Field: "manifest.id", Reason: "empty"}
	}
	if err := validManifestID(m.ID); err != nil {
		return err
	}
	return s.manifests.Save(context.Background(), &AttestationManifestEntity{
		ID:         attestationEntityID(m.ID),
		ManifestID: m.ID,
		HostID:     m.HostID,
		At:         m.Timestamp,
		Manifest:   m,
	})
}

// GetManifest loads a manifest by ID.
func (s *DAOStore) GetManifest(id string) (*manifest.HostManifest, error) {
	if err := validManifestID(id); err != nil {
		return nil, err
	}
	e, err := s.manifests.Get(context.Background(), attestationEntityID(id))
	if err != nil {
		var nf quicbaas.ErrNotFound
		if errors.As(err, &nf) {
			return nil, ErrManifestNotFound{ID: id}
		}
		return nil, err
	}
	// A hash collision or an empty record is not this manifest.
	if e == nil || e.Manifest == nil || e.ManifestID != id {
		return nil, ErrManifestNotFound{ID: id}
	}
	return e.Manifest, nil
}

// DeleteManifest removes a manifest; a missing one is ErrManifestNotFound.
func (s *DAOStore) DeleteManifest(id string) error {
	if _, err := s.GetManifest(id); err != nil {
		return err
	}
	return s.manifests.Delete(context.Background(), &AttestationManifestEntity{ID: attestationEntityID(id)})
}

// PutEvent persists an event. If e.ID is empty a new ID is assigned.
func (s *DAOStore) PutEvent(e *Event) error {
	return s.PutEventContext(context.Background(), e)
}

// PutEventContext writes e like PutEvent, but writes nothing when ctx is
// already done.
func (s *DAOStore) PutEventContext(ctx context.Context, e *Event) error {
	if e == nil {
		return errInvalidStoreConfig{Field: "event", Reason: "nil"}
	}
	if e.ID == "" {
		id, err := newEventID()
		if err != nil {
			return err
		}
		e.ID = id
	}
	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now().UTC()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.events.Save(ctx, &AttestationEventEntity{
		ID:         attestationEntityID(e.ID),
		EventID:    e.ID,
		HostID:     e.HostID,
		ManifestID: e.ManifestID,
		Kind:       e.Kind,
		At:         e.Timestamp,
		Event:      e,
	})
}

// ListManifests returns the matching manifests newest first.
//
// TODO(#2735, #2412): Since/Until/Limit through ScanByIndex(At) plus
// PageQuery, and declare the HostID, ManifestID, Kind and At indexes,
// once the go-quicbaas bump (#2735) and the qrdb-backed GenericDAO
// (row 1, #2412) land.
func (s *DAOStore) ListManifests(filter ListFilter) ([]*manifest.HostManifest, error) {
	ctx := context.Background()
	var out []*manifest.HostManifest
	add := func(e *AttestationManifestEntity) {
		if e == nil || e.Manifest == nil || !matchesManifest(filter, e.Manifest) {
			return
		}
		out = append(out, e.Manifest)
	}
	// Storage.Query returns only its first page and does not filter, and
	// offset pages re-read storage per page, so a write between pages
	// repeats or drops records. Walk storage once and filter here.
	err := daoSnapshot(ctx, s, s.manifests.EntityType(), s.manifests.ShardID(), s.manifests.RequestTimeout(),
		func() *AttestationManifestEntity { return &AttestationManifestEntity{} }, add)
	if err != nil {
		return nil, err
	}
	return sortLimitManifests(out, filter.Limit), nil
}

// ListEvents returns the matching events newest first.
//
// TODO(#2735, #2412): Since/Until/Limit through ScanByIndex(At) plus
// PageQuery, and declare the HostID, ManifestID, Kind and At indexes,
// once the go-quicbaas bump (#2735) and the qrdb-backed GenericDAO
// (row 1, #2412) land.
func (s *DAOStore) ListEvents(filter EventFilter) ([]*Event, error) {
	ctx := context.Background()
	var out []*Event
	add := func(e *AttestationEventEntity) {
		if e == nil || e.Event == nil || !matchesEvent(filter, e.Event) {
			return
		}
		out = append(out, e.Event)
	}
	// Storage.Query returns only its first page and does not filter, and
	// offset pages re-read storage per page, so a write between pages
	// repeats or drops records. Walk storage once and filter here.
	err := daoSnapshot(ctx, s, s.events.EntityType(), s.events.ShardID(), s.events.RequestTimeout(),
		func() *AttestationEventEntity { return &AttestationEventEntity{} }, add)
	if err != nil {
		return nil, err
	}
	return sortLimitEvents(out, filter.Limit), nil
}

// errDAOListToken reports a storage List continuation token that did not
// advance, which would otherwise loop forever.
type errDAOListToken struct {
	EntityType string
	Token      string
}

func (e errDAOListToken) Error() string {
	return fmt.Sprintf("attestation store: list %s: continuation token %q repeated", e.EntityType, e.Token)
}

// daoSnapshot walks every stored entity of entityType once, following
// storage List continuation tokens, and passes each decoded entity to fn.
// It is one traversal, unlike GenericDAO.ForEachPage, whose every page
// re-reads the whole set and applies an offset to it. An entity that does
// not decode is logged and skipped, as GenericDAO.Page does.
func daoSnapshot[E any](ctx context.Context, s *DAOStore, entityType string, shardID uint64, timeout time.Duration, newEntity func() E, fn func(E)) error {
	token := ""
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		// Each page is one storage request: bound it by the DAO's request
		// timeout like GenericDAO does, so a stalled backend cannot hold the
		// listing (and its caller) forever.
		pageCtx, cancel := context.WithTimeout(ctx, timeout)
		batch, next, err := s.storage.List(pageCtx, entityType, daoStorePageSize, token, shardID)
		cancel()
		if err != nil {
			return err
		}
		for _, raw := range batch {
			if raw == nil {
				continue
			}
			entity := newEntity()
			if err := datastore.DecodeEntity(raw.Data, entity); err != nil {
				if s.logger != nil {
					s.logger.Warn("attestation store: skipping undecodable entity",
						"type", entityType, "id", raw.ID, "error", err)
				}
				continue
			}
			fn(entity)
		}
		if next == "" {
			return nil
		}
		if next == token {
			return errDAOListToken{EntityType: entityType, Token: next}
		}
		token = next
	}
}

// ImportResult counts the records ImportFileStore copied.
type ImportResult struct {
	Manifests int
	Events    int
	// Reports counts the file reports the shared store now holds: written
	// by this import or already there at the same collection time.
	Reports int
	// ReportsKept counts the file reports not imported because the shared
	// store already holds a newer report for that device.
	ReportsKept int
}

// ImportFileStore copies every manifest and event of src into dst,
// keeping IDs and timestamps. Entity IDs derive from the string IDs, so a
// second run rewrites the same records: the import is idempotent.
func ImportFileStore(ctx context.Context, src *FileStore, dst *DAOStore) (ImportResult, error) {
	var res ImportResult
	if src == nil {
		return res, errInvalidStoreConfig{Field: "source", Reason: "nil"}
	}
	if dst == nil {
		return res, errInvalidStoreConfig{Field: "destination", Reason: "nil"}
	}
	// Strict readers: an unreadable or malformed source file fails the
	// import with its path instead of being skipped.
	manifests, err := src.readAllManifestsStrict()
	if err != nil {
		return res, err
	}
	for _, m := range manifests {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		if err := dst.PutManifest(m); err != nil {
			return res, &WrappedError{Msg: fmt.Sprintf("attestation/store: import manifest %s", m.ID), Err: err}
		}
		res.Manifests++
	}
	events, err := src.readAllEventsStrict()
	if err != nil {
		return res, err
	}
	for _, e := range events {
		if err := dst.PutEventContext(ctx, e); err != nil {
			return res, &WrappedError{Msg: fmt.Sprintf("attestation/store: import event %s", e.ID), Err: err}
		}
		res.Events++
	}
	reports, err := src.readAllReportsStrict()
	if err != nil {
		return res, err
	}
	// The import runs at every daemon start, and the node-local files are
	// not written once the node serves the shared store: a file report
	// replaces a shared one only when it was collected later.
	current, err := dst.Reports()
	if err != nil {
		return res, &WrappedError{Msg: "attestation/store: import reports: read shared reports", Err: err}
	}
	collected := make(map[string]time.Time, len(current))
	for _, r := range current {
		collected[r.DeviceID] = r.CollectedAt
	}
	for _, r := range reports {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		if at, ok := collected[r.DeviceID]; ok && !r.CollectedAt.After(at) {
			if at.After(r.CollectedAt) {
				res.ReportsKept++
			} else {
				res.Reports++
			}
			continue
		}
		if err := dst.PutReport(r); err != nil {
			return res, &WrappedError{Msg: fmt.Sprintf("attestation/store: import report %s", r.DeviceID), Err: err}
		}
		res.Reports++
	}
	return res, nil
}
