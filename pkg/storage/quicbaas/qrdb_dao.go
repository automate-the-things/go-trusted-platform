// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package quicbaas

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"

	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
)

// QRDBGenericDAO is a datastore.GenericDAO backed by the go-qrdb DAO that the
// go-quicbaas SDK re-exports (quicbaassdk.NewDAO). Entities are stored with
// the qrdb JSON codec at the key "{entityType}/{id}". Save, Delete and Count
// write and count through the go-qrdb DAO. Get and Page read the stored
// bytes themselves: Page scans the type prefix once and pages in ID order
// (the store's scan order is not stable), and both decode with
// datastore.DecodeEntity so numbers in any-typed fields read back exactly.
// Nothing lists keys.
type QRDBGenericDAO[E entities.KeyValueEntity] struct {
	dao        quicbaassdk.QRDBGenericDAO[E]
	store      quicbaassdk.QRDBKVStore
	newEntity  func() E
	entityType string
	prefix     string
}

var _ datastore.GenericDAO[entities.KeyValueEntity] = (*QRDBGenericDAO[entities.KeyValueEntity])(nil)

// NewQRDBGenericDAO builds a qrdb-backed DAO for entityType in the system
// tenant's keyspace only: the SDK client is bound to it, and system-level
// records live in the system tenant. Tenancy is never expressed by a key
// prefix; each tenant's data belongs in its own go-qrdb tenant (SPEC.md).
func NewQRDBGenericDAO[E entities.KeyValueEntity](
	store quicbaassdk.QRDBKVStore,
	entityType string,
	newEntity func() E,
) (*QRDBGenericDAO[E], error) {
	if store == nil {
		return nil, fmt.Errorf("qrdb generic dao: store cannot be nil")
	}
	dao, err := quicbaassdk.NewDAO(store, entityType, newEntity)
	if err != nil {
		return nil, fmt.Errorf("qrdb generic dao %q: %w", entityType, err)
	}
	return &QRDBGenericDAO[E]{
		dao:        dao,
		store:      store,
		newEntity:  newEntity,
		entityType: entityType,
		prefix:     entityType + "/",
	}, nil
}

// qrdbNotFoundError reports a missing entity so that errors.As finds
// ErrNotFound, errors.Is finds datastore.ErrRecordNotFound, and
// quicbaassdk.IsDAONotFound finds the qrdb NotFoundError it wraps.
type qrdbNotFoundError struct {
	notFound ErrNotFound
	cause    error
}

func (e qrdbNotFoundError) Error() string { return e.notFound.Error() }

func (e qrdbNotFoundError) Unwrap() []error {
	return []error{e.notFound, datastore.ErrRecordNotFound, e.cause}
}

// Save persists an entity; an entity with ID 0 gets a generated ID.
func (d *QRDBGenericDAO[E]) Save(ctx context.Context, entity E) error {
	return d.dao.Save(ctx, entity)
}

// Get returns the entity with the given ID, or an error matching ErrNotFound,
// datastore.ErrRecordNotFound and quicbaassdk.IsDAONotFound when it is absent.
func (d *QRDBGenericDAO[E]) Get(ctx context.Context, id uint64) (E, error) {
	var zero E
	data, err := d.store.Get(ctx, d.prefix+strconv.FormatUint(id, 10))
	if err != nil || data == nil {
		return zero, d.classifyGetError(ctx, id, err)
	}
	entity := d.newEntity()
	if err := datastore.DecodeEntity(data, entity); err != nil {
		return zero, fmt.Errorf("qrdb generic dao %q: decode entity %d: %w", d.entityType, id, err)
	}
	return entity, nil
}

// classifyGetError turns a failed or empty store read into the error Get
// returns. The go-qrdb DAO is asked only so that its not-found result maps to
// qrdbNotFoundError; its entity is never used.
func (d *QRDBGenericDAO[E]) classifyGetError(ctx context.Context, id uint64, storeErr error) error {
	_, err := d.dao.Get(ctx, id)
	if err != nil && quicbaassdk.IsDAONotFound(err) {
		return qrdbNotFoundError{
			notFound: ErrNotFound{EntityType: d.entityType, ID: id},
			cause:    err,
		}
	}
	if storeErr != nil {
		return storeErr
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("qrdb generic dao %q: entity %d changed during read", d.entityType, id)
}

// exact re-reads entities an index query answered, through Get, so that
// they decode with datastore.DecodeEntity: the SDK's decoder reads numbers in
// any-typed fields as float64 and rounds integers above 2^53. An entity
// deleted since the query is dropped, and so is one that keep, the query's
// predicate, refuses: it was updated since and no longer is an answer.
func (d *QRDBGenericDAO[E]) exact(ctx context.Context, found []E, keep func(E) bool) ([]E, error) {
	out := make([]E, 0, len(found))
	for _, entity := range found {
		got, err := d.Get(ctx, entity.EntityID())
		if err != nil {
			var missing ErrNotFound
			if errors.As(err, &missing) {
				continue
			}
			return nil, err
		}
		if keep(got) {
			out = append(out, got)
		}
	}
	return out, nil
}

// Delete removes an entity; deleting a missing entity is not an error.
func (d *QRDBGenericDAO[E]) Delete(ctx context.Context, entity E) error {
	return d.dao.Delete(ctx, entity)
}

// Count returns the number of stored entities of this type.
func (d *QRDBGenericDAO[E]) Count(ctx context.Context) (int, error) {
	return d.dao.Count(ctx)
}

// qrdbRecord is one stored entity found by Page's prefix scan.
type qrdbRecord struct {
	id   uint64
	data []byte
}

// Page returns one page of entities in ID order, ascending or descending per
// query.SortOrder. It scans the type prefix once, so page boundaries do not
// depend on the store's scan order. Page < 1 reads page 1 and PageSize < 1
// reads 25 entities. A record that does not decode fails the page.
func (d *QRDBGenericDAO[E]) Page(ctx context.Context, query datastore.PageQuery) (datastore.PageResult[E], error) {
	if query.Page < 1 {
		query.Page = 1
	}
	if query.PageSize < 1 {
		query.PageSize = 25
	}
	// The first scan reads ids only; the second copies the values of the
	// page's records, so a page holds at most PageSize values in memory.
	ids, err := scanIDs(ctx, d.store, d.prefix)
	if err != nil {
		return datastore.PageResult[E]{}, fmt.Errorf("qrdb generic dao %q: scan: %w", d.entityType, err)
	}
	if query.SortOrder == datastore.SortDescending {
		slices.Reverse(ids)
	}

	total := len(ids)
	start := (query.Page - 1) * query.PageSize
	if start > total || start < 0 {
		start = total
	}
	end := start + query.PageSize
	if end > total || end < start {
		end = total
	}
	records, err := readRecords(ctx, d.store, d.prefix, ids[start:end])
	if err != nil {
		return datastore.PageResult[E]{}, fmt.Errorf("qrdb generic dao %q: scan: %w", d.entityType, err)
	}
	page := make([]E, 0, len(records))
	for _, rec := range records {
		entity := d.newEntity()
		if err := datastore.DecodeEntity(rec.data, entity); err != nil {
			return datastore.PageResult[E]{}, fmt.Errorf("qrdb generic dao %q: decode entity %d: %w", d.entityType, rec.id, err)
		}
		page = append(page, entity)
	}
	return datastore.PageResult[E]{
		Entities: page,
		Page:     query.Page,
		PageSize: query.PageSize,
		Total:    total,
		HasMore:  end < total,
	}, nil
}

// scanIDs returns the ids of the records under prefix, ascending. It copies
// no value, so a scan costs eight bytes per record, not the record.
func scanIDs(ctx context.Context, store quicbaassdk.QRDBKVStore, prefix string) ([]uint64, error) {
	var ids []uint64
	err := store.Scan(ctx, prefix, func(key string, _ []byte) error {
		if !strings.HasPrefix(key, prefix) {
			return nil
		}
		id, perr := strconv.ParseUint(strings.TrimPrefix(key, prefix), 10, 64)
		if perr != nil {
			return nil
		}
		ids = append(ids, id)
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.Sort(ids)
	return slices.Compact(ids), nil
}

// readRecords copies the values of the records under prefix whose ids are in
// ids, and returns them in the order of ids. Only the named records are
// copied; one deleted since its id was scanned is left out.
func readRecords(ctx context.Context, store quicbaassdk.QRDBKVStore, prefix string, ids []uint64) ([]qrdbRecord, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	want := make(map[uint64]int, len(ids))
	for i, id := range ids {
		want[id] = i
	}
	found := make([][]byte, len(ids))
	err := store.Scan(ctx, prefix, func(key string, value []byte) error {
		if !strings.HasPrefix(key, prefix) {
			return nil
		}
		id, perr := strconv.ParseUint(strings.TrimPrefix(key, prefix), 10, 64)
		if perr != nil {
			return nil
		}
		if i, ok := want[id]; ok {
			found[i] = append([]byte(nil), value...)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	records := make([]qrdbRecord, 0, len(ids))
	for i, id := range ids {
		if found[i] != nil {
			records = append(records, qrdbRecord{id: id, data: found[i]})
		}
	}
	return records, nil
}

// ForEachPage calls fn for each page from query.Page on. fn returning
// datastore.ErrStopIteration stops the walk without an error.
func (d *QRDBGenericDAO[E]) ForEachPage(ctx context.Context, query datastore.PageQuery, fn datastore.PagerFunc[E]) error {
	if query.Page < 1 {
		query.Page = 1
	}
	for {
		res, err := d.Page(ctx, query)
		if err != nil {
			return err
		}
		if err := fn(res); err != nil {
			if errors.Is(err, datastore.ErrStopIteration) {
				return nil
			}
			return err
		}
		if !res.HasMore {
			return nil
		}
		query.Page++
	}
}
