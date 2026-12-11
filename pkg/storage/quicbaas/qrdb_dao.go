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
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"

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
	scope      *qrdbIndexScope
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
	scope := &qrdbIndexScope{prefix: entityType + "/"}
	dao, err := quicbaassdk.NewDAO(qrdbScopedIndexStore(store, quicbaassdk.QRDBKVStore.RegisterEntityIndexes, scope), entityType, newEntity)
	if err != nil {
		return nil, fmt.Errorf("qrdb generic dao %q: %w", entityType, err)
	}
	return &QRDBGenericDAO[E]{
		dao:        dao,
		store:      store,
		newEntity:  newEntity,
		entityType: entityType,
		prefix:     entityType + "/",
		scope:      scope,
	}, nil
}

// qrdbUniqueIndex is a single-field unique index that QRDBGenericDAO.Save
// enforces for its own entity type.
type qrdbUniqueIndex struct {
	name          string
	jsonField     string
	caseSensitive bool
}

// qrdbIndexScope is the per-entity-type view of the shared store's
// secondary indexes (#2413). The store receives no key prefix for an index
// over the SDK transport (IndexCreate carries none), so every index covers
// every entity type's rows: Invitation.Email also lists users and
// registrations, and a unique User.Email refused a Registration or an
// Invitation to an address a user holds. Until the transport carries the
// prefix, the scope registers unique single-field indexes as non-unique,
// QRDBGenericDAO.Save checks their uniqueness within the entity type, and
// every index query result keeps only keys under the type's own prefix.
type qrdbIndexScope struct {
	prefix string
	mu     sync.Mutex
	unique []qrdbUniqueIndex
}

func (s *qrdbIndexScope) uniqueIndexes() []qrdbUniqueIndex {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]qrdbUniqueIndex(nil), s.unique...)
}

func (s *qrdbIndexScope) keys(keys [][]byte) [][]byte {
	var own [][]byte
	for _, key := range keys {
		if strings.HasPrefix(string(key), s.prefix) {
			own = append(own, key)
		}
	}
	return own
}

func (s *qrdbIndexScope) keyMap(found map[string][][]byte) map[string][][]byte {
	own := make(map[string][][]byte, len(found))
	for value, keys := range found {
		if kept := s.keys(keys); len(kept) > 0 {
			own[value] = kept
		}
	}
	return own
}

// qrdbIndexScopedStore passes every call through to the shared store and
// applies its qrdbIndexScope to index registration and index queries. The
// index element type is go-qrdb's kvstore.EntityIndex, which this package may
// not import (pkg/arch/layerguard_test.go): it is inferred from the
// QRDBKVStore method expression and its fields are read and set by name.
type qrdbIndexScopedStore[I any] struct {
	quicbaassdk.QRDBKVStore
	register func(quicbaassdk.QRDBKVStore, string, []I) error
	scope    *qrdbIndexScope
}

func (s qrdbIndexScopedStore[I]) RegisterEntityIndexes(entityType string, indexes []I) error {
	scoped := make([]I, len(indexes))
	var unique []qrdbUniqueIndex
	for i, idx := range indexes {
		v := reflect.ValueOf(&idx).Elem()
		if v.Kind() == reflect.Struct {
			names := v.FieldByName("FieldNames")
			compound := names.IsValid() && names.Len() > 0
			if f := v.FieldByName("Unique"); !compound && f.IsValid() && f.CanSet() && f.Kind() == reflect.Bool && f.Bool() {
				name := qrdbStringField(v, "IndexName")
				if name == "" {
					name = entityType + "." + qrdbStringField(v, "FieldName")
				}
				caseSensitive := v.FieldByName("CaseSensitive")
				unique = append(unique, qrdbUniqueIndex{
					name:          name,
					jsonField:     qrdbStringField(v, "JSONFieldName"),
					caseSensitive: caseSensitive.IsValid() && caseSensitive.Kind() == reflect.Bool && caseSensitive.Bool(),
				})
				f.SetBool(false)
			}
		}
		scoped[i] = idx
	}
	if err := s.register(s.QRDBKVStore, entityType, scoped); err != nil {
		return err
	}
	s.scope.mu.Lock()
	s.scope.unique = append(s.scope.unique, unique...)
	s.scope.mu.Unlock()
	return nil
}

func (s qrdbIndexScopedStore[I]) QueryIndex(ctx context.Context, indexName string, value []byte) ([][]byte, error) {
	keys, err := s.QRDBKVStore.QueryIndex(ctx, indexName, value)
	if err != nil {
		return nil, err
	}
	return s.scope.keys(keys), nil
}

func (s qrdbIndexScopedStore[I]) ScanIndex(ctx context.Context, indexName string, start, end []byte) (map[string][][]byte, error) {
	found, err := s.QRDBKVStore.ScanIndex(ctx, indexName, start, end)
	if err != nil {
		return nil, err
	}
	return s.scope.keyMap(found), nil
}

func (s qrdbIndexScopedStore[I]) QueryCompoundIndex(ctx context.Context, indexName string, values [][]byte) ([][]byte, error) {
	keys, err := s.QRDBKVStore.QueryCompoundIndex(ctx, indexName, values)
	if err != nil {
		return nil, err
	}
	return s.scope.keys(keys), nil
}

func (s qrdbIndexScopedStore[I]) ScanCompoundIndex(ctx context.Context, indexName string, prefixValues [][]byte, rangeStart, rangeEnd []byte) (map[string][][]byte, error) {
	found, err := s.QRDBKVStore.ScanCompoundIndex(ctx, indexName, prefixValues, rangeStart, rangeEnd)
	if err != nil {
		return nil, err
	}
	return s.scope.keyMap(found), nil
}

func qrdbStringField(v reflect.Value, name string) string {
	if f := v.FieldByName(name); f.IsValid() && f.Kind() == reflect.String {
		return f.String()
	}
	return ""
}

func qrdbScopedIndexStore[I any](store quicbaassdk.QRDBKVStore, register func(quicbaassdk.QRDBKVStore, string, []I) error, scope *qrdbIndexScope) quicbaassdk.QRDBKVStore {
	// I is the method's own element type, so the assertion always holds; the
	// compiler cannot see that inside the generic body.
	return any(qrdbIndexScopedStore[I]{QRDBKVStore: store, register: register, scope: scope}).(quicbaassdk.QRDBKVStore)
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

// Save persists an entity; an entity with ID 0 gets a generated ID. A value
// of a unique index already held by another entity of this type refuses the
// save; entities of other types never conflict (see qrdbIndexScope).
// Uniqueness is kept with one claim key per value (see claimKey): the claim
// is checked before the write, taken after it, and the claims of values the
// entity no longer holds are released. The check reads before it writes, so
// two concurrent saves of one value can both pass, and a record written
// without Save (the raw-record backfill) holds no claim until it is saved.
func (d *QRDBGenericDAO[E]) Save(ctx context.Context, entity E) error {
	unique := d.scope.uniqueIndexes()
	if len(unique) == 0 || any(entity) == nil {
		return d.dao.Save(ctx, entity)
	}
	want, err := qrdbIndexValues(entity, unique)
	if err != nil {
		return fmt.Errorf("qrdb generic dao %q: encode entity for unique check: %w", d.entityType, err)
	}
	var previous map[int]string
	ownKey := ""
	if id := entity.EntityID(); id != 0 {
		ownKey = d.prefix + strconv.FormatUint(id, 10)
		if previous, err = d.storedIndexValues(ctx, ownKey, unique); err != nil {
			return err
		}
	}
	for i, value := range want {
		owner, err := d.claimOwner(ctx, unique[i], value)
		if err != nil {
			return err
		}
		if owner != "" && owner != ownKey {
			return fmt.Errorf("qrdb generic dao %q: unique constraint violation on index %s", d.entityType, unique[i].name)
		}
	}
	if err := d.dao.Save(ctx, entity); err != nil {
		return err
	}
	ownKey = d.prefix + strconv.FormatUint(entity.EntityID(), 10)
	for i, value := range want {
		if err := d.putClaim(ctx, unique[i], value, ownKey); err != nil {
			return err
		}
	}
	for i, value := range previous {
		if w, ok := want[i]; ok && d.claimKey(unique[i], w) == d.claimKey(unique[i], value) {
			continue
		}
		if err := d.releaseClaim(ctx, unique[i], value, ownKey); err != nil {
			return err
		}
	}
	return nil
}

// qrdbClaim is the value stored under a unique-value claim key.
type qrdbClaim struct {
	Owner string `json:"owner"`
}

// claimKey is the key that records which entity of this type holds value in
// the unique index idx. It sits outside the "{entityType}/" prefix, so Page,
// Count and the type's index lookups never see it.
func (d *QRDBGenericDAO[E]) claimKey(idx qrdbUniqueIndex, value string) string {
	if !idx.caseSensitive {
		value = strings.ToLower(value)
	}
	return d.entityType + ".unique/" + idx.name + "/" + value
}

// claimOwner returns the key of the entity holding value in idx, or "" when
// no live entity of this type holds it. A claim whose owner was deleted or
// no longer holds the value is free.
func (d *QRDBGenericDAO[E]) claimOwner(ctx context.Context, idx qrdbUniqueIndex, value string) (string, error) {
	data, err := d.store.Get(ctx, d.claimKey(idx, value))
	if err != nil {
		return "", fmt.Errorf("qrdb generic dao %q: read claim on index %s: %w", d.entityType, idx.name, err)
	}
	if data == nil {
		return "", nil
	}
	var claim qrdbClaim
	if json.Unmarshal(data, &claim) != nil || !strings.HasPrefix(claim.Owner, d.prefix) {
		return "", nil
	}
	held, err := d.storedIndexValues(ctx, claim.Owner, []qrdbUniqueIndex{idx})
	if err != nil {
		return "", err
	}
	if v, ok := held[0]; ok && qrdbIndexValueMatches(v, value, idx.caseSensitive) {
		return claim.Owner, nil
	}
	return "", nil
}

func (d *QRDBGenericDAO[E]) putClaim(ctx context.Context, idx qrdbUniqueIndex, value, owner string) error {
	data, err := json.Marshal(qrdbClaim{Owner: owner})
	if err != nil {
		return err
	}
	if err := d.store.Put(ctx, d.claimKey(idx, value), data); err != nil {
		return fmt.Errorf("qrdb generic dao %q: claim on index %s: %w", d.entityType, idx.name, err)
	}
	return nil
}

// releaseClaim deletes the claim on value when owner still holds it.
func (d *QRDBGenericDAO[E]) releaseClaim(ctx context.Context, idx qrdbUniqueIndex, value, owner string) error {
	key := d.claimKey(idx, value)
	data, err := d.store.Get(ctx, key)
	if err != nil {
		return fmt.Errorf("qrdb generic dao %q: read claim on index %s: %w", d.entityType, idx.name, err)
	}
	var claim qrdbClaim
	if data == nil || json.Unmarshal(data, &claim) != nil || claim.Owner != owner {
		return nil
	}
	if err := d.store.Delete(ctx, key); err != nil {
		return fmt.Errorf("qrdb generic dao %q: release claim on index %s: %w", d.entityType, idx.name, err)
	}
	return nil
}

// storedIndexValues returns the unique index values of the record stored at
// key, or none when it is absent or does not decode.
func (d *QRDBGenericDAO[E]) storedIndexValues(ctx context.Context, key string, unique []qrdbUniqueIndex) (map[int]string, error) {
	data, err := d.store.Get(ctx, key)
	if err != nil {
		return nil, fmt.Errorf("qrdb generic dao %q: read %s for unique check: %w", d.entityType, key, err)
	}
	if data == nil {
		return nil, nil
	}
	values, err := qrdbIndexValuesOf(data, unique)
	if err != nil {
		return nil, nil
	}
	return values, nil
}

// qrdbIndexValues returns the entity's non-empty value for each unique index,
// keyed by the index's position in unique.
func qrdbIndexValues(entity any, unique []qrdbUniqueIndex) (map[int]string, error) {
	data, err := json.Marshal(entity)
	if err != nil {
		return nil, err
	}
	return qrdbIndexValuesOf(data, unique)
}

// qrdbIndexValuesOf is qrdbIndexValues for an encoded entity.
func qrdbIndexValuesOf(data []byte, unique []qrdbUniqueIndex) (map[int]string, error) {
	var fields map[string]any
	if err := json.Unmarshal(data, &fields); err != nil {
		return nil, err
	}
	values := make(map[int]string)
	for i, idx := range unique {
		if v := qrdbIndexValueText(fields[idx.jsonField]); v != "" {
			values[i] = v
		}
	}
	return values, nil
}

func qrdbIndexValueText(raw any) string {
	switch v := raw.(type) {
	case nil:
		return ""
	case string:
		return v
	default:
		return fmt.Sprint(v)
	}
}

func qrdbIndexValueMatches(got, want string, caseSensitive bool) bool {
	if got == "" {
		return false
	}
	if caseSensitive {
		return got == want
	}
	return strings.EqualFold(got, want)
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

// Delete removes an entity; deleting a missing entity is not an error. The
// entity's unique-value claims are released.
func (d *QRDBGenericDAO[E]) Delete(ctx context.Context, entity E) error {
	unique := d.scope.uniqueIndexes()
	if len(unique) == 0 || any(entity) == nil || entity.EntityID() == 0 {
		return d.dao.Delete(ctx, entity)
	}
	ownKey := d.prefix + strconv.FormatUint(entity.EntityID(), 10)
	held, err := d.storedIndexValues(ctx, ownKey, unique)
	if err != nil {
		return err
	}
	if err := d.dao.Delete(ctx, entity); err != nil {
		return err
	}
	for i, value := range held {
		if err := d.releaseClaim(ctx, unique[i], value, ownKey); err != nil {
			return err
		}
	}
	return nil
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
	var records []qrdbRecord
	err := d.store.Scan(ctx, d.prefix, func(key string, value []byte) error {
		id, perr := strconv.ParseUint(strings.TrimPrefix(key, d.prefix), 10, 64)
		if perr != nil || !strings.HasPrefix(key, d.prefix) {
			return nil
		}
		records = append(records, qrdbRecord{id: id, data: append([]byte(nil), value...)})
		return nil
	})
	if err != nil {
		return datastore.PageResult[E]{}, fmt.Errorf("qrdb generic dao %q: scan: %w", d.entityType, err)
	}
	descending := query.SortOrder == datastore.SortDescending
	sort.Slice(records, func(i, j int) bool {
		if descending {
			return records[i].id > records[j].id
		}
		return records[i].id < records[j].id
	})

	total := len(records)
	start := (query.Page - 1) * query.PageSize
	if start > total || start < 0 {
		start = total
	}
	end := start + query.PageSize
	if end > total || end < start {
		end = total
	}
	page := make([]E, 0, end-start)
	for _, rec := range records[start:end] {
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
