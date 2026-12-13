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
	"fmt"
	"reflect"
	"strings"
	"sync"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
)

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
