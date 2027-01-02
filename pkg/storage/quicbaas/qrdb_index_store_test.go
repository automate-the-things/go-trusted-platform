package quicbaas

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"sync"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
)

// indexServingStore is an in-memory quicbaassdk.QRDBKVStore that serves
// secondary indexes, for DAO tests that need index lookups without the
// go-qrdb memory store (pkg/arch forbids importing go-qrdb here).
//
// The index definition type I is the SDK's (qrdb's EntityIndex); this package
// cannot name it, so it is inferred from the interface's method expression and
// its fields are read by name with reflection. Indexes are answered by scanning
// the stored JSON values at query time, so writes need no index upkeep.
type indexServingStore[I any] struct {
	mu      sync.Mutex
	data    map[string][]byte
	indexes map[string]storeIndex
	scans   int // Scan and List calls: reads of a whole key prefix
}

// scanCounter is the indexServingStore seen through its scan count, which a
// test reads to assert that an indexed lookup made no full scan.
type scanCounter interface {
	scanCount() int
}

func (s *indexServingStore[I]) scanCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.scans
}

// storeIndex is one registered index: the key prefix it covers and the JSON
// fields (one for a single-field index, several for a compound one).
type storeIndex struct {
	prefix string
	fields []string
	unique bool
	sparse bool // a document whose indexed field is empty is not indexed
	fold   bool // case-insensitive: string values compare lower-cased
}

// values returns the index's field values of one stored JSON document, and
// false when the document does not carry every indexed field.
func (idx storeIndex) values(doc []byte) ([][]byte, bool) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(doc, &fields); err != nil {
		return nil, false
	}
	vals := make([][]byte, 0, len(idx.fields))
	for _, f := range idx.fields {
		b, ok := fieldBytes(fields[f])
		if !ok || (idx.sparse && len(b) == 0) {
			return nil, false
		}
		vals = append(vals, idx.norm(b))
	}
	return vals, true
}

// norm folds a value's case when the index is case-insensitive.
func (idx storeIndex) norm(b []byte) []byte {
	if idx.fold {
		return bytes.ToLower(b)
	}
	return b
}

func equalValues(a, b [][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !bytes.Equal(a[i], b[i]) {
			return false
		}
	}
	return true
}

// checkUnique refuses a write of value under key that would give a unique
// index a second key for one value. The caller holds s.mu.
func (s *indexServingStore[I]) checkUnique(key string, value []byte) error {
	for name, idx := range s.indexes {
		if !idx.unique || !strings.HasPrefix(key, idx.prefix) {
			continue
		}
		vals, ok := idx.values(value)
		if !ok {
			continue
		}
		for _, k := range s.sortedKeys(idx.prefix) {
			if k == key {
				continue
			}
			if other, ok := idx.values(s.data[k]); ok && equalValues(vals, other) {
				return fmt.Errorf("index store: unique index %q: value already held by %q", name, k)
			}
		}
	}
	return nil
}

// newIndexServingStore returns an empty index-serving store.
func newIndexServingStore() quicbaassdk.QRDBKVStore {
	return indexServingAsStore(quicbaassdk.QRDBKVStore.RegisterEntityIndexes)
}

// I is inferred from the method expression of the SDK interface.
func indexServingAsStore[I any](_ func(quicbaassdk.QRDBKVStore, string, []I) error) quicbaassdk.QRDBKVStore {
	return any(&indexServingStore[I]{
		data:    map[string][]byte{},
		indexes: map[string]storeIndex{},
	}).(quicbaassdk.QRDBKVStore)
}

func (s *indexServingStore[I]) Put(_ context.Context, key string, value []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkUnique(key, value); err != nil {
		return err
	}
	s.data[key] = bytes.Clone(value)
	return nil
}

func (s *indexServingStore[I]) PutIfAbsent(_ context.Context, key string, value []byte) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.data[key]; ok {
		return false, nil
	}
	if err := s.checkUnique(key, value); err != nil {
		return false, err
	}
	s.data[key] = bytes.Clone(value)
	return true, nil
}

func (s *indexServingStore[I]) Get(_ context.Context, key string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.data[key]
	if !ok {
		return nil, nil
	}
	return bytes.Clone(v), nil
}

func (s *indexServingStore[I]) Delete(_ context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.data, key)
	return nil
}

func (s *indexServingStore[I]) CompareAndSwap(_ context.Context, key string, expected, next []byte) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if current, ok := s.data[key]; !ok || !bytes.Equal(current, expected) {
		return false, nil
	}
	if err := s.checkUnique(key, next); err != nil {
		return false, err
	}
	s.data[key] = bytes.Clone(next)
	return true, nil
}

func (s *indexServingStore[I]) CompareAndDelete(_ context.Context, key string, expected []byte) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if current, ok := s.data[key]; !ok || !bytes.Equal(current, expected) {
		return false, nil
	}
	delete(s.data, key)
	return true, nil
}

func (s *indexServingStore[I]) sortedKeys(prefix string) []string {
	keys := make([]string, 0, len(s.data))
	for k := range s.data {
		if strings.HasPrefix(k, prefix) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

func (s *indexServingStore[I]) Scan(_ context.Context, prefix string, fn func(key string, value []byte) error) error {
	s.mu.Lock()
	s.scans++
	keys := s.sortedKeys(prefix)
	vals := make([][]byte, len(keys))
	for i, k := range keys {
		vals[i] = bytes.Clone(s.data[k])
	}
	s.mu.Unlock()
	for i, k := range keys {
		if err := fn(k, vals[i]); err != nil {
			return err
		}
	}
	return nil
}

func (s *indexServingStore[I]) List(_ context.Context, prefix string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.scans++
	return s.sortedKeys(prefix), nil
}

func (s *indexServingStore[I]) Exists(_ context.Context, key string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.data[key]
	return ok, nil
}

// stringField reads a string field of an index definition by name.
func stringField(v reflect.Value, name string) string {
	f := v.FieldByName(name)
	if !f.IsValid() || f.Kind() != reflect.String {
		return ""
	}
	return f.String()
}

// stringsField reads a []string field of an index definition by name.
func stringsField(v reflect.Value, name string) []string {
	f := v.FieldByName(name)
	if !f.IsValid() || f.Kind() != reflect.Slice {
		return nil
	}
	out, _ := f.Interface().([]string)
	return out
}

func (s *indexServingStore[I]) RegisterEntityIndexes(entityType string, indexes []I) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, idx := range indexes {
		v := reflect.Indirect(reflect.ValueOf(idx))
		if v.Kind() != reflect.Struct {
			return fmt.Errorf("index store: index definition %T is not a struct", idx)
		}
		prefix := stringField(v, "KeyPrefix")
		if prefix == "" {
			prefix = entityType + "/"
		}
		fieldNames := stringsField(v, "FieldNames")
		jsonNames := stringsField(v, "JSONFieldNames")
		if len(fieldNames) == 0 {
			fieldNames = []string{stringField(v, "FieldName")}
			jsonNames = []string{stringField(v, "JSONFieldName")}
		}
		fields := make([]string, len(fieldNames))
		for i, fn := range fieldNames {
			if i < len(jsonNames) && jsonNames[i] != "" {
				fields[i] = jsonNames[i]
			} else {
				fields[i] = fn
			}
		}
		name := stringField(v, "IndexName")
		if name == "" {
			name = entityType + "." + strings.Join(fieldNames, "_")
		}
		unique := v.FieldByName("Unique")
		sparse := v.FieldByName("Sparse")
		caseSensitive := v.FieldByName("CaseSensitive")
		s.indexes[name] = storeIndex{
			prefix: prefix,
			fields: fields,
			unique: unique.IsValid() && unique.Kind() == reflect.Bool && unique.Bool(),
			sparse: sparse.IsValid() && sparse.Kind() == reflect.Bool && sparse.Bool(),
			fold:   !caseSensitive.IsValid() || caseSensitive.Kind() != reflect.Bool || !caseSensitive.Bool(),
		}
	}
	return nil
}

// fieldBytes renders one JSON field value the way an index stores it.
func fieldBytes(raw json.RawMessage) ([]byte, bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, false
	}
	var str string
	if err := json.Unmarshal(raw, &str); err == nil {
		return []byte(str), true
	}
	return bytes.Clone(raw), true
}

// entries returns, in key order, each entity key under the index's prefix with
// its indexed field values.
func (s *indexServingStore[I]) entries(indexName string) (storeIndex, []string, [][][]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx, ok := s.indexes[indexName]
	if !ok {
		return idx, nil, nil, fmt.Errorf("index store: index %q not registered", indexName)
	}
	var keys []string
	var values [][][]byte
	for _, k := range s.sortedKeys(idx.prefix) {
		vals, ok := idx.values(s.data[k])
		if !ok {
			continue
		}
		keys = append(keys, k)
		values = append(values, vals)
	}
	return idx, keys, values, nil
}

func inRange(v, start, end []byte) bool {
	if start != nil && bytes.Compare(v, start) < 0 {
		return false
	}
	return end == nil || bytes.Compare(v, end) < 0
}

func (s *indexServingStore[I]) QueryIndex(_ context.Context, indexName string, value []byte) ([][]byte, error) {
	return s.QueryCompoundIndex(context.Background(), indexName, [][]byte{value})
}

func (s *indexServingStore[I]) ScanIndex(_ context.Context, indexName string, start, end []byte) (map[string][][]byte, error) {
	return s.ScanCompoundIndex(context.Background(), indexName, nil, start, end)
}

func (s *indexServingStore[I]) QueryCompoundIndex(_ context.Context, indexName string, values [][]byte) ([][]byte, error) {
	idx, keys, fields, err := s.entries(indexName)
	if err != nil {
		return nil, err
	}
	want := make([][]byte, len(values))
	for j, v := range values {
		want[j] = idx.norm(v)
	}
	out := [][]byte{}
	for i, k := range keys {
		if equalValues(fields[i], want) {
			out = append(out, []byte(k))
		}
	}
	return out, nil
}

func (s *indexServingStore[I]) ScanCompoundIndex(_ context.Context, indexName string, prefixValues [][]byte, rangeStart, rangeEnd []byte) (map[string][][]byte, error) {
	idx, keys, fields, err := s.entries(indexName)
	if err != nil {
		return nil, err
	}
	want := make([][]byte, len(prefixValues))
	for j, v := range prefixValues {
		want[j] = idx.norm(v)
	}
	out := map[string][][]byte{}
	for i, k := range keys {
		f := fields[i]
		if len(f) <= len(want) || !equalValues(f[:len(want)], want) {
			continue
		}
		next := f[len(want)]
		if !inRange(next, rangeStart, rangeEnd) {
			continue
		}
		out[string(next)] = append(out[string(next)], []byte(k))
	}
	return out, nil
}
