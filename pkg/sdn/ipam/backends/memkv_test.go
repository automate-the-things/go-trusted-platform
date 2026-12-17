package backends

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"sync"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
)

// memKV is a map-backed quicbaassdk.QRDBKVStore for unit tests. go-trusted-
// platform may not import go-qrdb (pkg/arch layer guard), so the qrdb memory
// store is out of reach and this fake stands in for it. It keeps the
// semantics the IPAM DAOs rely on: Get of a missing key is (nil, nil), the
// atomic conditional writes are real under one mutex, and registered
// single-field indexes answer from the stored JSON values, with unique
// indexes refused on the write path.
type memKV struct {
	mu      sync.Mutex
	data    map[string][]byte
	indexes map[string]memKVIndex
}

// memKVIndex is one registered single-field index.
type memKVIndex struct {
	prefix        string
	field         string
	unique        bool
	sparse        bool
	caseSensitive bool
}

// memKVCore is every QRDBKVStore method but RegisterEntityIndexes, whose
// element type lives in go-qrdb and is reached only through inference (see
// toQRDBStore). A test store that embeds *memKV and overrides a write
// still satisfies it.
type memKVCore interface {
	Put(ctx context.Context, key string, value []byte) error
	Get(ctx context.Context, key string) ([]byte, error)
	Delete(ctx context.Context, key string) error
	Scan(ctx context.Context, prefix string, fn func(key string, value []byte) error) error
	List(ctx context.Context, prefix string) ([]string, error)
	Exists(ctx context.Context, key string) (bool, error)
	QueryIndex(ctx context.Context, indexName string, value []byte) ([][]byte, error)
	ScanIndex(ctx context.Context, indexName string, start, end []byte) (map[string][][]byte, error)
	QueryCompoundIndex(ctx context.Context, indexName string, values [][]byte) ([][]byte, error)
	ScanCompoundIndex(ctx context.Context, indexName string, prefixValues [][]byte, rangeStart, rangeEnd []byte) (map[string][][]byte, error)
	PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error)
	CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error)
	CompareAndSwap(ctx context.Context, key string, expected, next []byte) (bool, error)
	registerIndexes(entityType string, defs []any) error
}

var errMemKVIndexUnsupported = errors.New("memkv: index not registered or compound")

func newMemKV() *memKV {
	return &memKV{data: make(map[string][]byte), indexes: make(map[string]memKVIndex)}
}

// newMemKVStore returns an empty map-backed QRDBKVStore.
func newMemKVStore() quicbaassdk.QRDBKVStore { return toQRDBStore(newMemKV()) }

// toQRDBStore adds RegisterEntityIndexes to a memKVCore.
func toQRDBStore(c memKVCore) quicbaassdk.QRDBKVStore {
	return memKVAsStore(c, quicbaassdk.QRDBKVStore.RegisterEntityIndexes)
}

// memKVAsStore infers the index element type I from the interface's own
// method expression, so this file never names the go-qrdb type.
func memKVAsStore[I any](c memKVCore, _ func(quicbaassdk.QRDBKVStore, string, []I) error) quicbaassdk.QRDBKVStore {
	return any(memKVIndexed[I]{memKVCore: c}).(quicbaassdk.QRDBKVStore)
}

type memKVIndexed[I any] struct{ memKVCore }

func (s memKVIndexed[I]) RegisterEntityIndexes(entityType string, indexes []I) error {
	defs := make([]any, len(indexes))
	for i := range indexes {
		defs[i] = indexes[i]
	}
	return s.registerIndexes(entityType, defs)
}

func (s *memKV) registerIndexes(entityType string, defs []any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range defs {
		rv := reflect.ValueOf(d)
		if rv.FieldByName("FieldNames").Len() > 0 {
			// Compound indexes are not maintained; queries on them fail.
			continue
		}
		name := rv.MethodByName("ResolvedName").Call([]reflect.Value{reflect.ValueOf(entityType)})[0].String()
		prefix := rv.MethodByName("ResolvedPrefix").Call([]reflect.Value{reflect.ValueOf(entityType)})[0].String()
		s.indexes[name] = memKVIndex{
			prefix:        prefix,
			field:         rv.FieldByName("JSONFieldName").String(),
			unique:        rv.FieldByName("Unique").Bool(),
			sparse:        rv.FieldByName("Sparse").Bool(),
			caseSensitive: rv.FieldByName("CaseSensitive").Bool(),
		}
	}
	return nil
}

// term is the index term of value for idx, and whether it is indexed.
func (idx memKVIndex) term(value []byte) (string, bool) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(value, &fields); err != nil {
		return "", false
	}
	raw, ok := fields[idx.field]
	if !ok || len(raw) == 0 || string(raw) == "null" || raw[0] == '{' || raw[0] == '[' {
		return "", false
	}
	t := string(raw)
	if raw[0] == '"' {
		if err := json.Unmarshal(raw, &t); err != nil {
			return "", false
		}
	}
	return idx.normalize(t)
}

func (idx memKVIndex) normalize(t string) (string, bool) {
	if idx.sparse && t == "" {
		return "", false
	}
	if !idx.caseSensitive {
		t = strings.ToLower(t)
	}
	return t, true
}

// checkUniqueLocked refuses a write of value under key that would give a
// unique index a second holder.
func (s *memKV) checkUniqueLocked(key string, value []byte) error {
	for name, idx := range s.indexes {
		if !idx.unique || !strings.HasPrefix(key, idx.prefix) {
			continue
		}
		t, ok := idx.term(value)
		if !ok {
			continue
		}
		for k, v := range s.data {
			if k == key || !strings.HasPrefix(k, idx.prefix) {
				continue
			}
			if other, ok := idx.term(v); ok && other == t {
				return fmt.Errorf("memkv: unique index %s: %q already held by %s", name, t, k)
			}
		}
	}
	return nil
}

func (s *memKV) putLocked(key string, value []byte) error {
	if err := s.checkUniqueLocked(key, value); err != nil {
		return err
	}
	s.data[key] = bytes.Clone(value)
	return nil
}

func (s *memKV) Put(_ context.Context, key string, value []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.putLocked(key, value)
}

func (s *memKV) Get(_ context.Context, key string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.data[key]
	if !ok {
		return nil, nil
	}
	return bytes.Clone(v), nil
}

func (s *memKV) Delete(_ context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.data, key)
	return nil
}

func (s *memKV) sortedKeysLocked(prefix string) []string {
	keys := make([]string, 0, len(s.data))
	for k := range s.data {
		if strings.HasPrefix(k, prefix) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

func (s *memKV) Scan(_ context.Context, prefix string, fn func(key string, value []byte) error) error {
	s.mu.Lock()
	keys := s.sortedKeysLocked(prefix)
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

func (s *memKV) List(_ context.Context, prefix string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sortedKeysLocked(prefix), nil
}

func (s *memKV) Exists(_ context.Context, key string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.data[key]
	return ok, nil
}

func (s *memKV) QueryIndex(_ context.Context, indexName string, value []byte) ([][]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx, ok := s.indexes[indexName]
	if !ok {
		return nil, errMemKVIndexUnsupported
	}
	if value == nil {
		return nil, nil
	}
	want, ok := idx.normalize(string(value))
	if !ok {
		return nil, nil
	}
	var out [][]byte
	for _, k := range s.sortedKeysLocked(idx.prefix) {
		if t, ok := idx.term(s.data[k]); ok && t == want {
			out = append(out, []byte(k))
		}
	}
	return out, nil
}

func (s *memKV) ScanIndex(_ context.Context, indexName string, start, end []byte) (map[string][][]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx, ok := s.indexes[indexName]
	if !ok {
		return nil, errMemKVIndexUnsupported
	}
	out := make(map[string][][]byte)
	for _, k := range s.sortedKeysLocked(idx.prefix) {
		t, ok := idx.term(s.data[k])
		if !ok || (start != nil && t < string(start)) || (end != nil && t >= string(end)) {
			continue
		}
		out[t] = append(out[t], []byte(k))
	}
	return out, nil
}

func (s *memKV) QueryCompoundIndex(context.Context, string, [][]byte) ([][]byte, error) {
	return nil, errMemKVIndexUnsupported
}

func (s *memKV) ScanCompoundIndex(context.Context, string, [][]byte, []byte, []byte) (map[string][][]byte, error) {
	return nil, errMemKVIndexUnsupported
}

func (s *memKV) PutIfAbsent(_ context.Context, key string, value []byte) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.data[key]; ok {
		return false, nil
	}
	if err := s.putLocked(key, value); err != nil {
		return false, err
	}
	return true, nil
}

func (s *memKV) CompareAndDelete(_ context.Context, key string, expected []byte) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v, ok := s.data[key]; !ok || !bytes.Equal(v, expected) {
		return false, nil
	}
	delete(s.data, key)
	return true, nil
}

func (s *memKV) CompareAndSwap(_ context.Context, key string, expected, next []byte) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v, ok := s.data[key]; !ok || !bytes.Equal(v, expected) {
		return false, nil
	}
	if err := s.putLocked(key, next); err != nil {
		return false, err
	}
	return true, nil
}
