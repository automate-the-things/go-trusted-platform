// Package vpntest holds the in-memory qrdb KV store the VPN control plane's
// tests build their DAOs over.
package vpntest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
)

// ErrIndexNotRegistered is returned for a query on an index no entity type
// registered, and for compound indexes, which this store does not keep.
var ErrIndexNotRegistered = errors.New("vpntest kvstore: index not registered")

// Faults fails store operations while a field is set: PutError fails Put,
// GetError Get and Exists, DeleteError Delete, ListError List, Scan, QueryIndex and
// ScanIndex. While unindexed is set (SetUnindexed), a Put leaves its key out
// of every index, as a record written before its type declared the index is.
type Faults struct {
	mu          sync.Mutex
	PutError    error
	GetError    error
	DeleteError error
	ListError   error
	unindexed   bool
}

// SetUnindexed makes later Puts leave their keys out of every index (true),
// or index them again (false). A key put while unindexed stays out of the
// indexes until it is put again with unindexed false.
func (f *Faults) SetUnindexed(unindexed bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.unindexed = unindexed
}

func (f *Faults) skipIndex() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.unindexed
}

// Set replaces every fault under the lock.
func (f *Faults) Set(put, get, del, list error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.PutError, f.GetError, f.DeleteError, f.ListError = put, get, del, list
}

func (f *Faults) putErr() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.PutError
}

func (f *Faults) getErr() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.GetError
}

func (f *Faults) deleteErr() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.DeleteError
}

func (f *Faults) listErr() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.ListError
}

// indexDef mirrors the JSON shape of the qrdb EntityIndex the DAO registers.
type indexDef struct {
	IndexName      string
	KeyPrefix      string
	FieldName      string
	JSONFieldName  string
	FieldNames     []string
	JSONFieldNames []string
	Unique         bool
	Sparse         bool
	CaseSensitive  bool
}

type index struct {
	prefix string
	field  string
	unique bool
	sparse bool
	cased  bool
}

// kvStore keeps the single-field indexes an entity type registers the way the
// qrdb server does: terms come from the stored JSON field, a sparse index
// skips an absent or empty value, and a unique index refuses a second key
// holding the same term with a conflict DatabaseError.
type kvStore[EI any] struct {
	mu        sync.RWMutex
	data      map[string][]byte
	indexes   map[string]index
	unindexed map[string]bool
	faults    *Faults
}

// NewKVStore returns an empty store and the handle that injects its faults.
func NewKVStore() (quicbaassdk.QRDBKVStore, *Faults) {
	faults := &Faults{}
	return newKVStore(quicbaassdk.QRDBKVStore.RegisterEntityIndexes, faults), faults
}

// newKVStore builds the store with EI, the index type the SDK's
// RegisterEntityIndexes takes, inferred from that method: the type is not
// importable here. S is *kvStore[EI] constrained to implement
// quicbaassdk.QRDBKVStore, so the compiler, not a runtime assertion, refuses
// a store that drifts from the SDK interface.
func newKVStore[EI any, S interface {
	*kvStore[EI]
	quicbaassdk.QRDBKVStore
}](_ func(quicbaassdk.QRDBKVStore, string, []EI) error, faults *Faults) quicbaassdk.QRDBKVStore {
	return S(&kvStore[EI]{data: map[string][]byte{}, indexes: map[string]index{}, unindexed: map[string]bool{}, faults: faults})
}

func (ix index) term(value []byte) (string, bool) {
	var row map[string]json.RawMessage
	if err := json.Unmarshal(value, &row); err != nil {
		return "", false
	}
	raw, ok := row[ix.field]
	if !ok || string(raw) == "null" {
		return "", false
	}
	text := string(raw)
	var s string
	if json.Unmarshal(raw, &s) == nil {
		text = s
	}
	if ix.sparse && text == "" {
		return "", false
	}
	return ix.norm(text), true
}

func (ix index) norm(text string) string {
	if ix.cased {
		return text
	}
	return strings.ToLower(text)
}

func (s *kvStore[EI]) Put(ctx context.Context, key string, value []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.faults.putErr(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for name, ix := range s.indexes {
		if !ix.unique || !strings.HasPrefix(key, ix.prefix) {
			continue
		}
		t, ok := ix.term(value)
		if !ok {
			continue
		}
		for k, v := range s.data {
			if k == key || s.unindexed[k] || !strings.HasPrefix(k, ix.prefix) {
				continue
			}
			if other, ok := ix.term(v); ok && other == t {
				return quicbaassdk.NewDatabaseError(quicbaassdk.ErrConflict, "put",
					fmt.Sprintf("unique index %s: value already held by %s", name, k))
			}
		}
	}
	s.data[key] = append([]byte(nil), value...)
	if s.faults.skipIndex() {
		s.unindexed[key] = true
	} else {
		delete(s.unindexed, key)
	}
	return nil
}

func (s *kvStore[EI]) Get(ctx context.Context, key string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := s.faults.getErr(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.data[key]
	if !ok {
		return nil, nil
	}
	return append([]byte(nil), v...), nil
}

func (s *kvStore[EI]) Delete(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.faults.deleteErr(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.data, key)
	delete(s.unindexed, key)
	return nil
}

func (s *kvStore[EI]) sortedKeys(prefix string) []string {
	keys := make([]string, 0, len(s.data))
	for k := range s.data {
		if strings.HasPrefix(k, prefix) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

func (s *kvStore[EI]) listErr(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.faults.listErr()
}

func (s *kvStore[EI]) Scan(ctx context.Context, prefix string, fn func(key string, value []byte) error) error {
	if err := s.listErr(ctx); err != nil {
		return err
	}
	s.mu.RLock()
	keys := s.sortedKeys(prefix)
	values := make([][]byte, len(keys))
	for i, k := range keys {
		values[i] = append([]byte(nil), s.data[k]...)
	}
	s.mu.RUnlock()
	for i, k := range keys {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := fn(k, values[i]); err != nil {
			return err
		}
	}
	return nil
}

func (s *kvStore[EI]) List(ctx context.Context, prefix string) ([]string, error) {
	if err := s.listErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.sortedKeys(prefix), nil
}

func (s *kvStore[EI]) Exists(ctx context.Context, key string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if err := s.faults.getErr(); err != nil {
		return false, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.data[key]
	return ok, nil
}

func (s *kvStore[EI]) RegisterEntityIndexes(entityType string, indexes []EI) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ei := range indexes {
		raw, err := json.Marshal(ei)
		if err != nil {
			return err
		}
		var def indexDef
		if err := json.Unmarshal(raw, &def); err != nil {
			return err
		}
		if len(def.FieldNames) > 0 || len(def.JSONFieldNames) > 0 {
			return ErrIndexNotRegistered
		}
		name := def.IndexName
		if name == "" {
			name = entityType + "." + def.FieldName
		}
		prefix := def.KeyPrefix
		if prefix == "" {
			prefix = entityType + "/"
		}
		s.indexes[name] = index{prefix: prefix, field: def.JSONFieldName, unique: def.Unique, sparse: def.Sparse, cased: def.CaseSensitive}
	}
	return nil
}

func (s *kvStore[EI]) QueryIndex(ctx context.Context, indexName string, value []byte) ([][]byte, error) {
	if err := s.listErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	ix, ok := s.indexes[indexName]
	if !ok {
		return nil, ErrIndexNotRegistered
	}
	want := ix.norm(string(value))
	var keys [][]byte
	for _, k := range s.sortedKeys(ix.prefix) {
		if s.unindexed[k] {
			continue
		}
		if t, ok := ix.term(s.data[k]); ok && t == want {
			keys = append(keys, []byte(k))
		}
	}
	return keys, nil
}

// less orders two index terms as bytes. The test store assumes no numeric
// order, so a range scan over numbers passes here only when its keys are
// fixed-width (expiryKey).
func less(a, b string) bool {
	return a < b
}

func (s *kvStore[EI]) ScanIndex(ctx context.Context, indexName string, start, end []byte) (map[string][][]byte, error) {
	if err := s.listErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	ix, ok := s.indexes[indexName]
	if !ok {
		return nil, ErrIndexNotRegistered
	}
	out := map[string][][]byte{}
	for _, k := range s.sortedKeys(ix.prefix) {
		t, ok := ix.term(s.data[k])
		if !ok || s.unindexed[k] {
			continue
		}
		if start != nil && less(t, ix.norm(string(start))) {
			continue
		}
		if end != nil && !less(t, ix.norm(string(end))) {
			continue
		}
		out[t] = append(out[t], []byte(k))
	}
	return out, nil
}

func (s *kvStore[EI]) QueryCompoundIndex(context.Context, string, [][]byte) ([][]byte, error) {
	return nil, ErrIndexNotRegistered
}

func (s *kvStore[EI]) ScanCompoundIndex(context.Context, string, [][]byte, []byte, []byte) (map[string][][]byte, error) {
	return nil, ErrIndexNotRegistered
}
