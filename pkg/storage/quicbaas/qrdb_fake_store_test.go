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
	"sort"
	"strconv"
	"strings"
	"sync"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
)

// fakeIndexDef mirrors the fields of the qrdb kvstore EntityIndex the fake
// serves. The SDK does not re-export that type and the layer guard forbids
// importing go-qrdb, so the definition is read through its JSON form.
type fakeIndexDef struct {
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

// fakeIndex is one registered single-field index.
type fakeIndex struct {
	prefix string
	field  string
	unique bool
	sparse bool
	cased  bool
}

// fakeKVStore is an in-memory qrdb KVStore that serves the secondary indexes
// the DAO registers from the entity's index tags. Index answers are computed
// from the stored rows' JSON fields at query time, so every write is visible
// to the next lookup; a unique index refuses a second key holding a value.
// EI is the kvstore EntityIndex type, inferred in newFakeKVStore.
type fakeKVStore[EI any] struct {
	mu      sync.RWMutex
	data    map[string][]byte
	indexes map[string]fakeIndex
}

var errFakeIndexUnsupported = errors.New("fake kvstore: index not registered")

// newQRDBFakeStore returns an empty index-serving store.
func newQRDBFakeStore() quicbaassdk.QRDBKVStore {
	return newFakeKVStore(quicbaassdk.QRDBKVStore.RegisterEntityIndexes)
}

// newFakeKVStore takes the interface's RegisterEntityIndexes method
// expression only to infer EI.
func newFakeKVStore[EI any](_ func(quicbaassdk.QRDBKVStore, string, []EI) error) *fakeKVStore[EI] {
	return &fakeKVStore[EI]{data: map[string][]byte{}, indexes: map[string]fakeIndex{}}
}

// term renders a row's JSON field as the text the DAO queries with
// (fmt.Sprint of the Go value); ok is false when the row has no such field.
func (ix fakeIndex) term(value []byte) (string, bool) {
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

func (ix fakeIndex) norm(text string) string {
	if ix.cased {
		return text
	}
	return strings.ToLower(text)
}

func (s *fakeKVStore[EI]) Put(ctx context.Context, key string, value []byte) error {
	if err := ctx.Err(); err != nil {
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
			if k == key || !strings.HasPrefix(k, ix.prefix) {
				continue
			}
			if other, ok := ix.term(v); ok && other == t {
				return fmt.Errorf("fake kvstore: unique index %s: value %q already held by %s", name, t, k)
			}
		}
	}
	s.data[key] = append([]byte(nil), value...)
	return nil
}

func (s *fakeKVStore[EI]) Get(ctx context.Context, key string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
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

func (s *fakeKVStore[EI]) Delete(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.data, key)
	return nil
}

func (s *fakeKVStore[EI]) sortedKeys(prefix string) []string {
	keys := make([]string, 0, len(s.data))
	for k := range s.data {
		if strings.HasPrefix(k, prefix) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

func (s *fakeKVStore[EI]) Scan(ctx context.Context, prefix string, fn func(key string, value []byte) error) error {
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

func (s *fakeKVStore[EI]) List(ctx context.Context, prefix string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.sortedKeys(prefix), nil
}

func (s *fakeKVStore[EI]) Exists(ctx context.Context, key string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.data[key]
	return ok, nil
}

func (s *fakeKVStore[EI]) RegisterEntityIndexes(entityType string, indexes []EI) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ei := range indexes {
		raw, err := json.Marshal(ei)
		if err != nil {
			return err
		}
		var def fakeIndexDef
		if err := json.Unmarshal(raw, &def); err != nil {
			return err
		}
		if len(def.FieldNames) > 0 || len(def.JSONFieldNames) > 0 {
			return errFakeIndexUnsupported
		}
		name := def.IndexName
		if name == "" {
			name = entityType + "." + def.FieldName
		}
		prefix := def.KeyPrefix
		if prefix == "" {
			prefix = entityType + "/"
		}
		s.indexes[name] = fakeIndex{prefix: prefix, field: def.JSONFieldName, unique: def.Unique, sparse: def.Sparse, cased: def.CaseSensitive}
	}
	return nil
}

func (s *fakeKVStore[EI]) QueryIndex(ctx context.Context, indexName string, value []byte) ([][]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	ix, ok := s.indexes[indexName]
	if !ok {
		return nil, errFakeIndexUnsupported
	}
	want := ix.norm(string(value))
	var keys [][]byte
	for _, k := range s.sortedKeys(ix.prefix) {
		if t, ok := ix.term(s.data[k]); ok && t == want {
			keys = append(keys, []byte(k))
		}
	}
	return keys, nil
}

// fakeLess orders two terms numerically when both are integers, else as text.
func fakeLess(a, b string) bool {
	ai, aerr := strconv.ParseInt(a, 10, 64)
	bi, berr := strconv.ParseInt(b, 10, 64)
	if aerr == nil && berr == nil {
		return ai < bi
	}
	return a < b
}

func (s *fakeKVStore[EI]) ScanIndex(ctx context.Context, indexName string, start, end []byte) (map[string][][]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	ix, ok := s.indexes[indexName]
	if !ok {
		return nil, errFakeIndexUnsupported
	}
	out := map[string][][]byte{}
	for _, k := range s.sortedKeys(ix.prefix) {
		t, ok := ix.term(s.data[k])
		if !ok {
			continue
		}
		if start != nil && fakeLess(t, ix.norm(string(start))) {
			continue
		}
		if end != nil && !fakeLess(t, ix.norm(string(end))) {
			continue
		}
		out[t] = append(out[t], []byte(k))
	}
	return out, nil
}

func (s *fakeKVStore[EI]) QueryCompoundIndex(context.Context, string, [][]byte) ([][]byte, error) {
	return nil, errFakeIndexUnsupported
}

func (s *fakeKVStore[EI]) ScanCompoundIndex(context.Context, string, [][]byte, []byte, []byte) (map[string][][]byte, error) {
	return nil, errFakeIndexUnsupported
}
