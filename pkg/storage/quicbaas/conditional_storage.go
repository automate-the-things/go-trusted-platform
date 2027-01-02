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
	"bytes"
	"context"
	"fmt"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/service"
)

// embeddedStorage is the consistentStorage of a node with an embedded server.
// It adds the conditional writes of that server, which are decided in the
// replicated log and so hold for every node of the cluster.
type embeddedStorage struct {
	consistentStorage
	claims *EntityClaims
}

// ErrConditionalShard refuses a conditional write outside the default shard,
// the one the embedded node's KV service writes to.
type ErrConditionalShard struct {
	ShardID uint64
}

func (e ErrConditionalShard) Error() string {
	return fmt.Sprintf("conditional write refused: shard %d is not the default shard", e.ShardID)
}

// target is EntityClaims.target for the default shard of a started storage.
func (s embeddedStorage) target(ctx context.Context, entityType string, id, shardID uint64) (conditionalWriter, string, error) {
	if shardID > 1 {
		return nil, "", ErrConditionalShard{ShardID: shardID}
	}
	if !s.IsStarted() {
		return nil, "", ErrStorageNotStarted{}
	}
	return s.claims.target(ctx, entityType, id)
}

// written drops what the node keeps in memory for reads below linearizable
// consistency. A conditional write goes past that cache, and a read after it
// must not answer the record as it was. The write is done either way: a failure
// here is reported, not undone.
func (s embeddedStorage) written(ctx context.Context) error {
	if s.level != service.ConsistencyLevelEventual {
		return nil
	}
	svc := s.claims.server.Service()
	if svc == nil {
		return &EmbeddedQRDBWiringError{Stage: "embedded server not started"}
	}
	if _, err := svc.ClearCache(ctx, nil); err != nil {
		return fmt.Errorf("record written, but the read cache was not cleared: %w", err)
	}
	return nil
}

func (s embeddedStorage) swapEntity(ctx context.Context, entityType string, id uint64, expected, data []byte, shardID uint64) (bool, error) {
	kv, key, err := s.target(ctx, entityType, id, shardID)
	if err != nil {
		return false, err
	}
	done, err := swapKey(ctx, kv, key, expected, data)
	if err != nil {
		return false, fmt.Errorf("write entity %s/%d: %w", entityType, id, err)
	}
	if !done {
		return false, nil
	}
	return true, s.written(ctx)
}

func (s embeddedStorage) deleteEntityIf(ctx context.Context, entityType string, id uint64, expected []byte, shardID uint64) (bool, error) {
	kv, key, err := s.target(ctx, entityType, id, shardID)
	if err != nil {
		return false, err
	}
	done, err := kv.CompareAndDelete(ctx, key, expected)
	if err != nil {
		return false, fmt.Errorf("delete entity %s/%d: %w", entityType, id, err)
	}
	if !done {
		return false, nil
	}
	return true, s.written(ctx)
}

// stillHolds reports whether id is stored as expected, where nil means not
// stored. m.mu is held.
func (m *MockStorage) stillHolds(entityType string, id uint64, expected []byte) bool {
	current, found := m.data[entityType][id]
	if expected == nil || !found {
		return expected == nil && !found
	}
	return bytes.Equal(current, expected)
}

// swapEntity is Put under a condition (see conditionalStorage).
func (m *MockStorage) swapEntity(_ context.Context, entityType string, id uint64, expected, data []byte, _ uint64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.PutError != nil {
		return false, m.PutError
	}
	if !m.started {
		return false, ErrServerNotStarted{}
	}
	if !m.stillHolds(entityType, id, expected) {
		return false, nil
	}
	if m.data[entityType] == nil {
		m.data[entityType] = make(map[uint64][]byte)
	}
	m.data[entityType][id] = data
	return true, nil
}

// deleteEntityIf is Delete under a condition (see conditionalStorage).
func (m *MockStorage) deleteEntityIf(_ context.Context, entityType string, id uint64, expected []byte, _ uint64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.DeleteError != nil {
		return false, m.DeleteError
	}
	if !m.started {
		return false, ErrServerNotStarted{}
	}
	if !m.stillHolds(entityType, id, expected) {
		return false, nil
	}
	delete(m.data[entityType], id)
	return true, nil
}

var (
	_ Storage            = embeddedStorage{}
	_ entityLookup       = embeddedStorage{}
	_ conditionalStorage = embeddedStorage{}
	_ conditionalStorage = (*MockStorage)(nil)
)
