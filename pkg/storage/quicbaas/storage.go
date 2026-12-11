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

	"github.com/jeremyhahn/go-quicbaas/sdk/go/service"
)

// Storage defines the interface for QuicBaaS storage operations.
// This interface enables dependency injection and mocking for unit tests.
//
// All storage implementations (SDKStorage, MockStorage) must implement
// this interface to work with the GenericDAO and other DAO implementations.
type Storage interface {
	// Start initializes the storage backend. Must be called before other operations.
	Start(ctx context.Context) error

	// Stop gracefully shuts down the storage backend.
	Stop(ctx context.Context) error

	// IsStarted returns true if the storage is ready to accept operations.
	IsStarted() bool

	// IsClosed returns true if the storage has been shut down.
	IsClosed() bool

	// Put stores a key-value pair.
	// shardID specifies which Raft shard handles this operation (0 = default shard).
	Put(ctx context.Context, entityType string, id uint64, data []byte, shardID uint64) error

	// Get retrieves a value by entity type and ID.
	// Returns (data, found, error) where found=false if the entity doesn't exist.
	// shardID specifies which Raft shard handles this operation (0 = default shard).
	Get(ctx context.Context, entityType string, id uint64, shardID uint64) ([]byte, bool, error)

	// Delete removes an entity.
	// shardID specifies which Raft shard handles this operation (0 = default shard).
	Delete(ctx context.Context, entityType string, id uint64, shardID uint64) error

	// List retrieves entities with pagination.
	// Returns (entities, nextPageToken, error).
	// shardID specifies which Raft shard handles this operation (0 = default shard).
	List(ctx context.Context, entityType string, pageSize uint64, pageToken string, shardID uint64) ([]*service.Entity, string, error)

	// Query searches for entities using secondary indexes.
	// shardID specifies which Raft shard handles this operation (0 = default shard).
	Query(ctx context.Context, entityType, indexField string, value []byte, shardID uint64) ([]*service.Entity, error)
}

// ConditionalStorage is a Storage that can write an entity only while its
// stored bytes are still the ones the caller read: one compare-and-set, atomic
// across every process that shares the store. A read-check-save that must
// happen once per entity across a clustered control plane goes through it,
// never through a lock held in one process.
//
// MockStorage implements it. Client and SDKStorage do not yet: the store's
// compare-and-set is the SDK's Transaction().Execute, a declared gap at the
// pinned go-quicbaas (#1319, TestFactory_SDKClient_TransactionOperations), so
// GenericDAO.CompareAndUpdate refuses on them with
// ErrConditionalSaveUnsupported rather than fall back to an unconditional put.
type ConditionalStorage interface {
	Storage

	// PutIfUnchanged stores data only while the entity's stored bytes equal
	// expected (nil expected: only while the entity does not exist). It
	// reports whether it wrote; false means another writer got there first
	// and nothing was written.
	PutIfUnchanged(ctx context.Context, entityType string, id uint64, expected, data []byte, shardID uint64) (bool, error)
}

// Ensure SDKStorage implements Storage interface at compile time.
// SDKStorage is the primary production implementation using the QuicBaaS SDK.
var _ Storage = (*SDKStorage)(nil)
