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
	"fmt"

	"github.com/jeremyhahn/go-quicbaas/pkg/service"
)

// EntityClaims creates and removes KV entities of the embedded server under a
// condition the store decides as part of the write itself, so of two daemons
// over one store that create the same entity, one is refused.
//
// The entities are the platform's own: a tenant the request carries is
// dropped, as in QuotaStore. They are the ones the SDK's KV client lists and
// writes in a context without a tenant.
type EntityClaims struct {
	server *EmbeddedServer
	keys   service.KeyspaceResolver
}

// NewEntityClaims returns the claims kept in server, or nil for a nil server:
// the remote transports have no conditional write.
func NewEntityClaims(server *EmbeddedServer) *EntityClaims {
	if server == nil {
		return nil
	}
	return &EntityClaims{server: server, keys: service.NewKeyspaceResolver()}
}

// conditionalWriter is the part of the embedded node's KV service that
// EntityClaims writes through. A swap does not create an absent key.
type conditionalWriter interface {
	PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error)
	CompareAndSwap(ctx context.Context, key string, expected, next []byte) (bool, error)
	CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error)
}

// Create stores data as entity id of entityType only when there is no such
// entity, and reports whether it did.
func (c *EntityClaims) Create(ctx context.Context, entityType string, id uint64, data []byte) (bool, error) {
	kv, key, err := c.target(systemContext(ctx), entityType, id)
	if err != nil {
		return false, err
	}
	created, err := kv.PutIfAbsent(ctx, key, data)
	if err != nil {
		return false, fmt.Errorf("create entity %s/%d: %w", entityType, id, err)
	}
	return created, nil
}

// CompareAndDelete removes entity id of entityType only while its value is
// expected, and reports whether it did.
func (c *EntityClaims) CompareAndDelete(ctx context.Context, entityType string, id uint64, expected []byte) (bool, error) {
	kv, key, err := c.target(systemContext(ctx), entityType, id)
	if err != nil {
		return false, err
	}
	deleted, err := kv.CompareAndDelete(ctx, key, expected)
	if err != nil {
		return false, fmt.Errorf("delete entity %s/%d: %w", entityType, id, err)
	}
	return deleted, nil
}

// swapKey stores next under key while the store holds expected there, or, for
// a nil expected, while it holds nothing.
func swapKey(ctx context.Context, kv conditionalWriter, key string, expected, next []byte) (bool, error) {
	if expected == nil {
		return kv.PutIfAbsent(ctx, key, next)
	}
	return kv.CompareAndSwap(ctx, key, expected, next)
}

// target returns the running node's KV service and the key the entity has
// in the tenant of ctx. The service is resolved at each call: it exists only while the server runs.
func (c *EntityClaims) target(ctx context.Context, entityType string, id uint64) (conditionalWriter, string, error) {
	server := c.server.Server()
	if server == nil {
		return nil, "", &EmbeddedQRDBWiringError{Stage: "embedded server not started"}
	}
	kv := server.GetQRDBKVServicer()
	if kv == nil {
		return nil, "", &EmbeddedQRDBWiringError{Stage: "qrdb node services"}
	}
	key, err := c.keys.BuildKey(ctx, entityType, id)
	if err != nil {
		return nil, "", fmt.Errorf("key of entity %s/%d: %w", entityType, id, err)
	}
	return kv, string(key), nil
}
