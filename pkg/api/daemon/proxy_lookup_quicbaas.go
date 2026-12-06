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

package daemon

import (
	"context"
	"errors"
	"fmt"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	baaserrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/service"

	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
)

// proxyEntityLookup reads a stored proxy record and reports found=false only
// when the backend answered that this entity is absent; any other failure,
// including a not-found shard or route that Storage.Get folds into
// found=false, is an error. The ownership guard authorises a write on an
// empty slot only through it.
type proxyEntityLookup func(ctx context.Context, entityType string, id uint64, shardID uint64) ([]byte, bool, error)

// strictProxyLookuper lets a storage of this package (a test double) supply
// its own strict lookup.
type strictProxyLookuper interface {
	lookupProxyEntity(ctx context.Context, entityType string, id uint64, shardID uint64) ([]byte, bool, error)
}

// strictProxyLookup returns the strict lookup for storage, or nil when the
// storage has none (for instance a wrapper that hides the SDK client).
func strictProxyLookup(storage quicbaas.Storage) proxyEntityLookup {
	switch s := storage.(type) {
	case *quicbaas.Client:
		return func(ctx context.Context, entityType string, id uint64, shardID uint64) ([]byte, bool, error) {
			sdk := s.SDK()
			if sdk == nil {
				return nil, false, quicbaas.ErrServerNotStarted{}
			}
			return kvProxyLookup(ctx, sdk.KV(), entityType, id, shardID)
		}
	case *quicbaas.SDKStorage:
		return func(ctx context.Context, entityType string, id uint64, shardID uint64) ([]byte, bool, error) {
			if !s.IsStarted() {
				return nil, false, quicbaas.ErrStorageNotStarted{}
			}
			return kvProxyLookup(ctx, s.SDK().KV(), entityType, id, shardID)
		}
	case *quicbaas.MockStorage:
		// MockStorage.Get folds nothing: it reports an injected error as is.
		return s.Get
	case strictProxyLookuper:
		return s.lookupProxyEntity
	}
	return nil
}

// kvProxyLookup reads an entity with linearizable consistency.
func kvProxyLookup(ctx context.Context, kv quicbaassdk.KVClient, entityType string, id uint64, shardID uint64) ([]byte, bool, error) {
	resp, err := kv.Get(ctx, &service.GetRequest{
		EntityType:  entityType,
		ID:          id,
		ShardID:     shardID,
		Consistency: service.ConsistencyLevelLinearizable,
	})
	if err != nil {
		if isProxyEntityMiss(err, entityType, id) {
			return nil, false, nil
		}
		return nil, false, quicbaas.ErrOperationFailed{Operation: "lookup", Cause: err}
	}
	if resp == nil {
		return nil, false, errProxyLookupNoReply{entityType: entityType, id: id}
	}
	if !resp.Found {
		return nil, false, nil
	}
	return resp.Data, true, nil
}

// isProxyEntityMiss reports whether err is the backend's answer that the
// entity entityType/id does not exist. The first typed SDK error in the
// chain is the answer; an error of another category that wraps or quotes a
// miss is a failed lookup.
func isProxyEntityMiss(err error, entityType string, id uint64) bool {
	for e := err; e != nil; e = errors.Unwrap(e) {
		switch t := e.(type) {
		case *baaserrors.QBError:
			// Remote transport: a kv.Get not-found naming only the type.
			return t.Code == baaserrors.CodeNotFound && t.Message == entityType+" not found"
		case *quicbaassdk.DatabaseError:
			// Embedded transport: a not-found naming the type and the ID.
			return t.Code == quicbaassdk.ErrNotFound && t.Err != nil &&
				t.Err.Error() == fmt.Sprintf("%s not found: %d", entityType, id)
		}
	}
	return false
}

// errProxyLookupNoReply reports a KV Get that returned neither a reply nor
// an error: absence is not confirmed.
type errProxyLookupNoReply struct {
	entityType string
	id         uint64
}

func (e errProxyLookupNoReply) Error() string {
	return fmt.Sprintf("lookup %s %d: no reply from the KV service", e.entityType, e.id)
}

// errNoStrictProxyLookup reports storage that cannot tell a confirmed miss
// from a failed lookup, so no guarded mutation is authorised.
type errNoStrictProxyLookup struct {
	entityType string
}

func (e errNoStrictProxyLookup) Error() string {
	return fmt.Sprintf("lookup %s: storage has no strict entity lookup", e.entityType)
}

// lookupProxyRecord reads and decodes the record under id through lookup.
func lookupProxyRecord[E any](ctx context.Context, lookup proxyEntityLookup, newEntity func() E, entityType string, shardID uint64, id uint64) (E, bool, error) {
	var zero E
	if lookup == nil {
		return zero, false, errNoStrictProxyLookup{entityType: entityType}
	}
	if err := ctx.Err(); err != nil {
		return zero, false, quicbaas.ErrContextCancelled{Operation: "Lookup", Cause: err}
	}
	ctx, cancel := context.WithTimeout(ctx, quicbaas.DefaultRequestTimeout)
	defer cancel()
	data, found, err := lookup(ctx, entityType, id, shardID)
	if err != nil || !found {
		return zero, false, err
	}
	entity := newEntity()
	if err := datastore.DecodeEntity(data, entity); err != nil {
		return zero, false, quicbaas.ErrDeserializationFailed{EntityType: entityType, Cause: err}
	}
	return entity, true, nil
}

func (p *QuicBaaSProxyPersistence) lookupRoute(ctx context.Context, id uint64) (*ProxyRouteEntity, bool, error) {
	return lookupProxyRecord(ctx, p.lookup, func() *ProxyRouteEntity { return &ProxyRouteEntity{} },
		p.routes.EntityType(), p.routes.ShardID(), id)
}

func (p *QuicBaaSProxyPersistence) lookupPool(ctx context.Context, id uint64) (*ProxyPoolEntity, bool, error) {
	return lookupProxyRecord(ctx, p.lookup, func() *ProxyPoolEntity { return &ProxyPoolEntity{} },
		p.pools.EntityType(), p.pools.ShardID(), id)
}
