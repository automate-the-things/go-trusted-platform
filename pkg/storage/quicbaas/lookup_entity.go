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
	"errors"
	"fmt"
	"strconv"

	baasapi "github.com/jeremyhahn/go-quicbaas/pkg/api"
	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	baaserrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/service"

	"github.com/jeremyhahn/go-trusted-platform/internal/storagelookup"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
)

// errNilLookupReply reports a KV Get that returned neither a reply nor an
// error: the backend gave no answer about the entity, so absence is not
// confirmed.
type errNilLookupReply struct {
	entityType string
	id         uint64
}

func (e errNilLookupReply) Error() string {
	return fmt.Sprintf("lookup %s %d: no reply from the KV service", e.entityType, e.id)
}

// errNoStrictLookup reports storage that cannot tell a confirmed miss from a
// failed lookup.
type errNoStrictLookup struct {
	entityType string
}

func (e errNoStrictLookup) Error() string {
	return fmt.Sprintf("lookup %s: storage has no strict entity lookup", e.entityType)
}

// entityLookup is implemented by storage that can tell a confirmed entity
// miss from a failed lookup. Storage.Get folds every typed not-found error
// (a missing shard, route or partition as well as a missing entity) into
// found=false; lookupEntity reports found=false only when the backend
// answered that this entity is absent, and returns any other failure as an
// error. It stays unexported: the module's callers reach it through
// internal/storagelookup, so it is no public storage API.
type entityLookup interface {
	lookupEntity(ctx context.Context, entityType string, id uint64, shardID uint64) ([]byte, bool, error)
}

// isEntityMiss reports whether err is the server's answer that the entity
// entityType/id does not exist. The QuicBaaS KV service answers a missing key
// with a not-found error naming the entity: the typed api.NotFoundError
// cause the embedded transport keeps, or its text ("<type> not found: <id>")
// where a transport keeps only that. A not-found shard or route does not
// name the entity.
func isEntityMiss(err error, entityType string, id uint64) bool {
	// A not-found that carries the KV service's typed cause names the entity
	// it missed: the miss is this entity's only when type and ID match.
	var nf *baasapi.NotFoundError
	typed := errors.As(err, &nf)
	// The first typed SDK error in the chain is the backend's answer; an
	// error of another category that wraps or quotes a miss is no miss.
	for e := err; e != nil; e = errors.Unwrap(e) {
		switch t := e.(type) {
		case *baaserrors.QBError:
			if t.Code != baaserrors.CodeNotFound {
				return false
			}
			if typed {
				return isNotFoundOf(nf, entityType, id)
			}
			// Remote transport: a kv.Get not-found naming only the type.
			return t.Message == entityType+" not found"
		case *quicbaassdk.DatabaseError:
			if t.Code != quicbaassdk.ErrNotFound {
				return false
			}
			if typed {
				return isNotFoundOf(nf, entityType, id)
			}
			// Embedded transport: a not-found naming the type and the ID.
			return t.Err != nil && t.Err.Error() == fmt.Sprintf("%s not found: %d", entityType, id)
		}
	}
	return false
}

// isNotFoundOf reports whether the KV service's typed not-found names the
// entity entityType/id.
func isNotFoundOf(nf *baasapi.NotFoundError, entityType string, id uint64) bool {
	return nf.Resource == entityType && nf.ID == strconv.FormatUint(id, 10)
}

// lookupEntity reads an entity with linearizable consistency and reports
// found=false only for a confirmed miss of this entity (see entityLookup).
func (c *Client) lookupEntity(ctx context.Context, entityType string, id uint64, shardID uint64) ([]byte, bool, error) {
	sdk := c.SDK()
	if sdk == nil {
		return nil, false, ErrServerNotStarted{}
	}
	ctx = c.ensureDeadline(ctx)
	resp, err := sdk.KV().Get(ctx, &service.GetRequest{
		EntityType:  entityType,
		ID:          id,
		Consistency: service.ConsistencyLevelLinearizable,
		ShardID:     shardID,
	})
	if err != nil {
		if isEntityMiss(err, entityType, id) {
			return nil, false, nil
		}
		return nil, false, ErrOperationFailed{Operation: "lookup", Cause: err}
	}
	if resp == nil {
		return nil, false, errNilLookupReply{entityType: entityType, id: id}
	}
	if !resp.Found {
		return nil, false, nil
	}
	return resp.Data, true, nil
}

// lookupEntity reads an entity and reports found=false only for a confirmed
// miss of this entity (see entityLookup).
func (s *SDKStorage) lookupEntity(ctx context.Context, entityType string, id uint64, shardID uint64) ([]byte, bool, error) {
	if !s.IsStarted() {
		return nil, false, ErrStorageNotStarted{}
	}
	resp, err := s.sdk.KV().Get(ctx, &service.GetRequest{
		EntityType:  entityType,
		ID:          id,
		ShardID:     shardID,
		Consistency: service.ConsistencyLevelLinearizable,
	})
	if err != nil {
		if isEntityMiss(err, entityType, id) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if resp == nil {
		return nil, false, errNilLookupReply{entityType: entityType, id: id}
	}
	if !resp.Found {
		return nil, false, nil
	}
	return resp.Data, true, nil
}

// lookupEntity is Get without error folding: MockStorage reports an injected
// GetError as is.
func (m *MockStorage) lookupEntity(ctx context.Context, entityType string, id uint64, shardID uint64) ([]byte, bool, error) {
	return m.Get(ctx, entityType, id, shardID)
}

var (
	_ entityLookup = (*Client)(nil)
	_ entityLookup = (*SDKStorage)(nil)
	_ entityLookup = (*MockStorage)(nil)
)

func init() {
	storagelookup.Register(func(ctx context.Context, dao any, id uint64) (any, bool, error) {
		l, ok := dao.(interface {
			lookupAny(ctx context.Context, id uint64) (any, bool, error)
		})
		if !ok {
			return nil, false, fmt.Errorf("lookup: %T is no quicbaas GenericDAO", dao)
		}
		return l.lookupAny(ctx, id)
	})
}

// lookupAny is lookup with the entity type erased, for internal/storagelookup.
func (d *GenericDAO[E]) lookupAny(ctx context.Context, id uint64) (any, bool, error) {
	entity, found, err := d.lookup(ctx, id)
	if err != nil || !found {
		return nil, false, err
	}
	return entity, true, nil
}

// lookup reads an entity by ID through the storage's strict lookup when it
// has one (entityLookup), so found=false is a confirmed miss and every
// failed lookup is an error. Storage without one cannot confirm a miss, so
// lookup refuses rather than trusting Get, which folds a typed not-found
// of a shard or route into a miss.
func (d *GenericDAO[E]) lookup(ctx context.Context, id uint64) (E, bool, error) {
	var zero E
	if err := d.checkContext(ctx, "Lookup"); err != nil {
		return zero, false, err
	}
	ctx, cancel := context.WithTimeout(ctx, d.requestTimeout)
	defer cancel()

	l, ok := d.storage.(entityLookup)
	if !ok {
		return zero, false, errNoStrictLookup{entityType: d.entityType}
	}
	data, found, err := l.lookupEntity(ctx, d.entityType, id, d.shardID)
	if err != nil || !found {
		return zero, false, err
	}
	entity := d.newEntity()
	if err := datastore.DecodeEntity(data, entity); err != nil {
		return zero, false, ErrDeserializationFailed{EntityType: d.entityType, Cause: err}
	}
	return entity, true, nil
}
