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

package unit

import (
	"context"
	"fmt"
	"strings"

	"github.com/jeremyhahn/go-trusted-platform/sdk/go/services/kv"
)

// State is a unit's durable state: entities in the system tenant's store
// whose type is "<namespace>/<kind>". A unit reaches no entity outside its
// grant's namespace.
type State struct {
	kv kv.Client
	ns string
}

// Namespace returns the grant's store namespace.
func (s *State) Namespace() string { return s.ns }

func (s *State) entityType(kind string) (string, error) {
	if kind == "" || strings.Contains(kind, "/") {
		return "", fmt.Errorf("%w: %q", ErrInvalidKind, kind)
	}
	return s.ns + "/" + kind, nil
}

// Put writes an entity, linearizable and synchronous, so it outlives a
// restart of the unit.
func (s *State) Put(ctx context.Context, kind string, id uint64, data []byte) error {
	et, err := s.entityType(kind)
	if err != nil {
		return err
	}
	_, err = s.kv.Put(ctx, &kv.PutRequest{
		EntityType:  et,
		ID:          id,
		Data:        data,
		Consistency: kv.ConsistencyLevelLinearizable,
		WriteMode:   kv.WriteModeSync,
	})
	if err != nil {
		return fmt.Errorf("unit state put %s/%d: %w", et, id, err)
	}
	return nil
}

// Get reads an entity; found is false when it does not exist.
func (s *State) Get(ctx context.Context, kind string, id uint64) (data []byte, found bool, err error) {
	et, err := s.entityType(kind)
	if err != nil {
		return nil, false, err
	}
	resp, err := s.kv.Get(ctx, &kv.GetRequest{
		EntityType:  et,
		ID:          id,
		Consistency: kv.ConsistencyLevelLinearizable,
	})
	if err != nil {
		return nil, false, fmt.Errorf("unit state get %s/%d: %w", et, id, err)
	}
	if resp == nil || !resp.Found {
		return nil, false, nil
	}
	return resp.Data, true, nil
}

// Delete removes an entity.
func (s *State) Delete(ctx context.Context, kind string, id uint64) error {
	et, err := s.entityType(kind)
	if err != nil {
		return err
	}
	if _, err := s.kv.Delete(ctx, &kv.DeleteRequest{
		EntityType:  et,
		ID:          id,
		Consistency: kv.ConsistencyLevelLinearizable,
	}); err != nil {
		return fmt.Errorf("unit state delete %s/%d: %w", et, id, err)
	}
	return nil
}
