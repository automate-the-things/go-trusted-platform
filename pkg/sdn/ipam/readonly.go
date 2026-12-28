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

package ipam

import "context"

// readOnlyPools is an Allocator that refuses to change or delete a fixed set
// of pools. Everything else, allocation from those pools included, goes to
// the wrapped allocator.
type readOnlyPools struct {
	Allocator
	ids map[string]struct{}
}

// WithReadOnlyPools returns next with the pools of the given IDs read-only:
// UpdatePool, ModifyPool and DeletePool refuse them with ErrPoolReadOnly. The
// network plan's pools are defined by the code, so no transport may change
// them.
func WithReadOnlyPools(next Allocator, poolIDs []string) Allocator {
	ids := make(map[string]struct{}, len(poolIDs))
	for _, id := range poolIDs {
		ids[id] = struct{}{}
	}
	return &readOnlyPools{Allocator: next, ids: ids}
}

// UpdatePool updates a pool that is not read-only.
func (r *readOnlyPools) UpdatePool(ctx context.Context, pool *Pool) error {
	if pool != nil {
		if err := r.refuse("update", pool.ID); err != nil {
			return err
		}
	}
	return r.Allocator.UpdatePool(ctx, pool)
}

// ModifyPool changes a pool that is not read-only. A read-only pool is
// refused before change runs.
func (r *readOnlyPools) ModifyPool(ctx context.Context, poolID string, change func(*Pool) error) (*Pool, error) {
	if err := r.refuse("update", poolID); err != nil {
		return nil, err
	}
	return r.Allocator.ModifyPool(ctx, poolID, change)
}

// DeletePool deletes a pool that is not read-only.
func (r *readOnlyPools) DeletePool(ctx context.Context, poolID string) error {
	if err := r.refuse("delete", poolID); err != nil {
		return err
	}
	return r.Allocator.DeletePool(ctx, poolID)
}

// refuse returns the typed refusal when poolID is read-only.
func (r *readOnlyPools) refuse(operation, poolID string) error {
	if _, ok := r.ids[poolID]; !ok {
		return nil
	}
	return &ErrPoolOperationFailed{PoolID: poolID, Operation: operation, Cause: ErrPoolReadOnly}
}
