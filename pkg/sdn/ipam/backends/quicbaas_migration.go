package backends

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/service"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
)

// legacyMigrationPageSize is the page size of the legacy List calls the
// migration reads with.
const legacyMigrationPageSize = 100

// ipamMigrationResult counts what one migration run changed.
type ipamMigrationResult struct {
	Pools            int
	Allocations      int
	IndexRowsDeleted int
}

// migrateLegacyIPAM is the one-time move from the legacy raw-KV layout
// (ipam_pool and ipam_allocation records with hand ipam_index rows for
// pool name and CIDR) to the pool and allocation entity stores, whose
// indexes the store keeps on the same write.
//
// It is idempotent: a pool or allocation already saved as an entity is
// skipped, so a second run, or a run after a partial failure, changes
// nothing that is done. The ipam_index rows are deleted only after every
// pool and allocation has been saved; an error before that keeps them, so
// the legacy backend still resolves every pool. The legacy pool and
// allocation records are left in place for a rollback.
func migrateLegacyIPAM(ctx context.Context, client QuicBaaSClient, pools *poolEntityStore, allocs *allocationEntityStore) (ipamMigrationResult, error) {
	var res ipamMigrationResult
	if client == nil || pools == nil || allocs == nil {
		return res, ipam.ErrBackendUnavailable
	}

	err := forEachLegacyEntity(ctx, client, entityTypePool, func(e *service.Entity) error {
		var pool ipam.Pool
		if err := json.Unmarshal(e.Data, &pool); err != nil {
			return fmt.Errorf("ipam migration: pool %d: %w", e.ID, err)
		}
		switch err := pools.create(ctx, &pool); {
		case err == nil:
			res.Pools++
		case errors.Is(err, ipam.ErrPoolAlreadyExists):
		default:
			return fmt.Errorf("ipam migration: pool %q: %w", pool.ID, err)
		}
		return nil
	})
	if err != nil {
		return res, err
	}

	err = forEachLegacyEntity(ctx, client, entityTypeAllocation, func(e *service.Entity) error {
		var alloc ipam.Allocation
		if err := json.Unmarshal(e.Data, &alloc); err != nil {
			return fmt.Errorf("ipam migration: allocation %d: %w", e.ID, err)
		}
		err := allocs.create(ctx, &alloc)
		if err == nil {
			res.Allocations++
			return nil
		}
		var conflict *ipam.ErrIPConflict
		if errors.As(err, &conflict) {
			// Legacy allocations are keyed by address, as the entities
			// are: a holder is this allocation, saved by an earlier run.
			return nil
		}
		return fmt.Errorf("ipam migration: allocation %s: %w", alloc.IP, err)
	})
	if err != nil {
		return res, err
	}

	// Collect the index rows first: deleting while paging can skip rows.
	var indexIDs []uint64
	err = forEachLegacyEntity(ctx, client, entityTypeIndex, func(e *service.Entity) error {
		indexIDs = append(indexIDs, e.ID)
		return nil
	})
	if err != nil {
		return res, err
	}
	for _, id := range indexIDs {
		if err := client.Delete(ctx, entityTypeIndex, id); err != nil {
			return res, &ipam.ErrStorageOperation{Operation: "delete", Key: fmt.Sprintf("%s:%d", entityTypeIndex, id), Cause: err}
		}
		res.IndexRowsDeleted++
	}
	return res, nil
}

// forEachLegacyEntity pages through every legacy record of one type.
func forEachLegacyEntity(ctx context.Context, client QuicBaaSClient, entityType string, fn func(*service.Entity) error) error {
	var token string
	for {
		entities, next, err := client.List(ctx, entityType, legacyMigrationPageSize, token)
		if err != nil {
			return &ipam.ErrStorageOperation{Operation: "list", Key: entityType, Cause: err}
		}
		for _, e := range entities {
			if err := fn(e); err != nil {
				return err
			}
		}
		if next == "" {
			return nil
		}
		token = next
	}
}
