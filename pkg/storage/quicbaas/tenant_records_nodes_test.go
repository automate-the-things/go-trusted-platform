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
	"strconv"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

var errIDTaken = errors.New("another tenant has this ID")

// eachNodePair runs check over two template DAOs that were built on their own
// over one store, as two control-plane nodes build theirs.
func eachNodePair(t *testing.T, check func(t *testing.T, first, second tenantTemplateDAO)) {
	t.Helper()
	t.Run("raw keys", func(t *testing.T) {
		storage := NewMockStorage()
		require.NoError(t, storage.Start(context.Background()))
		check(t, NewDeviceTemplateDAO(storage, logging.DefaultLogger()), NewDeviceTemplateDAO(storage, logging.DefaultLogger()))
	})
	t.Run("indexed", func(t *testing.T) {
		store := newIndexServingStore()
		first, err := NewQRDBDeviceTemplateDAO(store)
		require.NoError(t, err)
		second, err := NewQRDBDeviceTemplateDAO(store)
		require.NoError(t, err)
		check(t, first, second)
	})
	for name, level := range map[string]ConsistencyLevel{
		"embedded server, linearizable": ConsistencyLinearizable,
		"embedded server, eventual":     ConsistencyEventual,
	} {
		t.Run(name, func(t *testing.T) {
			cfg := TestConfig(t)
			cfg.ConsistencyLevel = level
			factory, err := NewFactory(cfg, logging.DefaultLogger(), nil)
			require.NoError(t, err)
			require.NoError(t, factory.Start(context.Background()))
			t.Cleanup(func() { assert.NoError(t, factory.Stop(context.Background())) })
			factory.mu.Lock()
			storage := factory.rawDeviceStorage()
			factory.mu.Unlock()
			check(t, NewDeviceTemplateDAO(storage, logging.DefaultLogger()), NewDeviceTemplateDAO(storage, logging.DefaultLogger()))
		})
	}
}

// claimID stores record unless another tenant has its ID. checked runs between
// the check and the write.
func claimID(dao tenantTemplateDAO, record entities.DeviceTemplate, checked func()) error {
	return dao.Exclusive(context.Background(), func(ctx context.Context) error {
		_, owner, err := dao.LookupTenant(ctx, record.ID, record.TenantID)
		if err != nil {
			return err
		}
		if owner == TenantLookupForeign {
			return errIDTaken
		}
		checked()
		return dao.Save(ctx, &record)
	})
}

// Two nodes that both found an ID free give it to one tenant only.
func TestExclusive_TwoNodesGiveAnIDToOneTenant(t *testing.T) {
	eachNodePair(t, func(t *testing.T, first, second tenantTemplateDAO) {
		var bothChecked sync.WaitGroup
		bothChecked.Add(2)
		tenants := []string{recordsTenantA, recordsTenantB}
		results := make([]error, 2)
		var writers sync.WaitGroup
		for i, dao := range []tenantTemplateDAO{first, second} {
			writers.Add(1)
			go func() {
				defer writers.Done()
				var once sync.Once
				results[i] = claimID(dao, entities.DeviceTemplate{ID: 7, TenantID: tenants[i], Name: tenants[i]}, func() {
					once.Do(func() {
						bothChecked.Done()
						bothChecked.Wait()
					})
				})
			}()
		}
		writers.Wait()

		winner := 0
		if results[0] != nil {
			winner = 1
		}
		require.NoError(t, results[winner])
		require.ErrorIs(t, results[1-winner], errIDTaken)
		stored, owner, err := first.LookupTenant(context.Background(), 7, tenants[winner])
		require.NoError(t, err)
		require.Equal(t, TenantLookupOwn, owner)
		assert.Equal(t, tenants[winner], stored.Name)
	})
}

// A tenant that stores its own record again, from either node, replaces it,
// also when the other node replaced it after the check.
func TestExclusive_TwoNodesReseedOneTenant(t *testing.T) {
	eachNodePair(t, func(t *testing.T, first, second tenantTemplateDAO) {
		record := entities.DeviceTemplate{ID: 7, TenantID: recordsTenantA, Name: "first"}
		require.NoError(t, claimID(first, record, func() {}))
		record.Name = "second"
		require.NoError(t, claimID(second, record, func() {}))

		runs := 0
		record.Name = "last"
		require.NoError(t, claimID(first, record, func() {
			runs++
			if runs == 1 {
				between := record
				between.Name = "between"
				require.NoError(t, claimID(second, between, func() {}))
			}
		}))
		assert.Equal(t, 2, runs, "the write is made on a fresh check")
		stored, _, err := second.LookupTenant(context.Background(), 7, recordsTenantA)
		require.NoError(t, err)
		assert.Equal(t, "last", stored.Name)
	})
}

// A delete removes the record that was checked and not one that took its
// place.
func TestExclusive_DeleteLeavesAnotherTenantsRecord(t *testing.T) {
	eachNodePair(t, func(t *testing.T, first, second tenantTemplateDAO) {
		ctx := context.Background()
		own := entities.DeviceTemplate{ID: 7, TenantID: recordsTenantA, Name: "own"}
		require.NoError(t, claimID(first, own, func() {}))
		replaced := false
		err := first.Exclusive(ctx, func(held context.Context) error {
			_, owner, err := first.LookupTenant(held, 7, recordsTenantA)
			if err != nil {
				return err
			}
			if owner != TenantLookupOwn {
				return errIDTaken
			}
			if !replaced {
				replaced = true
				require.NoError(t, second.Delete(ctx, &own))
				require.NoError(t, claimID(second, entities.DeviceTemplate{ID: 7, TenantID: recordsTenantB, Name: "theirs"}, func() {}))
			}
			return first.Delete(held, &own)
		})
		require.ErrorIs(t, err, errIDTaken)
		_, owner, err := second.LookupTenant(ctx, 7, recordsTenantB)
		require.NoError(t, err)
		assert.Equal(t, TenantLookupOwn, owner)

		require.NoError(t, second.Exclusive(ctx, func(held context.Context) error {
			if _, _, err := second.LookupTenant(held, 7, recordsTenantB); err != nil {
				return err
			}
			return second.Delete(held, &entities.DeviceTemplate{ID: 7})
		}))
		_, owner, err = first.LookupTenant(ctx, 7, recordsTenantB)
		require.NoError(t, err)
		assert.Equal(t, TenantLookupMissing, owner)
	})
}

// A plain read after a conditional write answers the record as it is now, at
// every consistency level.
func TestExclusive_PlainReadSeesTheWrite(t *testing.T) {
	eachNodePair(t, func(t *testing.T, first, _ tenantTemplateDAO) {
		reader, ok := first.(interface {
			Get(ctx context.Context, id uint64) (*entities.DeviceTemplate, error)
		})
		require.True(t, ok)
		for _, name := range []string{"one", "two", "three"} {
			require.NoError(t, claimID(first, entities.DeviceTemplate{ID: 7, TenantID: recordsTenantA, Name: name}, func() {}))
			got, err := reader.Get(context.Background(), 7)
			require.NoError(t, err)
			assert.Equal(t, name, got.Name)
		}
	})
}

// A record that changes before every write ends the attempts with an error.
func TestExclusive_EndsWhenTheRecordKeepsChanging(t *testing.T) {
	eachNodePair(t, func(t *testing.T, first, second tenantTemplateDAO) {
		runs := 0
		err := claimID(first, entities.DeviceTemplate{ID: 7, TenantID: recordsTenantA, Name: "never"}, func() {
			runs++
			require.NoError(t, second.Save(context.Background(), &entities.DeviceTemplate{
				ID: 7, TenantID: recordsTenantA, Name: strconv.Itoa(runs),
			}))
		})
		var changed ErrRecordChanged
		require.ErrorAs(t, err, &changed)
		assert.Equal(t, uint64(7), changed.ID)
		assert.Equal(t, maxExclusiveRuns, runs)
	})
}
