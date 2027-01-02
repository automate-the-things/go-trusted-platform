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
	"runtime"
	"strconv"
	"testing"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

const (
	recordsTenantA = "tenant-a"
	recordsTenantB = "tenant-b"
)

// tenantTemplateDAO is what the per-tenant reads and the write guard of a
// template DAO are tested through.
type tenantTemplateDAO interface {
	Save(ctx context.Context, template *entities.DeviceTemplate) error
	Delete(ctx context.Context, template *entities.DeviceTemplate) error
	Exclusive(ctx context.Context, fn func(ctx context.Context) error) error
	LookupTenant(ctx context.Context, id uint64, tenantIDs ...string) (*entities.DeviceTemplate, TenantLookup, error)
	LookupAlias(ctx context.Context, aliasID uint64, tenantIDs ...string) (*entities.DeviceTemplate, TenantLookup, error)
	ListTenant(ctx context.Context, tenantIDs ...string) ([]*entities.DeviceTemplate, error)
}

var errRecordsStore = errors.New("store does not answer")

// staleIndexStore is a store whose index also answers entries that no longer
// describe a stored record, and whose reads can be made to fail.
type staleIndexStore struct {
	quicbaassdk.QRDBKVStore
	stale  [][]byte
	getErr error
}

func (s *staleIndexStore) QueryIndex(ctx context.Context, indexName string, value []byte) ([][]byte, error) {
	found, err := s.QRDBKVStore.QueryIndex(ctx, indexName, value)
	return append(found, s.stale...), err
}

func (s *staleIndexStore) Get(ctx context.Context, key string) ([]byte, error) {
	if s.getErr != nil {
		return nil, s.getErr
	}
	return s.QRDBKVStore.Get(ctx, key)
}

// recordsStore is one template DAO and the store below it.
type recordsStore struct {
	dao  tenantTemplateDAO
	put  func(t *testing.T, id uint64, data string)
	fail func(err error)
}

// eachRecordsStore runs check over the raw-key DAO and over the indexed one.
func eachRecordsStore(t *testing.T, check func(t *testing.T, store recordsStore)) {
	t.Helper()
	t.Run("raw keys", func(t *testing.T) {
		storage := NewMockStorage()
		require.NoError(t, storage.Start(context.Background()))
		check(t, recordsStore{
			dao: NewDeviceTemplateDAO(storage, logging.DefaultLogger()),
			put: func(_ *testing.T, id uint64, data string) {
				storage.SetData(entityTypeDeviceTemplate, id, []byte(data))
			},
			fail: func(err error) { storage.GetError, storage.ListError = err, err },
		})
	})
	t.Run("indexed", func(t *testing.T) {
		store := &staleIndexStore{QRDBKVStore: newIndexServingStore()}
		dao, err := NewQRDBDeviceTemplateDAO(store)
		require.NoError(t, err)
		check(t, recordsStore{
			dao: dao,
			put: func(t *testing.T, id uint64, data string) {
				require.NoError(t, store.Put(context.Background(), dao.prefix+strconv.FormatUint(id, 10), []byte(data)))
			},
			fail: func(err error) { store.getErr = err },
		})
	})
}

func saveRecords(t *testing.T, dao tenantTemplateDAO, templates ...*entities.DeviceTemplate) {
	t.Helper()
	for _, template := range templates {
		require.NoError(t, dao.Save(context.Background(), template))
	}
}

func recordIDs(templates []*entities.DeviceTemplate) []uint64 {
	ids := make([]uint64, 0, len(templates))
	for _, template := range templates {
		ids = append(ids, template.ID)
	}
	return ids
}

// A record of another tenant, a damaged one included, is told apart from a
// free ID and is not returned.
func TestLookupTenant_TellsOwnForeignAndMissingApart(t *testing.T) {
	eachRecordsStore(t, func(t *testing.T, store recordsStore) {
		saveRecords(t, store.dao,
			&entities.DeviceTemplate{ID: 1, TenantID: recordsTenantA, Name: "own"},
			&entities.DeviceTemplate{ID: 2, TenantID: recordsTenantB, Name: "foreign"},
			&entities.DeviceTemplate{ID: 3, Name: "unowned"},
		)
		store.put(t, 4, `{"id":4,"tenant_id":"tenant-b","name":7}`)
		store.put(t, 5, `not a record`)

		for id, want := range map[uint64]TenantLookup{
			1: TenantLookupOwn, 2: TenantLookupForeign, 3: TenantLookupForeign,
			4: TenantLookupForeign, 5: TenantLookupForeign, 6: TenantLookupMissing,
		} {
			got, owner, err := store.dao.LookupTenant(context.Background(), id, recordsTenantA)
			require.NoError(t, err, "record %d", id)
			assert.Equal(t, want, owner, "record %d", id)
			if want == TenantLookupOwn {
				assert.Equal(t, "own", got.Name)
			} else {
				assert.Nil(t, got, "record %d", id)
			}
		}
		_, owner, err := store.dao.LookupTenant(context.Background(), 3, recordsTenantA, "")
		require.NoError(t, err)
		assert.Equal(t, TenantLookupOwn, owner, "a record without a tenant, asked for by name")
	})
}

// A read that fails, and the tenant's own record that does not decode, are
// errors and not a miss.
func TestLookupTenant_FailedReadIsNoMiss(t *testing.T) {
	eachRecordsStore(t, func(t *testing.T, store recordsStore) {
		store.put(t, 4, `{"id":4,"tenant_id":"tenant-a","name":7}`)
		_, _, err := store.dao.LookupTenant(context.Background(), 4, recordsTenantA)
		require.Error(t, err)
		var missing ErrNotFound
		require.False(t, errors.As(err, &missing), "%v", err)

		store.fail(errRecordsStore)
		_, _, err = store.dao.LookupTenant(context.Background(), 6, recordsTenantA)
		require.ErrorIs(t, err, errRecordsStore)
		require.False(t, errors.As(err, &missing), "%v", err)
	})
}

// A record is found by the alias its tenant knows it by. Another tenant's
// alias, and a damaged record of another tenant, are no answer and no error.
func TestLookupAlias_FindsTheTenantsRecord(t *testing.T) {
	eachRecordsStore(t, func(t *testing.T, store recordsStore) {
		saveRecords(t, store.dao,
			&entities.DeviceTemplate{ID: 1, TenantID: recordsTenantA, Name: "plain"},
			&entities.DeviceTemplate{ID: 2, TenantID: recordsTenantA, Name: "aliased", AliasID: 7},
			&entities.DeviceTemplate{ID: 3, TenantID: recordsTenantB, Name: "foreign", AliasID: 8},
		)
		store.put(t, 4, `{"id":4,"tenant_id":"tenant-b","name":7,"alias_id":9}`)

		got, owner, err := store.dao.LookupAlias(context.Background(), 7, recordsTenantA)
		require.NoError(t, err)
		require.Equal(t, TenantLookupOwn, owner)
		assert.Equal(t, uint64(2), got.ID)
		for _, id := range []uint64{1, 2, 8, 9} {
			_, owner, err := store.dao.LookupAlias(context.Background(), id, recordsTenantA)
			require.NoError(t, err, "alias %d", id)
			assert.Equal(t, TenantLookupMissing, owner, "alias %d", id)
		}
	})
}

// A damaged record stored under an alias, one whose alias cannot be read, and
// a store that does not answer are errors and not a miss.
func TestLookupAlias_DamagedRecordIsNoMiss(t *testing.T) {
	for name, damage := range map[string]string{
		"record": `{"id":4,"tenant_id":"tenant-a","name":7,"alias_id":9}`,
		"alias":  `{"id":4,"tenant_id":"tenant-a","name":"own","alias_id":"nine"}`,
	} {
		t.Run(name, func(t *testing.T) {
			eachRecordsStore(t, func(t *testing.T, store recordsStore) {
				saveRecords(t, store.dao, &entities.DeviceTemplate{ID: 4, TenantID: recordsTenantA, Name: "own", AliasID: 9})
				store.put(t, 4, damage)
				_, _, err := store.dao.LookupAlias(context.Background(), 9, recordsTenantA)
				require.Error(t, err)
				var missing ErrNotFound
				require.False(t, errors.As(err, &missing), "%v", err)
			})
		})
	}
	eachRecordsStore(t, func(t *testing.T, store recordsStore) {
		saveRecords(t, store.dao, &entities.DeviceTemplate{ID: 4, TenantID: recordsTenantA, Name: "own", AliasID: 9})
		store.fail(errRecordsStore)
		_, _, err := store.dao.LookupAlias(context.Background(), 9, recordsTenantA)
		require.ErrorIs(t, err, errRecordsStore)
	})
}

// A list holds the asked tenants' records in ascending ID order, whatever
// state another tenant's records are in.
func TestListTenant_OwnRecordsOnly(t *testing.T) {
	eachRecordsStore(t, func(t *testing.T, store recordsStore) {
		saveRecords(t, store.dao,
			&entities.DeviceTemplate{ID: 30, TenantID: recordsTenantA, Name: "c"},
			&entities.DeviceTemplate{ID: 4, TenantID: recordsTenantA, Name: "a"},
			&entities.DeviceTemplate{ID: 20, TenantID: recordsTenantB, Name: "b"},
			&entities.DeviceTemplate{ID: 10, Name: "unowned"},
		)
		store.put(t, 40, `{"id":40,"tenant_id":"tenant-b","name":7}`)
		store.put(t, 41, `not a record`)

		own, err := store.dao.ListTenant(context.Background(), recordsTenantA)
		require.NoError(t, err)
		assert.Equal(t, []uint64{4, 30}, recordIDs(own))

		both, err := store.dao.ListTenant(context.Background(), recordsTenantA, "")
		require.NoError(t, err)
		assert.Equal(t, []uint64{4, 10, 30}, recordIDs(both))

		none, err := store.dao.ListTenant(context.Background(), "tenant-c")
		require.NoError(t, err)
		assert.Empty(t, none)
	})
}

// An index entry whose record was deleted, or belongs to another tenant by
// now, adds nothing to a list.
func TestQRDBListTenant_LeavesOutStaleIndexEntries(t *testing.T) {
	store := &staleIndexStore{QRDBKVStore: newIndexServingStore()}
	dao, err := NewQRDBDeviceTemplateDAO(store)
	require.NoError(t, err)
	saveRecords(t, dao,
		&entities.DeviceTemplate{ID: 1, TenantID: recordsTenantA, Name: "own"},
		&entities.DeviceTemplate{ID: 2, TenantID: recordsTenantB, Name: "moved"},
	)
	store.stale = [][]byte{[]byte(dao.prefix + "2"), []byte(dao.prefix + "3")}

	listed, err := dao.ListTenant(context.Background(), recordsTenantA)
	require.NoError(t, err)
	assert.Equal(t, []uint64{1}, recordIDs(listed))
}

// While Exclusive runs, a write made with its context goes through and any
// other Save or Delete of the DAO starts only when it is done.
func TestExclusive_KeepsOtherWritersOut(t *testing.T) {
	eachRecordsStore(t, func(t *testing.T, store recordsStore) {
		ctx := context.Background()
		saveRecords(t, store.dao, &entities.DeviceTemplate{ID: 1, TenantID: recordsTenantA, Name: "stored"})

		writers := map[string]func() error{
			"save": func() error {
				return store.dao.Save(ctx, &entities.DeviceTemplate{ID: 2, TenantID: recordsTenantB, Name: "outside"})
			},
			"delete": func() error {
				return store.dao.Delete(ctx, &entities.DeviceTemplate{ID: 1, TenantID: recordsTenantA, Name: "stored"})
			},
			"exclusive": func() error {
				return store.dao.Exclusive(ctx, func(context.Context) error { return nil })
			},
		}
		done := make(chan error, len(writers))
		require.NoError(t, store.dao.Exclusive(ctx, func(held context.Context) error {
			started := make(chan struct{}, len(writers))
			for _, write := range writers {
				go func() {
					started <- struct{}{}
					done <- write()
				}()
			}
			for range writers {
				<-started
			}
			for i := range 200 {
				runtime.Gosched()
				if err := store.dao.Save(held, &entities.DeviceTemplate{ID: 100 + uint64(i), TenantID: recordsTenantA, Name: "inside"}); err != nil {
					return err
				}
				_, first, err := store.dao.LookupTenant(held, 1, recordsTenantA)
				if err != nil {
					return err
				}
				_, second, err := store.dao.LookupTenant(held, 2, recordsTenantB)
				if err != nil {
					return err
				}
				if first != TenantLookupOwn || second != TenantLookupMissing {
					return errors.New("another writer ran inside Exclusive")
				}
			}
			return store.dao.Exclusive(held, func(context.Context) error { return nil })
		}))
		for range writers {
			require.NoError(t, <-done)
		}
		_, owner, err := store.dao.LookupTenant(ctx, 2, recordsTenantB)
		require.NoError(t, err)
		assert.Equal(t, TenantLookupOwn, owner, "the waiting writers run afterwards")
	})
}

// A caller whose context ended while it waited writes nothing.
func TestExclusive_RefusesAnEndedContext(t *testing.T) {
	eachRecordsStore(t, func(t *testing.T, store recordsStore) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		err := store.dao.Exclusive(ctx, func(context.Context) error {
			assert.Fail(t, "ran with an ended context")
			return nil
		})
		require.ErrorIs(t, err, context.Canceled)
	})
}
