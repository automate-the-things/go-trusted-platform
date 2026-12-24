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
	"encoding/json"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-quicbaas/pkg/service"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// aboveFloat64 is 2^53 + 1, the smallest integer a float64 cannot hold: a
// float64 decode reads it back as 9007199254740992.
const aboveFloat64 uint64 = 9007199254740993

// exactNumberProfile returns a profile whose any-typed Config holds integers
// above 2^53 at the top level, nested in a map and in a slice, plus a
// negative one and a non-integer.
func exactNumberProfile(id uint64) *entities.DeviceProfile {
	return &entities.DeviceProfile{
		ID:    id,
		Model: "exact-numbers",
		Config: map[string]any{
			"big":      aboveFloat64,
			"negative": -int64(aboveFloat64),
			"half":     1.5,
			"nested":   map[string]any{"big": aboveFloat64},
			"list":     []any{aboveFloat64, "text"},
		},
	}
}

// requireExactNumbers asserts the decoded Config holds every number of
// exactNumberProfile with its digits unchanged.
func requireExactNumbers(t *testing.T, profile *entities.DeviceProfile) {
	t.Helper()
	config, ok := profile.Config.(map[string]any)
	require.True(t, ok, "config is %T", profile.Config)

	assert.Equal(t, json.Number("9007199254740993"), config["big"])
	assert.Equal(t, json.Number("-9007199254740993"), config["negative"])
	assert.Equal(t, json.Number("1.5"), config["half"])
	assert.Equal(t, map[string]any{"big": json.Number("9007199254740993")}, config["nested"])
	assert.Equal(t, []any{json.Number("9007199254740993"), "text"}, config["list"])

	big, err := config["big"].(json.Number).Int64()
	require.NoError(t, err)
	assert.Equal(t, int64(aboveFloat64), big)
}

// TestGenericDAO_Get_IntegersAbove2Pow53AreExact pins #125: the DAO decodes
// with UseNumber, so an integer above 2^53 in an any-typed field round-trips
// exactly instead of being rounded through float64.
func TestGenericDAO_Get_IntegersAbove2Pow53AreExact(t *testing.T) {
	dao, mock := setupMockDeviceProfileDAO(t)
	defer mock.Stop(context.Background())
	ctx := context.Background()

	require.NoError(t, dao.Save(ctx, exactNumberProfile(1)))

	got, err := dao.Get(ctx, 1)
	require.NoError(t, err)
	requireExactNumbers(t, got)
}

func TestGenericDAO_Page_IntegersAbove2Pow53AreExact(t *testing.T) {
	dao, mock := setupMockDeviceProfileDAO(t)
	defer mock.Stop(context.Background())
	ctx := context.Background()

	require.NoError(t, dao.Save(ctx, exactNumberProfile(1)))
	require.NoError(t, dao.Save(ctx, exactNumberProfile(2)))

	result, err := dao.Page(ctx, datastore.PageQuery{Page: 1, PageSize: 10})
	require.NoError(t, err)
	require.Len(t, result.Entities, 2)
	for _, profile := range result.Entities {
		requireExactNumbers(t, profile)
	}
}

// The DAO's query readers share the decode path.
func TestDeviceProfileDAO_GetByModel_IntegersAbove2Pow53AreExact(t *testing.T) {
	dao, mock := setupMockDeviceProfileDAO(t)
	defer mock.Stop(context.Background())
	ctx := context.Background()

	require.NoError(t, dao.Save(ctx, exactNumberProfile(1)))

	got, err := dao.GetByModel(ctx, "exact-numbers")
	require.NoError(t, err)
	requireExactNumbers(t, got)
}

// A stored document followed by trailing data surfaces from Get as a
// deserialization failure.
func TestGenericDAO_Get_TrailingDataIsDeserializationFailure(t *testing.T) {
	dao, mock := setupMockDeviceProfileDAO(t)
	defer mock.Stop(context.Background())
	ctx := context.Background()

	require.NoError(t, mock.Put(ctx, entityTypeDeviceProfile, 1, []byte(`{"id":1} {"id":2}`), 0))

	_, err := dao.Get(ctx, 1)
	var failed ErrDeserializationFailed
	require.ErrorAs(t, err, &failed)
	assert.ErrorIs(t, failed, datastore.ErrTrailingData{})
}

// ForEach reads every page, stops when told to, and reports a row that does
// not decode, a failing list and the callback's own error.
func TestGenericDAO_ForEach(t *testing.T) {
	dao, mock := setupMockDeviceProfileDAO(t)
	defer mock.Stop(context.Background())
	ctx := context.Background()
	const rows = 1001
	for id := uint64(1); id <= rows; id++ {
		require.NoError(t, mock.Put(ctx, entityTypeDeviceProfile, id, []byte(`{}`), 0))
	}

	seen := 0
	count := func(*entities.DeviceProfile) error { seen++; return nil }
	require.NoError(t, dao.ForEach(ctx, count))
	assert.Equal(t, rows, seen)

	seen = 0
	require.NoError(t, dao.ForEach(ctx, func(*entities.DeviceProfile) error {
		seen++
		return datastore.ErrStopIteration
	}))
	assert.Equal(t, 1, seen)

	fnErr := errors.New("callback failed")
	require.ErrorIs(t, dao.ForEach(ctx, func(*entities.DeviceProfile) error { return fnErr }), fnErr)

	require.NoError(t, mock.Put(ctx, entityTypeDeviceProfile, rows, []byte(`{"id":"x"`), 0))
	var failed ErrDeserializationFailed
	require.ErrorAs(t, dao.ForEach(ctx, count), &failed)

	mock.ListError = errors.New("shard not found")
	require.ErrorIs(t, dao.ForEach(ctx, count), mock.ListError)

	ended, cancel := context.WithCancel(ctx)
	cancel()
	require.ErrorIs(t, dao.ForEach(ended, count), context.Canceled)
}

// listStorage answers List with the function it holds.
type listStorage struct {
	*MockStorage
	list func(pageToken string) ([]*service.Entity, string)
}

func (s listStorage) List(_ context.Context, _ string, _ uint64, pageToken string, _ uint64) ([]*service.Entity, string, error) {
	rows, next := s.list(pageToken)
	return rows, next, nil
}

// ForEach takes an answer of the whole table with a token as the end, and
// refuses pages that do not continue from the last ID.
func TestGenericDAO_ForEach_Pages(t *testing.T) {
	row := func(id uint64) *service.Entity { return &service.Entity{ID: id, Data: []byte(`{}`)} }
	var whole []*service.Entity
	for id := uint64(forEachPageSize + 1); id > 0; id-- {
		whole = append(whole, row(id))
	}
	for name, tc := range map[string]struct {
		list func(string) ([]*service.Entity, string)
		seen int
		ok   bool
	}{
		"whole table and a token": {func(string) ([]*service.Entity, string) { return whole, "1000" }, len(whole), true},
		"token ignored":           {func(string) ([]*service.Entity, string) { return []*service.Entity{row(1), row(2)}, "2" }, 2, false},
		"unordered page":          {func(string) ([]*service.Entity, string) { return []*service.Entity{row(2), row(1)}, "2" }, 1, false},
		"empty page and a token":  {func(string) ([]*service.Entity, string) { return nil, "2" }, 0, false},
	} {
		t.Run(name, func(t *testing.T) {
			mock := NewMockStorage()
			require.NoError(t, mock.Start(context.Background()))
			dao := NewDeviceProfileDAO(listStorage{MockStorage: mock, list: tc.list}, logging.DefaultLogger())
			seen := 0
			err := dao.ForEach(context.Background(), func(*entities.DeviceProfile) error { seen++; return nil })
			assert.Equal(t, tc.seen, seen)
			if tc.ok {
				require.NoError(t, err)
				return
			}
			var failed ErrOperationFailed
			require.ErrorAs(t, err, &failed)
		})
	}
}
