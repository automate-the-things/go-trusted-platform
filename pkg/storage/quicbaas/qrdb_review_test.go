//go:build codec_json

package quicbaas

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
)

// TestScanIDs_IdsOnlyAscending returns the numeric ids under the prefix in
// ascending order and skips keys that are not a record id.
func TestScanIDs_IdsOnlyAscending(t *testing.T) {
	store := newCountingKVStore()
	for _, id := range []int{7, 3, 11} {
		store.data[fmt.Sprintf("User/%d", id)] = []byte(`{}`)
	}
	store.data["User/idx:email:x"] = []byte(`{}`)
	store.data["Zone/1"] = []byte(`{}`)

	ids, err := scanIDs(context.Background(), store, "User/")
	require.NoError(t, err)
	assert.Equal(t, []uint64{3, 7, 11}, ids)
}

// TestReadRecords_CopiesOnlyNamedIDsInOrder copies the values of the named
// ids only, in the order named, and leaves out an id with no record.
func TestReadRecords_CopiesOnlyNamedIDsInOrder(t *testing.T) {
	store := newCountingKVStore()
	for id := 1; id <= 5; id++ {
		store.data[fmt.Sprintf("User/%d", id)] = []byte(fmt.Sprintf(`{"id":%d}`, id))
	}

	records, err := readRecords(context.Background(), store, "User/", []uint64{4, 2, 9})
	require.NoError(t, err)
	require.Len(t, records, 2)
	assert.Equal(t, uint64(4), records[0].id)
	assert.JSONEq(t, `{"id":4}`, string(records[0].data))
	assert.Equal(t, uint64(2), records[1].id)

	none, err := readRecords(context.Background(), store, "User/", nil)
	require.NoError(t, err)
	assert.Empty(t, none)
}

// TestQRDBGenericDAO_PageDescendingReadsPageOnly pages in descending id order
// with the total of every record, from the ids scan and one page read.
func TestQRDBGenericDAO_PageDescendingReadsPageOnly(t *testing.T) {
	ctx := context.Background()
	store := newCountingKVStore()
	dao, err := NewQRDBGenericDAO(store, "User", func() *entities.User { return entities.NewUser("") })
	require.NoError(t, err)
	for id := uint64(1); id <= 5; id++ {
		u := entities.NewUser(fmt.Sprintf("u%d@example.com", id))
		u.SetEntityID(id)
		require.NoError(t, dao.Save(ctx, u))
	}

	page, err := dao.Page(ctx, datastore.PageQuery{Page: 2, PageSize: 2, SortOrder: datastore.SortDescending})
	require.NoError(t, err)
	assert.Equal(t, 5, page.Total)
	assert.True(t, page.HasMore)
	require.Len(t, page.Entities, 2)
	assert.Equal(t, uint64(3), page.Entities[0].EntityID())
	assert.Equal(t, uint64(2), page.Entities[1].EntityID())
}

// TestClient_QueryFacadeReportsTruncation returns every record of a facade
// type up to the limit, and an ErrQueryTruncated error past it: callers
// filter the result themselves, so a cut result would hide matches.
func TestClient_QueryFacadeReportsTruncation(t *testing.T) {
	ctx := context.Background()
	store := newCountingKVStore()
	c := &Client{config: &Config{RequestTimeout: 5 * time.Second}, logger: logging.DefaultLogger()}
	c.setFacadeStore(store)

	for id := 1; id <= maxFacadeQueryRecords; id++ {
		store.data[fmt.Sprintf("Invitation/%d", id)] = []byte(`{}`)
	}
	got, err := c.Query(ctx, "Invitation", "Token", []byte("t"), 0)
	require.NoError(t, err)
	assert.Len(t, got, maxFacadeQueryRecords)

	store.data[fmt.Sprintf("Invitation/%d", maxFacadeQueryRecords+1)] = []byte(`{}`)
	_, err = c.Query(ctx, "Invitation", "Token", []byte("t"), 0)
	var truncated ErrQueryTruncated
	require.ErrorAs(t, err, &truncated)
	assert.Equal(t, "Invitation", truncated.EntityType)
	assert.Equal(t, maxFacadeQueryRecords, truncated.Limit)
}

// TestFactory_WarnLegacyKVRecords names each facade type that still holds
// records in the KV service, and skips a type whose probe fails.
func TestFactory_WarnLegacyKVRecords(t *testing.T) {
	ctx := context.Background()
	legacy := NewMockStorage()
	require.NoError(t, legacy.Start(ctx))
	require.NoError(t, legacy.Put(ctx, entityTypeUser, 1, []byte(`{}`), 0))
	require.NoError(t, legacy.Put(ctx, entityTypeZone, 2, []byte(`{}`), 0))
	require.NoError(t, legacy.Put(ctx, "Device", 3, []byte(`{}`), 0))

	f := &Factory{logger: logging.DefaultLogger()}
	assert.ElementsMatch(t, []string{entityTypeUser, entityTypeZone}, f.warnLegacyKVRecords(ctx, legacy))

	empty := NewMockStorage()
	require.NoError(t, empty.Start(ctx))
	assert.Empty(t, f.warnLegacyKVRecords(ctx, empty))

	failing := NewMockStorage()
	failing.ListError = errors.New("kv unavailable")
	assert.Empty(t, f.warnLegacyKVRecords(ctx, failing))
}

// TestFactory_AbortStartReturnsCause stops what Start built and returns the
// cause, even when a cleanup step fails.
func TestFactory_AbortStartReturnsCause(t *testing.T) {
	cause := errors.New("data store unavailable")

	storage := NewMockStorage()
	require.NoError(t, storage.Start(context.Background()))
	f := &Factory{logger: logging.DefaultLogger(), config: &Config{}, sdkClient: &SDKClient{}, client: &Client{}}
	err := f.abortStart(storage, cause)
	assert.Same(t, cause, err)
	assert.True(t, storage.IsClosed(), "storage not stopped")
	assert.True(t, f.sdkClient.IsClosed(), "sdk client not closed")
	assert.True(t, f.client.IsClosed(), "client not stopped")

	failing := NewMockStorage()
	failing.StopError = errors.New("stop failed")
	f = &Factory{logger: logging.DefaultLogger(), config: &Config{}, sdkClient: &SDKClient{}, client: &Client{}}
	assert.Same(t, cause, f.abortStart(failing, cause))
	assert.True(t, f.sdkClient.IsClosed(), "sdk client not closed after a failed storage stop")

	f = &Factory{logger: logging.DefaultLogger(), config: &Config{}, sdkClient: &SDKClient{}, client: &Client{}}
	assert.Same(t, cause, f.abortStart(nil, cause))
}
