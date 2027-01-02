package quicbaas

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/client/objectstorage"
	trustedca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/acme"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGenericDAO_Page_Empty(t *testing.T) {
	store := newMockObjectStorage()
	d := newGenericDAO[*verifyEntity](store, "page/empty", "", func() *verifyEntity { return &verifyEntity{} }, "test")

	result, err := d.Page(context.Background(), pq(1, 10))
	require.NoError(t, err)
	assert.Empty(t, result.Entities)
	assert.Equal(t, 0, result.Total)
}

func TestGenericDAO_Page_WithData(t *testing.T) {
	store := newMockObjectStorage()
	d := newGenericDAO[*verifyEntity](store, "page/data", "", func() *verifyEntity { return &verifyEntity{} }, "test")

	ctx := context.Background()
	for i := uint64(1); i <= 5; i++ {
		err := d.Save(ctx, &verifyEntity{ID: i})
		require.NoError(t, err)
	}

	result, err := d.Page(ctx, pq(1, 3))
	require.NoError(t, err)
	assert.Len(t, result.Entities, 3)
	assert.Equal(t, 5, result.Total)
	assert.True(t, result.HasMore)
}

func TestGenericDAO_ForEachPage(t *testing.T) {
	store := newMockObjectStorage()
	d := newGenericDAO[*verifyEntity](store, "foreach", "", func() *verifyEntity { return &verifyEntity{} }, "test")

	ctx := context.Background()
	for i := uint64(1); i <= 5; i++ {
		err := d.Save(ctx, &verifyEntity{ID: i})
		require.NoError(t, err)
	}

	var pages int
	var totalEntities int
	err := d.ForEachPage(ctx, pq(1, 2), func(result trustedca.DAOPageResult[*verifyEntity]) error {
		pages++
		totalEntities += len(result.Entities)
		return nil
	})
	require.NoError(t, err)
	assert.Equal(t, 3, pages)
	assert.Equal(t, 5, totalEntities)
}

func TestGenericDAO_ForEachPage_StopIteration(t *testing.T) {
	store := newMockObjectStorage()
	d := newGenericDAO[*verifyEntity](store, "stop", "", func() *verifyEntity { return &verifyEntity{} }, "test")

	ctx := context.Background()
	for i := uint64(1); i <= 10; i++ {
		err := d.Save(ctx, &verifyEntity{ID: i})
		require.NoError(t, err)
	}

	var pages int
	err := d.ForEachPage(ctx, pq(1, 3), func(result trustedca.DAOPageResult[*verifyEntity]) error {
		pages++
		return trustedca.ErrDAOStopIteration
	})
	require.NoError(t, err)
	assert.Equal(t, 1, pages)
}

func TestGenericDAO_QueryByIndex(t *testing.T) {
	store := newMockObjectStorage()
	d := newGenericDAO[*verifyEntity](store, "query", "", func() *verifyEntity { return &verifyEntity{} }, "test")

	ctx := context.Background()
	err := d.Save(ctx, &verifyEntity{ID: 1})
	require.NoError(t, err)
	err = d.Save(ctx, &verifyEntity{ID: 2})
	require.NoError(t, err)

	results, err := d.QueryByIndex(ctx, "ID", uint64(1))
	require.NoError(t, err)
	assert.Len(t, results, 1)
	assert.Equal(t, uint64(1), results[0].EntityID())
}

func TestGenericDAO_QueryByIndex_NoMatch(t *testing.T) {
	store := newMockObjectStorage()
	d := newGenericDAO[*verifyEntity](store, "qnomatch", "", func() *verifyEntity { return &verifyEntity{} }, "test")

	ctx := context.Background()
	err := d.Save(ctx, &verifyEntity{ID: 1})
	require.NoError(t, err)

	results, err := d.QueryByIndex(ctx, "ID", uint64(999))
	require.NoError(t, err)
	assert.Empty(t, results)
}

func TestGenericDAO_QueryOneByIndex(t *testing.T) {
	store := newMockObjectStorage()
	d := newGenericDAO[*verifyEntity](store, "qone", "", func() *verifyEntity { return &verifyEntity{} }, "test")

	ctx := context.Background()
	err := d.Save(ctx, &verifyEntity{ID: 42})
	require.NoError(t, err)

	entity, err := d.QueryOneByIndex(ctx, "ID", uint64(42))
	require.NoError(t, err)
	assert.Equal(t, uint64(42), entity.EntityID())
}

func TestGenericDAO_QueryOneByIndex_NotFound(t *testing.T) {
	store := newMockObjectStorage()
	d := newGenericDAO[*verifyEntity](store, "qone/nf", "", func() *verifyEntity { return &verifyEntity{} }, "test")

	_, err := d.QueryOneByIndex(context.Background(), "ID", uint64(999))
	require.Error(t, err)
}

func TestGenericDAO_ScanByIndex(t *testing.T) {
	store := newMockObjectStorage()
	d := newGenericDAO[*verifyEntity](store, "scan", "", func() *verifyEntity { return &verifyEntity{} }, "test")

	ctx := context.Background()
	for i := uint64(1); i <= 5; i++ {
		err := d.Save(ctx, &verifyEntity{ID: i})
		require.NoError(t, err)
	}

	results, err := d.ScanByIndex(ctx, "ID", uint64(2), uint64(4))
	require.NoError(t, err)
	// String comparison: "2" >= "2" and "2" < "4" -> true, "3" -> true
	assert.True(t, len(results) >= 1)
}

func TestGenericDAO_PageByIndex(t *testing.T) {
	store := newMockObjectStorage()
	d := newGenericDAO[*verifyEntity](store, "pageindex", "", func() *verifyEntity { return &verifyEntity{} }, "test")

	ctx := context.Background()
	err := d.Save(ctx, &verifyEntity{ID: 1})
	require.NoError(t, err)

	result, err := d.PageByIndex(ctx, "ID", uint64(1), pq(1, 10))
	require.NoError(t, err)
	assert.Len(t, result.Entities, 1)
}

func TestGenericDAO_CountByIndex(t *testing.T) {
	store := newMockObjectStorage()
	d := newGenericDAO[*verifyEntity](store, "countidx", "", func() *verifyEntity { return &verifyEntity{} }, "test")

	ctx := context.Background()
	err := d.Save(ctx, &verifyEntity{ID: 1})
	require.NoError(t, err)
	err = d.Save(ctx, &verifyEntity{ID: 2})
	require.NoError(t, err)

	count, err := d.CountByIndex(ctx, "ID", uint64(1))
	require.NoError(t, err)
	assert.Equal(t, 1, count)
}

func TestGenericDAO_SaveWithCondition_NewEntity(t *testing.T) {
	store := newMockObjectStorage()
	d := newGenericDAO[*verifyEntity](store, "condnew", "", func() *verifyEntity { return &verifyEntity{} }, "test")

	ctx := context.Background()
	entity := &verifyEntity{ID: 1}
	cond := trustedca.DAOCondition{Target: trustedca.DAOConditionValue, Value: entity}

	err := d.SaveWithCondition(ctx, entity, cond)
	require.NoError(t, err)

	loaded, err := d.Get(ctx, 1)
	require.NoError(t, err)
	assert.Equal(t, uint64(1), loaded.EntityID())
}

func TestGenericDAO_SaveWithCondition_ZeroID(t *testing.T) {
	store := newMockObjectStorage()
	d := newGenericDAO[*verifyEntity](store, "condzero", "", func() *verifyEntity { return &verifyEntity{} }, "test")

	err := d.SaveWithCondition(context.Background(), &verifyEntity{ID: 0}, trustedca.DAOCondition{})
	require.Error(t, err)
}

func TestGenericDAO_Delete_NotFound(t *testing.T) {
	store := newMockObjectStorage()
	d := newGenericDAO[*verifyEntity](store, "delnf", "", func() *verifyEntity { return &verifyEntity{} }, "test")

	// Deleting a non-existent entity should be idempotent (no error)
	err := d.Delete(context.Background(), &verifyEntity{ID: 999})
	require.NoError(t, err)
}

func TestSortEntities_Ascending(t *testing.T) {
	entities := []*verifyEntity{{ID: 3}, {ID: 1}, {ID: 2}}
	sortEntities(entities, trustedca.DAOPageQuery{SortOrder: 1})
	assert.Equal(t, uint64(1), entities[0].ID)
	assert.Equal(t, uint64(2), entities[1].ID)
	assert.Equal(t, uint64(3), entities[2].ID)
}

func TestSortEntities_Descending(t *testing.T) {
	entities := []*verifyEntity{{ID: 1}, {ID: 3}, {ID: 2}}
	sortEntities(entities, trustedca.DAOPageQuery{SortOrder: -1})
	assert.Equal(t, uint64(3), entities[0].ID)
	assert.Equal(t, uint64(2), entities[1].ID)
	assert.Equal(t, uint64(1), entities[2].ID)
}

// objectNotFoundError is the not-found error a QuicBaaS object store
// surfaces for an absent key; the SDK reports it by message, which is
// what isNotFoundErr recognises.
type objectNotFoundError struct {
	Key string
}

func (e objectNotFoundError) Error() string {
	return "object not found: " + e.Key
}

// storeUnavailableError is a transport failure that is not a not-found.
type storeUnavailableError struct{}

func (storeUnavailableError) Error() string {
	return "object store unavailable"
}

// recordingStore is an in-memory object store that records the last request
// of each kind and can fail a chosen operation. Absent keys yield the
// not-found error the real store returns for both GetObject and DeleteObject.
type recordingStore struct {
	*mockObjectStorage
	lastPut    *objectstorage.PutObjectRequest
	lastGet    *objectstorage.GetObjectRequest
	lastDelete *objectstorage.DeleteObjectRequest
	lastList   *objectstorage.ListObjectsRequest
	putErr     error
	getErr     error
	deleteErr  error
	listErr    error
}

func newRecordingStore() *recordingStore {
	return &recordingStore{mockObjectStorage: newMockObjectStorage()}
}

func (s *recordingStore) PutObject(ctx context.Context, req *objectstorage.PutObjectRequest) (*objectstorage.PutObjectResponse, error) {
	s.lastPut = req
	if s.putErr != nil {
		return nil, s.putErr
	}
	return s.mockObjectStorage.PutObject(ctx, req)
}

func (s *recordingStore) GetObject(ctx context.Context, req *objectstorage.GetObjectRequest) (*objectstorage.GetObjectResponse, error) {
	s.lastGet = req
	if s.getErr != nil {
		return nil, s.getErr
	}
	s.mu.RLock()
	data, ok := s.objects[req.Key]
	s.mu.RUnlock()
	if !ok {
		return nil, objectNotFoundError{Key: req.Key}
	}
	return &objectstorage.GetObjectResponse{Key: req.Key, Value: data}, nil
}

func (s *recordingStore) DeleteObject(ctx context.Context, req *objectstorage.DeleteObjectRequest) (*objectstorage.DeleteObjectResponse, error) {
	s.lastDelete = req
	if s.deleteErr != nil {
		return nil, s.deleteErr
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.objects[req.Key]; !ok {
		return nil, objectNotFoundError{Key: req.Key}
	}
	delete(s.objects, req.Key)
	return &objectstorage.DeleteObjectResponse{}, nil
}

func (s *recordingStore) ListObjects(ctx context.Context, req *objectstorage.ListObjectsRequest) (*objectstorage.ListObjectsResponse, error) {
	s.lastList = req
	if s.listErr != nil {
		return nil, s.listErr
	}
	return s.mockObjectStorage.ListObjects(ctx, req)
}

func (s *recordingStore) putRaw(key string, value []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.objects[key] = value
}

// compoundEntity carries several fields so compound-index lookups can be
// exercised against real field values.
type compoundEntity struct {
	ID     uint64 `json:"id"`
	Status string `json:"status"`
	Region string `json:"region"`
	Serial string `json:"serial"`
}

func (e *compoundEntity) EntityID() uint64 { return e.ID }

func (e *compoundEntity) SetEntityID(id uint64) { e.ID = id }

// unmarshalableEntity cannot be JSON-encoded, so Save must report a
// serialization failure before any write reaches the store.
type unmarshalableEntity struct {
	ID   uint64
	Feed chan int
}

func (e *unmarshalableEntity) EntityID() uint64 { return e.ID }

func (e *unmarshalableEntity) SetEntityID(id uint64) { e.ID = id }

func newCompoundDAO(store objectstorage.Client) *genericDAO[*compoundEntity] {
	return newGenericDAO[*compoundEntity](store, "acme:compound", "tenant-a",
		func() *compoundEntity { return &compoundEntity{} }, "compound")
}

func seedCompound(t *testing.T, d *genericDAO[*compoundEntity]) {
	t.Helper()
	ctx := context.Background()
	for _, e := range []*compoundEntity{
		{ID: 1, Status: "valid", Region: "eu", Serial: "a10"},
		{ID: 2, Status: "valid", Region: "eu", Serial: "b20"},
		{ID: 3, Status: "valid", Region: "us", Serial: "a15"},
		{ID: 4, Status: "revoked", Region: "eu", Serial: "a12"},
	} {
		require.NoError(t, d.Save(ctx, e))
	}
}

func entityIDs(entities []*compoundEntity) []uint64 {
	ids := make([]uint64, 0, len(entities))
	for _, e := range entities {
		ids = append(ids, e.ID)
	}
	return ids
}

func TestCoverage964_SaveIfAbsent_FailsClosed(t *testing.T) {
	store := newRecordingStore()
	d := newCompoundDAO(store)

	stored, err := d.SaveIfAbsent(context.Background(), &compoundEntity{ID: 9})
	assert.False(t, stored)

	var unsupported AtomicWriteUnsupportedError
	require.ErrorAs(t, err, &unsupported)
	assert.Equal(t, "compound", unsupported.EntityType)
	assert.Contains(t, err.Error(), "compound")
	assert.Contains(t, err.Error(), "SaveIfAbsent")
	assert.Nil(t, store.lastPut, "SaveIfAbsent must not degrade to a plain write")
}

func TestCoverage964_VerifyEntity_SetEntityID(t *testing.T) {
	e := &verifyEntity{}
	e.SetEntityID(42)
	assert.Equal(t, uint64(42), e.EntityID())
}

func TestCoverage964_Save_SendsTenantScopedRequest(t *testing.T) {
	store := newRecordingStore()
	d := newCompoundDAO(store)

	require.NoError(t, d.Save(context.Background(), &compoundEntity{ID: 7, Status: "valid"}))

	require.NotNil(t, store.lastPut)
	assert.Equal(t, "acme:compound/7", store.lastPut.Key)
	assert.Equal(t, "tenant-a", store.lastPut.TenantID)
	assert.Equal(t, defaultTargetBackend, store.lastPut.TargetBackend)
	assert.Equal(t, "application/json", store.lastPut.ContentType)
	assert.Equal(t, map[string]string{"entity_type": "compound", "entity_id": "7"}, store.lastPut.Tags)
}

func TestCoverage964_Save_Errors(t *testing.T) {
	t.Run("zero ID", func(t *testing.T) {
		store := newRecordingStore()
		err := newCompoundDAO(store).Save(context.Background(), &compoundEntity{})
		var invalid trustedca.DAOInvalidEntityIDError
		require.ErrorAs(t, err, &invalid)
		assert.Nil(t, store.lastPut)
	})

	t.Run("serialization failure", func(t *testing.T) {
		store := newRecordingStore()
		d := newGenericDAO[*unmarshalableEntity](store, "acme:bad", "",
			func() *unmarshalableEntity { return &unmarshalableEntity{} }, "bad")
		err := d.Save(context.Background(), &unmarshalableEntity{ID: 1, Feed: make(chan int)})
		var serErr trustedca.DAOSerializationFailedError
		require.ErrorAs(t, err, &serErr)
		assert.Equal(t, "bad", serErr.EntityType)
		assert.Nil(t, store.lastPut)
	})

	t.Run("put failure", func(t *testing.T) {
		store := newRecordingStore()
		store.putErr = storeUnavailableError{}
		err := newCompoundDAO(store).Save(context.Background(), &compoundEntity{ID: 3})
		var opErr StorageOperationError
		require.ErrorAs(t, err, &opErr)
		assert.Equal(t, "put", opErr.Op)
		assert.Equal(t, "acme:compound/3", opErr.Key)
		assert.ErrorIs(t, err, storeUnavailableError{})
	})
}

func TestCoverage964_Get_Errors(t *testing.T) {
	t.Run("absent key is a typed not-found", func(t *testing.T) {
		store := newRecordingStore()
		_, err := newCompoundDAO(store).Get(context.Background(), 5)
		var notFound trustedca.DAONotFoundError
		require.ErrorAs(t, err, &notFound)
		assert.Equal(t, uint64(5), notFound.ID)
		assert.Equal(t, "compound", notFound.EntityType)
		assert.Equal(t, "tenant-a", store.lastGet.TenantID)
	})

	t.Run("store failure", func(t *testing.T) {
		store := newRecordingStore()
		store.getErr = storeUnavailableError{}
		_, err := newCompoundDAO(store).Get(context.Background(), 5)
		var opErr StorageOperationError
		require.ErrorAs(t, err, &opErr)
		assert.Equal(t, "get", opErr.Op)
		assert.Equal(t, "acme:compound/5", opErr.Key)
		assert.False(t, trustedca.IsDAONotFound(err))
	})

	t.Run("corrupt payload", func(t *testing.T) {
		store := newRecordingStore()
		store.putRaw("acme:compound/5", []byte("{not json"))
		_, err := newCompoundDAO(store).Get(context.Background(), 5)
		var desErr trustedca.DAODeserializationFailedError
		require.ErrorAs(t, err, &desErr)
		assert.Equal(t, "compound", desErr.EntityType)
	})
}

func TestCoverage964_Delete(t *testing.T) {
	ctx := context.Background()

	t.Run("removes the stored entity", func(t *testing.T) {
		store := newRecordingStore()
		d := newCompoundDAO(store)
		require.NoError(t, d.Save(ctx, &compoundEntity{ID: 2}))
		require.NoError(t, d.Delete(ctx, &compoundEntity{ID: 2}))
		assert.Equal(t, "tenant-a", store.lastDelete.TenantID)
		_, err := d.Get(ctx, 2)
		assert.True(t, trustedca.IsDAONotFound(err))
	})

	t.Run("absent entity is idempotent", func(t *testing.T) {
		store := newRecordingStore()
		require.NoError(t, newCompoundDAO(store).Delete(ctx, &compoundEntity{ID: 8}))
		assert.Equal(t, "acme:compound/8", store.lastDelete.Key)
	})

	t.Run("zero ID", func(t *testing.T) {
		store := newRecordingStore()
		err := newCompoundDAO(store).Delete(ctx, &compoundEntity{})
		var invalid trustedca.DAOInvalidEntityIDError
		require.ErrorAs(t, err, &invalid)
		assert.Nil(t, store.lastDelete)
	})

	t.Run("store failure", func(t *testing.T) {
		store := newRecordingStore()
		store.deleteErr = storeUnavailableError{}
		err := newCompoundDAO(store).Delete(ctx, &compoundEntity{ID: 8})
		var opErr StorageOperationError
		require.ErrorAs(t, err, &opErr)
		assert.Equal(t, "delete", opErr.Op)
		assert.ErrorIs(t, err, storeUnavailableError{})
	})
}

func TestCoverage964_SaveWithCondition(t *testing.T) {
	ctx := context.Background()

	t.Run("value condition mismatch leaves the entity unchanged", func(t *testing.T) {
		store := newRecordingStore()
		d := newCompoundDAO(store)
		require.NoError(t, d.Save(ctx, &compoundEntity{ID: 1, Status: "pending"}))

		cond := trustedca.DAOCondition{
			Target: trustedca.DAOConditionValue,
			Value:  &compoundEntity{ID: 1, Status: "valid"},
		}
		err := d.SaveWithCondition(ctx, &compoundEntity{ID: 1, Status: "revoked"}, cond)
		var condErr trustedca.DAOConditionFailedError
		require.ErrorAs(t, err, &condErr)

		got, getErr := d.Get(ctx, 1)
		require.NoError(t, getErr)
		assert.Equal(t, "pending", got.Status)
	})

	t.Run("value condition match writes", func(t *testing.T) {
		store := newRecordingStore()
		d := newCompoundDAO(store)
		require.NoError(t, d.Save(ctx, &compoundEntity{ID: 1, Status: "pending"}))

		cond := trustedca.DAOCondition{
			Target: trustedca.DAOConditionValue,
			Value:  &compoundEntity{ID: 1, Status: "pending"},
		}
		require.NoError(t, d.SaveWithCondition(ctx, &compoundEntity{ID: 1, Status: "valid"}, cond))

		got, err := d.Get(ctx, 1)
		require.NoError(t, err)
		assert.Equal(t, "valid", got.Status)
	})

	t.Run("store failure on read is returned", func(t *testing.T) {
		store := newRecordingStore()
		store.getErr = storeUnavailableError{}
		err := newCompoundDAO(store).SaveWithCondition(ctx, &compoundEntity{ID: 1}, trustedca.DAOCondition{})
		var opErr StorageOperationError
		require.ErrorAs(t, err, &opErr)
		assert.Equal(t, "get", opErr.Op)
		assert.Nil(t, store.lastPut)
	})
}

func TestCoverage964_QueryByCompoundIndex(t *testing.T) {
	store := newRecordingStore()
	d := newCompoundDAO(store)
	seedCompound(t, d)
	ctx := context.Background()

	tests := []struct {
		name    string
		index   string
		values  []interface{}
		wantIDs []uint64
	}{
		{"both fields match", "Status+Region", []interface{}{"valid", "eu"}, []uint64{1, 2}},
		{"second field narrows", "Status+Region", []interface{}{"valid", "us"}, []uint64{3}},
		{"no match", "Status+Region", []interface{}{"revoked", "us"}, nil},
		{"unknown field matches nothing", "Status+Missing", []interface{}{"valid", "eu"}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := d.QueryByCompoundIndex(ctx, tc.index, tc.values)
			require.NoError(t, err)
			if tc.wantIDs == nil {
				assert.Empty(t, got)
				return
			}
			assert.ElementsMatch(t, tc.wantIDs, entityIDs(got))
		})
	}

	t.Run("value count must equal field count", func(t *testing.T) {
		_, err := d.QueryByCompoundIndex(ctx, "Status+Region", []interface{}{"valid"})
		var msgErr *MessageError
		require.ErrorAs(t, err, &msgErr)
		assert.Contains(t, msgErr.Error(), "expects 2 fields, got 1 values")
	})
}

func TestCoverage964_ScanByCompoundIndex(t *testing.T) {
	store := newRecordingStore()
	d := newCompoundDAO(store)
	seedCompound(t, d)
	ctx := context.Background()

	tests := []struct {
		name    string
		index   string
		prefix  []interface{}
		start   interface{}
		end     interface{}
		wantIDs []uint64
	}{
		{"range on third field is half-open", "Status+Region+Serial", []interface{}{"valid", "eu"}, "a10", "b20", []uint64{1}},
		{"range covers both", "Status+Region+Serial", []interface{}{"valid", "eu"}, "a", "c", []uint64{1, 2}},
		{"range on second field", "Status+Serial", []interface{}{"valid"}, "a", "b", []uint64{1, 3}},
		{"prefix mismatch excludes", "Status+Serial", []interface{}{"expired"}, "a", "z", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := d.ScanByCompoundIndex(ctx, tc.index, tc.prefix, tc.start, tc.end)
			require.NoError(t, err)
			if tc.wantIDs == nil {
				assert.Empty(t, got)
				return
			}
			assert.ElementsMatch(t, tc.wantIDs, entityIDs(got))
		})
	}

	t.Run("prefix must leave a range field", func(t *testing.T) {
		_, err := d.ScanByCompoundIndex(ctx, "Status+Region", []interface{}{"valid", "eu"}, "a", "z")
		var msgErr *MessageError
		require.ErrorAs(t, err, &msgErr)
		assert.Contains(t, msgErr.Error(), "prefix values must be fewer than total fields")
	})
}

func TestCoverage964_LoadAll_SkipsForeignAndVanishedKeys(t *testing.T) {
	store := newRecordingStore()
	d := newCompoundDAO(store)
	ctx := context.Background()
	require.NoError(t, d.Save(ctx, &compoundEntity{ID: 1, Status: "valid"}))
	store.putRaw("acme:compound/not-a-number", []byte("{}"))
	store.putRaw("acme:compound/1/child", []byte("{}"))

	got, err := d.QueryByCompoundIndex(ctx, "Status", []interface{}{"valid"})
	require.NoError(t, err)
	assert.Equal(t, []uint64{1}, entityIDs(got))
	assert.Equal(t, "acme:compound/", store.lastList.Prefix)
	assert.Equal(t, "tenant-a", store.lastList.TenantID)
}

func TestCoverage964_LoadAll_PropagatesGetFailure(t *testing.T) {
	store := newRecordingStore()
	d := newCompoundDAO(store)
	ctx := context.Background()
	require.NoError(t, d.Save(ctx, &compoundEntity{ID: 1}))
	store.putRaw("acme:compound/2", []byte("{not json"))

	_, err := d.ScanByCompoundIndex(ctx, "Status+Serial", []interface{}{""}, "", "z")
	var desErr trustedca.DAODeserializationFailedError
	require.ErrorAs(t, err, &desErr)
}

// pagedStore answers a listing in key order, pageSize keys at a time, as the
// object store does.
type pagedStore struct {
	*recordingStore
	pageSize int
	// stuck makes every page name this cursor as the next one.
	stuck *string
	calls int
}

func (s *pagedStore) ListObjects(ctx context.Context, req *objectstorage.ListObjectsRequest) (*objectstorage.ListObjectsResponse, error) {
	s.calls++
	all, err := s.recordingStore.ListObjects(ctx, req)
	if err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(all.Objects))
	for _, obj := range all.Objects {
		if obj.Key > req.Cursor {
			keys = append(keys, obj.Key)
		}
	}
	slices.Sort(keys)
	resp := &objectstorage.ListObjectsResponse{}
	if len(keys) > s.pageSize {
		keys = keys[:s.pageSize]
		resp.HasMore = true
		resp.NextCursor = keys[len(keys)-1]
	}
	if s.stuck != nil {
		resp.HasMore = true
		resp.NextCursor = *s.stuck
	}
	for _, key := range keys {
		resp.Objects = append(resp.Objects, &objectstorage.ObjectSummary{Key: key})
	}
	return resp, nil
}

// TestGenericDAO_ListsEveryPage checks that a listing the object store splits
// into pages is read to its end, in the DAO's tenant and prefix.
func TestGenericDAO_ListsEveryPage(t *testing.T) {
	store := &pagedStore{recordingStore: newRecordingStore(), pageSize: 2}
	d := newCompoundDAO(store)
	ctx := context.Background()
	for id := uint64(1); id <= 5; id++ {
		require.NoError(t, d.Save(ctx, &compoundEntity{ID: id, Status: "valid"}))
	}

	page, err := d.Page(ctx, pq(1, 10))
	require.NoError(t, err)
	assert.Equal(t, 5, page.Total)
	assert.ElementsMatch(t, []uint64{1, 2, 3, 4, 5}, entityIDs(page.Entities))
	assert.Equal(t, 3, store.calls)
	assert.Equal(t, "acme:compound/", store.lastList.Prefix)
	assert.Equal(t, "tenant-a", store.lastList.TenantID)

	count, err := d.CountByIndex(ctx, "Status", "valid")
	require.NoError(t, err)
	assert.Equal(t, 5, count)
}

// TestGenericDAO_ListRefusesACursorThatDoesNotAdvance checks that a listing
// which cannot be read to its end is an error, not a short list or a loop.
func TestGenericDAO_ListRefusesACursorThatDoesNotAdvance(t *testing.T) {
	for name, cursor := range map[string]string{"repeated": "acme:compound/1", "missing": ""} {
		t.Run(name, func(t *testing.T) {
			store := &pagedStore{recordingStore: newRecordingStore(), pageSize: 2, stuck: &cursor}
			d := newCompoundDAO(store)
			require.NoError(t, d.Save(context.Background(), &compoundEntity{ID: 1}))

			_, err := d.Page(context.Background(), pq(1, 10))

			var listErr ListOperationError
			require.ErrorAs(t, err, &listErr)
			assert.Equal(t, "compound", listErr.EntityType)
		})
	}
}

func TestCoverage964_ListFailurePropagates(t *testing.T) {
	ctx := context.Background()
	query := trustedca.DAOPageQuery{PageSize: 10}

	ops := map[string]func(d *genericDAO[*compoundEntity]) error{
		"Count": func(d *genericDAO[*compoundEntity]) error {
			_, err := d.Count(ctx)
			return err
		},
		"Page": func(d *genericDAO[*compoundEntity]) error {
			_, err := d.Page(ctx, query)
			return err
		},
		"ForEachPage": func(d *genericDAO[*compoundEntity]) error {
			return d.ForEachPage(ctx, query, func(trustedca.DAOPageResult[*compoundEntity]) error { return nil })
		},
		"QueryOneByIndex": func(d *genericDAO[*compoundEntity]) error {
			_, err := d.QueryOneByIndex(ctx, "Status", "valid")
			return err
		},
		"ScanByIndex": func(d *genericDAO[*compoundEntity]) error {
			_, err := d.ScanByIndex(ctx, "Serial", "a", "z")
			return err
		},
		"PageByIndex": func(d *genericDAO[*compoundEntity]) error {
			_, err := d.PageByIndex(ctx, "Status", "valid", query)
			return err
		},
		"CountByIndex": func(d *genericDAO[*compoundEntity]) error {
			_, err := d.CountByIndex(ctx, "Status", "valid")
			return err
		},
		"QueryByCompoundIndex": func(d *genericDAO[*compoundEntity]) error {
			_, err := d.QueryByCompoundIndex(ctx, "Status", []interface{}{"valid"})
			return err
		},
		"ScanByCompoundIndex": func(d *genericDAO[*compoundEntity]) error {
			_, err := d.ScanByCompoundIndex(ctx, "Status+Serial", []interface{}{"valid"}, "a", "z")
			return err
		},
	}
	for name, op := range ops {
		t.Run(name, func(t *testing.T) {
			store := newRecordingStore()
			store.listErr = storeUnavailableError{}
			err := op(newCompoundDAO(store))
			var listErr ListOperationError
			require.ErrorAs(t, err, &listErr)
			assert.Equal(t, "compound", listErr.EntityType)
			assert.Equal(t, "acme:compound", listErr.Prefix)
			assert.ErrorIs(t, err, storeUnavailableError{})
		})
	}
}

func TestCoverage964_ForEachPage_CallbackErrorStopsIteration(t *testing.T) {
	store := newRecordingStore()
	d := newCompoundDAO(store)
	seedCompound(t, d)

	calls := 0
	callbackErr := storeUnavailableError{}
	err := d.ForEachPage(context.Background(), trustedca.DAOPageQuery{PageSize: 1},
		func(trustedca.DAOPageResult[*compoundEntity]) error {
			calls++
			return callbackErr
		})
	assert.ErrorIs(t, err, callbackErr)
	assert.Equal(t, 1, calls)
}

func TestCoverage964_IsNotFoundErr(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"typed DAO not-found", trustedca.DAONotFoundError{EntityType: "x", ID: 1}, true},
		{"store not-found message", objectNotFoundError{Key: "k"}, true},
		{"not exist message", &MessageError{Msg: "key does not exist"}, true},
		{"no such message", &MessageError{Msg: "no such object"}, true},
		{"other failure", storeUnavailableError{}, false},
		{"wrapped other failure", errors.Join(storeUnavailableError{}), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, isNotFoundErr(tc.err))
		})
	}
}
