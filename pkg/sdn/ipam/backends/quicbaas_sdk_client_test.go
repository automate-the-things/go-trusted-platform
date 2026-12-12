package backends

import (
	"bytes"
	"context"
	"errors"
	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	baaserrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/service"
	"github.com/stretchr/testify/require"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
)

var errSDKKV = errors.New("sdk kv: injected failure")

// recordingKV is an SDK KV client that records the last request of each
// kind and answers with the configured responses.
type recordingKV struct {
	quicbaassdk.KVClient
	err      error
	getResp  *service.GetResponse
	listResp *service.ListResponse

	put    *service.PutRequest
	get    *service.GetRequest
	delete *service.DeleteRequest
	list   *service.ListRequest
}

func (k *recordingKV) Put(_ context.Context, req *service.PutRequest) (*service.PutResponse, error) {
	k.put = req
	if k.err != nil {
		return nil, k.err
	}
	return &service.PutResponse{}, nil
}

func (k *recordingKV) Get(_ context.Context, req *service.GetRequest) (*service.GetResponse, error) {
	k.get = req
	return k.getResp, k.err
}

func (k *recordingKV) Delete(_ context.Context, req *service.DeleteRequest) (*service.DeleteResponse, error) {
	k.delete = req
	if k.err != nil {
		return nil, k.err
	}
	return &service.DeleteResponse{}, nil
}

func (k *recordingKV) List(_ context.Context, req *service.ListRequest) (*service.ListResponse, error) {
	k.list = req
	if k.err != nil {
		return nil, k.err
	}
	return k.listResp, nil
}

// sdkFake is an SDK client that serves only KV() and DataStore().
type sdkFake struct {
	quicbaassdk.Client
	kv       quicbaassdk.KVClient
	store    quicbaassdk.QRDBKVStore
	storeErr error
}

func (c *sdkFake) KV() quicbaassdk.KVClient { return c.kv }

func (c *sdkFake) DataStore() (quicbaassdk.QRDBKVStore, error) { return c.store, c.storeErr }

func TestSDKLegacyClient_IsStarted(t *testing.T) {
	require.False(t, (&sdkLegacyClient{}).IsStarted())
	require.True(t, (&sdkLegacyClient{sdk: &sdkFake{}}).IsStarted())
}

func TestSDKLegacyClient_Put(t *testing.T) {
	kv := &recordingKV{}
	c := &sdkLegacyClient{sdk: &sdkFake{kv: kv}}
	data := []byte(`{"id":"pool-a"}`)
	require.NoError(t, c.Put(context.Background(), "ipam/pool", 9, data))
	require.NotNil(t, kv.put)
	require.Equal(t, "ipam/pool", kv.put.EntityType)
	require.Equal(t, uint64(9), kv.put.ID)
	require.Equal(t, data, kv.put.Data)

	failing := &sdkLegacyClient{sdk: &sdkFake{kv: &recordingKV{err: errSDKKV}}}
	require.ErrorIs(t, failing.Put(context.Background(), "ipam/pool", 9, data), errSDKKV)
}

// A KV Get answers a miss with a typed not-found error, never Found=false;
// the backend reads found=false as absent, so the miss is translated.
func TestSDKLegacyClient_GetMissIsNotFound(t *testing.T) {
	misses := map[string]error{
		"embedded transport": quicbaassdk.NewDatabaseError(quicbaassdk.ErrNotFound, "service.Get", "ipam/pool not found: 7"),
		"remote transport":   baaserrors.NewNotFound("kv.Get", "ipam/pool not found"),
	}
	for name, miss := range misses {
		t.Run(name, func(t *testing.T) {
			c := &sdkLegacyClient{sdk: &sdkFake{kv: &recordingKV{err: miss}}}
			data, found, err := c.Get(context.Background(), "ipam/pool", 7)
			require.NoError(t, err)
			require.False(t, found)
			require.Nil(t, data)
		})
	}
}

func TestSDKLegacyClient_GetStorageErrorPropagates(t *testing.T) {
	storageErr := quicbaassdk.NewDatabaseError(quicbaassdk.ErrUnavailable, "service.Get", "no leader")
	c := &sdkLegacyClient{sdk: &sdkFake{kv: &recordingKV{err: storageErr}}}
	_, found, err := c.Get(context.Background(), "ipam/pool", 7)
	require.ErrorIs(t, err, storageErr)
	require.False(t, found)
}

func TestSDKLegacyClient_GetFound(t *testing.T) {
	want := []byte(`{"id":"pool-a"}`)
	kv := &recordingKV{getResp: &service.GetResponse{Found: true, Data: want}}
	c := &sdkLegacyClient{sdk: &sdkFake{kv: kv}}
	data, found, err := c.Get(context.Background(), "ipam/pool", 7)
	require.NoError(t, err)
	require.True(t, found)
	require.True(t, bytes.Equal(data, want))
	require.Equal(t, "ipam/pool", kv.get.EntityType)
	require.Equal(t, uint64(7), kv.get.ID)

	empty := &sdkLegacyClient{sdk: &sdkFake{kv: &recordingKV{getResp: &service.GetResponse{}}}}
	_, found, err = empty.Get(context.Background(), "ipam/pool", 7)
	require.NoError(t, err)
	require.False(t, found)
}

func TestSDKLegacyClient_Delete(t *testing.T) {
	kv := &recordingKV{}
	c := &sdkLegacyClient{sdk: &sdkFake{kv: kv}}
	require.NoError(t, c.Delete(context.Background(), "ipam/lease", 4))
	require.NotNil(t, kv.delete)
	require.Equal(t, "ipam/lease", kv.delete.EntityType)
	require.Equal(t, uint64(4), kv.delete.ID)

	failing := &sdkLegacyClient{sdk: &sdkFake{kv: &recordingKV{err: errSDKKV}}}
	require.ErrorIs(t, failing.Delete(context.Background(), "ipam/lease", 4), errSDKKV)
}

func TestSDKLegacyClient_List(t *testing.T) {
	entities := []*service.Entity{{ID: 1}, {ID: 2}}
	kv := &recordingKV{listResp: &service.ListResponse{Entities: entities, NextPageToken: "next"}}
	c := &sdkLegacyClient{sdk: &sdkFake{kv: kv}}
	got, token, err := c.List(context.Background(), "ipam/pool", 50, "first")
	require.NoError(t, err)
	require.Equal(t, entities, got)
	require.Equal(t, "next", token)
	require.Equal(t, "ipam/pool", kv.list.EntityType)
	require.Equal(t, uint64(50), kv.list.PageSize)
	require.Equal(t, "first", kv.list.PageToken)

	failing := &sdkLegacyClient{sdk: &sdkFake{kv: &recordingKV{err: errSDKKV}}}
	got, token, err = failing.List(context.Background(), "ipam/pool", 50, "")
	require.ErrorIs(t, err, errSDKKV)
	require.Nil(t, got)
	require.Empty(t, token)
}

// Query has no SDK route; the entity store answers every index lookup.
func TestSDKLegacyClient_QueryEmpty(t *testing.T) {
	c := &sdkLegacyClient{sdk: &sdkFake{kv: &recordingKV{err: errSDKKV}}}
	got, err := c.Query(context.Background(), "ipam/lease", "mac", []byte("aa:bb"))
	require.NoError(t, err)
	require.Nil(t, got)
}

// The SDK constructor keeps pools and allocations in the SDK data store.
func TestNewQuicBaaSSDKBackend_UsesDataStore(t *testing.T) {
	ctx := context.Background()
	store := newMemKVStore()
	backend, err := NewQuicBaaSSDKBackend(&sdkFake{kv: &recordingKV{}, store: store}, nil)
	require.NoError(t, err)
	require.NoError(t, backend.CreatePool(ctx, entityTestPool("pool-s", "sdk", "10.56.0.0/24")))

	keys, err := store.List(ctx, "")
	require.NoError(t, err)
	stored := false
	for _, k := range keys {
		stored = stored || strings.Contains(k, entityTypePoolEntity)
	}
	require.True(t, stored, "the pool must be stored in the SDK data store")
	got, err := backend.GetPoolByName(ctx, "sdk")
	require.NoError(t, err)
	require.Equal(t, "pool-s", got.ID)
}

func TestNewQuicBaaSSDKBackend_Refusals(t *testing.T) {
	_, err := NewQuicBaaSSDKBackend(nil, nil)
	require.ErrorIs(t, err, ipam.ErrBackendUnavailable)

	_, err = NewQuicBaaSSDKBackend(&sdkFake{storeErr: errSDKKV}, nil)
	require.ErrorIs(t, err, errSDKKV)
}

// nonAtomicStore hides CompareAndDelete: embedding the interface promotes
// only the QRDBKVStore methods, not the extra ones of the wrapped store.
type nonAtomicStore struct{ quicbaassdk.QRDBKVStore }

func TestNewQuicBaaSSDKBackend_RefusesNonAtomicStore(t *testing.T) {
	backend, err := NewQuicBaaSSDKBackend(&sdkFake{kv: &recordingKV{}, store: nonAtomicStore{newMemKVStore()}}, nil)
	require.Nil(t, backend)
	require.ErrorIs(t, err, ErrStoreNotAtomic)
	require.ErrorIs(t, err, ipam.ErrBackendUnavailable)

	direct, err := NewQuicBaaSBackend(NewMockQuicBaaSClient(), &QuicBaaSBackendConfig{Store: nonAtomicStore{newMemKVStore()}})
	require.Nil(t, direct)
	require.ErrorIs(t, err, ErrStoreNotAtomic)
	require.ErrorIs(t, err, ipam.ErrBackendUnavailable)
}
