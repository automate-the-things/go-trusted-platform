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
	"testing"
	"time"

	baasapi "github.com/jeremyhahn/go-quicbaas/pkg/api"
	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	baaserrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/service"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/internal/storagelookup"
)

type lookupFakeKV struct {
	quicbaassdk.KVClient
	resp *service.GetResponse
	err  error
}

func (f lookupFakeKV) Get(context.Context, *service.GetRequest) (*service.GetResponse, error) {
	return f.resp, f.err
}

type lookupFakeSDK struct {
	quicbaassdk.Client
	kv lookupFakeKV
}

func (f lookupFakeSDK) KV() quicbaassdk.KVClient { return f.kv }

func newLookupClient(kv lookupFakeKV) *Client {
	c := &Client{config: &Config{RequestTimeout: time.Second}, sdk: lookupFakeSDK{kv: kv}}
	c.started.Store(true)
	return c
}

// Get folds every typed not-found error into found=false; lookupEntity
// reports found=false only when the server answered that this entity is
// absent, and returns every other not-found (a shard, a route) as an error.
func TestClient_LookupEntity_TellsEntityMissFromFailedLookup(t *testing.T) {
	ctx := context.Background()

	shardMiss := quicbaassdk.NewDatabaseError(quicbaassdk.ErrNotFound, "service.Get", "shard not found")
	c := newLookupClient(lookupFakeKV{err: shardMiss})
	_, found, err := c.Get(ctx, "ProxyRoute", 42, 0)
	require.NoError(t, err, "Get keeps folding typed not-found errors")
	assert.False(t, found)
	_, found, err = c.lookupEntity(ctx, "ProxyRoute", 42, 0)
	require.Error(t, err)
	assert.False(t, found)

	c = newLookupClient(lookupFakeKV{err: errors.New("route not found")})
	_, _, err = c.lookupEntity(ctx, "ProxyRoute", 42, 0)
	require.Error(t, err)

	// Another entity's miss is not this entity's miss.
	c = newLookupClient(lookupFakeKV{err: quicbaassdk.NewDatabaseError(quicbaassdk.ErrNotFound, "service.Get", "ProxyRoute not found: 4")})
	_, _, err = c.lookupEntity(ctx, "ProxyRoute", 42, 0)
	require.Error(t, err)

	entityMiss := quicbaassdk.NewDatabaseError(quicbaassdk.ErrNotFound, "service.Get", "ProxyRoute not found: 42")
	c = newLookupClient(lookupFakeKV{err: entityMiss})
	data, found, err := c.lookupEntity(ctx, "ProxyRoute", 42, 0)
	require.NoError(t, err)
	assert.False(t, found)
	assert.Nil(t, data)

	c = newLookupClient(lookupFakeKV{resp: &service.GetResponse{Found: false}})
	_, found, err = c.lookupEntity(ctx, "ProxyRoute", 42, 0)
	require.NoError(t, err)
	assert.False(t, found)

	c = newLookupClient(lookupFakeKV{resp: &service.GetResponse{Found: true, Data: []byte("x")}})
	data, found, err = c.lookupEntity(ctx, "ProxyRoute", 42, 0)
	require.NoError(t, err)
	assert.True(t, found)
	assert.Equal(t, []byte("x"), data)
}

func TestIsEntityMiss(t *testing.T) {
	assert.False(t, isEntityMiss(nil, "ProxyRoute", 1))
	assert.True(t, isEntityMiss(quicbaassdk.NewDatabaseError(quicbaassdk.ErrNotFound, "service.Get", "ProxyRoute not found: 1"), "ProxyRoute", 1))
	assert.False(t, isEntityMiss(errors.New("service.Get: ProxyRoute not found: 1"), "ProxyRoute", 1))
	assert.False(t, isEntityMiss(quicbaassdk.NewDatabaseError(quicbaassdk.ErrNotFound, "service.Get", "ProxyRoute not found: 12"), "ProxyRoute", 1))
	assert.False(t, isEntityMiss(errors.New("ProxyPool not found: 1"), "ProxyRoute", 1))
	assert.False(t, isEntityMiss(errors.New("shard not found"), "ProxyRoute", 1))
}

// The embedded transport carries the KV service's miss as an SDK NOT_FOUND
// wrapping the go-quicbaas error, whose cause is the typed api.NotFoundError
// naming the entity; classifyServiceError copies the cause's text into the
// SDK message.
func embeddedEntityMiss(code baaserrors.ErrorCode, entityType, id string) error {
	server := &quicbaassdk.DatabaseError{Code: quicbaassdk.ErrNotFound, Op: "service.Get",
		Err: &baasapi.NotFoundError{Resource: entityType, ID: id}}
	return baaserrors.Wrap(server, code, "service.Get", server.Err.Error())
}

func TestIsEntityMiss_TypedNotFound(t *testing.T) {
	assert.True(t, isEntityMiss(embeddedEntityMiss(baaserrors.CodeNotFound, "ProxyPool", "7"), "ProxyPool", 7))
	assert.True(t, isEntityMiss(&quicbaassdk.DatabaseError{Code: quicbaassdk.ErrNotFound, Op: "service.Get",
		Err: &baasapi.NotFoundError{Resource: "ProxyPool", ID: "7"}}, "ProxyPool", 7))
	assert.False(t, isEntityMiss(embeddedEntityMiss(baaserrors.CodeNotFound, "ProxyPool", "8"), "ProxyPool", 7),
		"another ID's miss")
	assert.False(t, isEntityMiss(embeddedEntityMiss(baaserrors.CodeNotFound, "ProxyRoute", "7"), "ProxyPool", 7),
		"another type's miss")
	assert.False(t, isEntityMiss(embeddedEntityMiss(baaserrors.CodeInternal, "ProxyPool", "7"), "ProxyPool", 7),
		"an internal error quoting a miss")
	assert.False(t, isEntityMiss(&quicbaassdk.DatabaseError{Code: quicbaassdk.ErrUnavailable, Op: "service.Get",
		Err: &baasapi.NotFoundError{Resource: "ProxyPool", ID: "7"}}, "ProxyPool", 7), "an unavailable error quoting a miss")
	assert.False(t, isEntityMiss(baaserrors.Wrap(quicbaassdk.NewDatabaseError(quicbaassdk.ErrNotFound, "service.Get", "shard not found"),
		baaserrors.CodeNotFound, "service.Get", "shard not found"), "ProxyPool", 7), "a missing shard")
}

// The embedded server answers a missing entity with a not-found that
// lookupEntity takes for a confirmed miss, also for an ID above the signed
// 64-bit range.
func TestClient_LookupEntity_EmbeddedMissIsNotFound(t *testing.T) {
	setup := newTestClient(t)
	defer setup.cleanup()
	ctx := context.Background()

	for _, id := range []uint64{7, 1<<63 + 7} {
		data, found, err := setup.client.lookupEntity(ctx, "ProxyPool", id, 0)
		require.NoError(t, err, "id %d", id)
		assert.False(t, found)
		assert.Nil(t, data)
	}
}

type createFakeKV struct {
	lookupFakeKV
	puts *int
}

func (f createFakeKV) Put(context.Context, *service.PutRequest) (*service.PutResponse, error) {
	*f.puts++
	return &service.PutResponse{}, nil
}

type createFakeSDK struct {
	quicbaassdk.Client
	kv createFakeKV
}

func (f createFakeSDK) KV() quicbaassdk.KVClient { return f.kv }

type lookupCreateEntity struct {
	ID   uint64 `json:"id"`
	Name string `json:"name"`
}

func (e *lookupCreateEntity) EntityID() uint64      { return e.ID }
func (e *lookupCreateEntity) SetEntityID(id uint64) { e.ID = id }

// A create checks the slot first: after the embedded transport's NOT_FOUND
// for the entity the slot is free and the create is written; any other
// lookup error is returned and nothing is written.
func TestGenericDAO_CreateAfterNotFoundLookup(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name    string
		err     error
		wantErr bool
	}{
		{"entity miss", embeddedEntityMiss(baaserrors.CodeNotFound, "ProxyPool", "7"), false},
		{"other entity miss", embeddedEntityMiss(baaserrors.CodeNotFound, "ProxyPool", "8"), true},
		{"unavailable", baaserrors.NewUnavailable("service.Get", "node down"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			puts := 0
			c := &Client{config: &Config{RequestTimeout: time.Second},
				sdk: createFakeSDK{kv: createFakeKV{lookupFakeKV: lookupFakeKV{err: tc.err}, puts: &puts}}}
			c.started.Store(true)
			dao := NewGenericDAO[*lookupCreateEntity](c, "ProxyPool",
				func() *lookupCreateEntity { return &lookupCreateEntity{} }, nil)

			_, found, err := storagelookup.Lookup[*lookupCreateEntity](ctx, dao, 7)
			if tc.wantErr {
				require.Error(t, err)
				assert.ErrorIs(t, err, tc.err)
				assert.Zero(t, puts)
				return
			}
			require.NoError(t, err)
			require.False(t, found)
			require.NoError(t, dao.Save(ctx, &lookupCreateEntity{ID: 7, Name: "pool-7"}))
			assert.Equal(t, 1, puts)
		})
	}
}
