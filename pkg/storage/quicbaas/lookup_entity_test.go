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

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	baaserrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/service"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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

// Get folds every not-found-shaped error into found=false; lookupEntity
// reports found=false only when the server answered that this entity is
// absent, and returns every other not-found (a shard, a route) as an error.
func TestClient_LookupEntity_TellsEntityMissFromFailedLookup(t *testing.T) {
	ctx := context.Background()

	shardMiss := quicbaassdk.NewDatabaseError(quicbaassdk.ErrNotFound, "service.Get", "shard not found")
	c := newLookupClient(lookupFakeKV{err: shardMiss})
	_, found, err := c.Get(ctx, "ProxyRoute", 42, 0)
	require.NoError(t, err, "Get keeps folding not-found errors")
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
	// go-quicbaas v0.16.2 embedded transport: a QBError naming type and ID.
	assert.True(t, isEntityMiss(baaserrors.NewNotFound("service.Get", "ProxyRoute not found: 1"), "ProxyRoute", 1))
	assert.False(t, isEntityMiss(baaserrors.NewNotFound("service.Get", "ProxyRoute not found: 12"), "ProxyRoute", 1))
	assert.False(t, isEntityMiss(baaserrors.NewNotFound("service.Get", "ProxyPool not found: 1"), "ProxyRoute", 1))
	assert.False(t, isEntityMiss(baaserrors.NewInternal("service.Get", "ProxyRoute not found: 1"), "ProxyRoute", 1))
	assert.False(t, isEntityMiss(quicbaassdk.NewDatabaseError(quicbaassdk.ErrNotFound, "service.Get", "ProxyRoute not found: 12"), "ProxyRoute", 1))
	assert.False(t, isEntityMiss(errors.New("ProxyPool not found: 1"), "ProxyRoute", 1))
	assert.False(t, isEntityMiss(errors.New("shard not found"), "ProxyRoute", 1))
}
