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

package daemon

import (
	"context"
	"errors"
	"fmt"
	"testing"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	baaserrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/service"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/proxy"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

// proxyFakeKV answers every Get with getErr (or getResp) and records puts
// and deletes.
type proxyFakeKV struct {
	quicbaassdk.KVClient
	getResp *service.GetResponse
	getErr  error
	puts    int
	deletes int
}

func (f *proxyFakeKV) Get(context.Context, *service.GetRequest) (*service.GetResponse, error) {
	return f.getResp, f.getErr
}

func (f *proxyFakeKV) Put(context.Context, *service.PutRequest) (*service.PutResponse, error) {
	f.puts++
	return &service.PutResponse{}, nil
}

func (f *proxyFakeKV) Delete(context.Context, *service.DeleteRequest) (*service.DeleteResponse, error) {
	f.deletes++
	return &service.DeleteResponse{}, nil
}

type proxyFakeSDK struct {
	quicbaassdk.Client
	kv *proxyFakeKV
}

func (f proxyFakeSDK) KV() quicbaassdk.KVClient { return f.kv }

func newRemoteProxyPersistence(t *testing.T, kv *proxyFakeKV) *QuicBaaSProxyPersistence {
	t.Helper()
	s, err := quicbaas.NewSDKStorage(proxyFakeSDK{kv: kv})
	require.NoError(t, err)
	require.NoError(t, s.Start(context.Background()))
	return NewQuicBaaSProxyPersistence(s, logging.DefaultLogger())
}

// The remote transport answers a missing key with a typed kv.Get not-found
// naming only the entity type: that is an empty slot, so the first save of
// a route or pool goes through.
func TestQuicBaaSProxyPersistence_RemoteEntityMissAllowsFirstSave(t *testing.T) {
	ctx := context.Background()

	kv := &proxyFakeKV{getErr: baaserrors.NewNotFound("kv.Get", entityTypeProxyRoute+" not found")}
	p := newRemoteProxyPersistence(t, kv)
	require.NoError(t, p.SaveRoute(ctx, proxy.RouteConfig{ID: "r1"}))
	assert.Equal(t, 1, kv.puts)

	kv = &proxyFakeKV{getErr: baaserrors.NewNotFound("kv.Get", entityTypeProxyPool+" not found")}
	p = newRemoteProxyPersistence(t, kv)
	require.NoError(t, p.SavePool(ctx, proxy.BackendPoolConfig{ID: "p1"}))
	assert.Equal(t, 1, kv.puts)
}

// A remote not-found that is not this entity's miss (a missing shard)
// leaves the owner unknown: the save is refused.
func TestQuicBaaSProxyPersistence_RemoteShardMissRefusesSave(t *testing.T) {
	kv := &proxyFakeKV{getErr: baaserrors.NewNotFound("kv.Get", "shard not found")}
	p := newRemoteProxyPersistence(t, kv)
	require.Error(t, p.SaveRoute(context.Background(), proxy.RouteConfig{ID: "r1"}))
	assert.Zero(t, kv.puts)
}

// A nil reply with no error carries no ownership answer: the save is
// refused. A reply with Found=false is the backend's answer that the slot
// is empty.
func TestQuicBaaSProxyPersistence_NilLookupReplyRefusesSave(t *testing.T) {
	ctx := context.Background()

	kv := &proxyFakeKV{}
	p := newRemoteProxyPersistence(t, kv)
	require.Error(t, p.SaveRoute(ctx, proxy.RouteConfig{ID: "r1"}))
	require.Error(t, p.SavePool(ctx, proxy.BackendPoolConfig{ID: "p1"}))
	assert.Zero(t, kv.puts)

	kv = &proxyFakeKV{getResp: &service.GetResponse{Found: false}}
	p = newRemoteProxyPersistence(t, kv)
	require.NoError(t, p.SaveRoute(ctx, proxy.RouteConfig{ID: "r1"}))
	assert.Equal(t, 1, kv.puts)
}

// wrappedStorage embeds the Storage interface, so it exposes Get but hides
// the wrapped storage's strict lookup.
type wrappedStorage struct {
	quicbaas.Storage
}

// A storage without a strict lookup cannot confirm an empty slot: the
// guarded save and delete are refused rather than trusting a Get that folds
// a missing shard into found=false.
func TestQuicBaaSProxyPersistence_NoStrictLookupRefusesMutation(t *testing.T) {
	ctx := context.Background()
	kv := &proxyFakeKV{getErr: baaserrors.NewNotFound("kv.Get", "shard not found")}
	s, err := quicbaas.NewSDKStorage(proxyFakeSDK{kv: kv})
	require.NoError(t, err)
	require.NoError(t, s.Start(ctx))
	p := NewQuicBaaSProxyPersistence(wrappedStorage{s}, logging.DefaultLogger())

	require.Error(t, p.SaveRoute(ctx, proxy.RouteConfig{ID: "r1"}))
	require.Error(t, p.DeleteRoute(ctx, "r1"))
	require.Error(t, p.SavePool(ctx, proxy.BackendPoolConfig{ID: "p1"}))
	require.Error(t, p.DeletePool(ctx, "p1"))
	assert.Zero(t, kv.puts)
	assert.Zero(t, kv.deletes)
}

// Only a typed not-found whose detail is exactly this entity's miss is an
// empty slot; text quoting a miss inside another error category, or a miss
// of a longer entity type, leaves the owner unknown.
func TestQuicBaaSProxyPersistence_EntityMissNeedsTypedExactDetail(t *testing.T) {
	ctx := context.Background()
	id := proxyEntityID("r1")
	miss := fmt.Sprintf("%s not found: %d", entityTypeProxyRoute, id)
	embeddedMiss := quicbaassdk.NewDatabaseError(quicbaassdk.ErrNotFound, "service.Get", miss)

	refused := map[string]error{
		"internal quoting a miss":   baaserrors.NewInternal("kv.Get", "replay failed: "+miss),
		"longer entity type":        quicbaassdk.NewDatabaseError(quicbaassdk.ErrNotFound, "service.Get", "My"+miss),
		"miss text inside detail":   quicbaassdk.NewDatabaseError(quicbaassdk.ErrNotFound, "service.Get", "index for "+miss),
		"untyped text":              errors.New(miss),
		"internal wrapping a miss":  &baaserrors.QBError{Code: baaserrors.CodeInternal, Op: "kv.Get", Message: "replay failed", Err: embeddedMiss},
		"embedded internal quoting": quicbaassdk.NewDatabaseError(quicbaassdk.ErrInternal, "service.Get", miss),
	}
	for name, err := range refused {
		t.Run(name, func(t *testing.T) {
			kv := &proxyFakeKV{getErr: err}
			p := newRemoteProxyPersistence(t, kv)
			require.Error(t, p.SaveRoute(ctx, proxy.RouteConfig{ID: "r1"}))
			assert.Zero(t, kv.puts)
		})
	}

	allowed := map[string]error{
		"embedded miss":         embeddedMiss,
		"remote miss":           baaserrors.NewNotFound("kv.Get", entityTypeProxyRoute+" not found"),
		"wrapped embedded miss": fmt.Errorf("transport: %w", embeddedMiss),
	}
	for name, err := range allowed {
		t.Run(name, func(t *testing.T) {
			kv := &proxyFakeKV{getErr: err}
			p := newRemoteProxyPersistence(t, kv)
			require.NoError(t, p.SaveRoute(ctx, proxy.RouteConfig{ID: "r1"}))
			assert.Equal(t, 1, kv.puts)
		})
	}
}

func TestIsProxyEntityMiss(t *testing.T) {
	assert.False(t, isProxyEntityMiss(nil, "ProxyRoute", 1))
	assert.True(t, isProxyEntityMiss(quicbaassdk.NewDatabaseError(quicbaassdk.ErrNotFound, "service.Get", "ProxyRoute not found: 1"), "ProxyRoute", 1))
	assert.False(t, isProxyEntityMiss(quicbaassdk.NewDatabaseError(quicbaassdk.ErrNotFound, "service.Get", "ProxyRoute not found: 12"), "ProxyRoute", 1))
	assert.False(t, isProxyEntityMiss(quicbaassdk.NewDatabaseError(quicbaassdk.ErrNotFound, "service.Get", "ProxyPool not found: 1"), "ProxyRoute", 1))
	assert.True(t, isProxyEntityMiss(baaserrors.NewNotFound("kv.Get", "ProxyRoute not found"), "ProxyRoute", 1))
	assert.False(t, isProxyEntityMiss(baaserrors.NewNotFound("kv.Get", "shard not found"), "ProxyRoute", 1))
}
