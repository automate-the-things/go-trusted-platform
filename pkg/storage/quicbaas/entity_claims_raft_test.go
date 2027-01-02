//go:build raft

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
	"fmt"
	"sync"
	"testing"

	"github.com/jeremyhahn/go-quicbaas/pkg/tenantctx"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/service"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestEntityClaims_SameEntitiesAsTheSDK creates and removes entities through
// the embedded node and reads, writes and deletes them through the SDK's KV
// client, which must see one set of entities.
func TestEntityClaims_SameEntitiesAsTheSDK(t *testing.T) {
	setup := newTestClient(t)
	defer setup.cleanup()
	sdk, err := NewSDKClientWithEmbeddedServer(TestConfig(t), setup.server)
	require.NoError(t, err)
	defer func() { assert.NoError(t, sdk.Close()) }()
	ctx := tenantctx.WithSystem(context.Background())
	kv := sdk.KV()
	claims := NewEntityClaims(setup.server)

	const entityType, tenantA, system = "claim_test", "tenant-a", tenantctx.SystemTenantID
	list := func(tenantID string) map[uint64]string {
		resp, err := kv.List(tenantctx.WithTenant(ctx, tenantID), &service.ListRequest{
			EntityType: entityType, Consistency: service.ConsistencyLevelLinearizable, PageSize: 100})
		require.NoError(t, err)
		got := map[uint64]string{}
		for _, e := range resp.Entities {
			got[e.ID] = string(e.Data)
		}
		return got
	}

	created, err := claims.Create(tenantctx.WithTenant(ctx, tenantA), entityType, 7, []byte("first"))
	require.NoError(t, err)
	assert.True(t, created)
	created, err = claims.Create(ctx, entityType, 7, []byte("second"))
	require.NoError(t, err)
	assert.False(t, created, "a taken entity is refused")
	assert.Equal(t, map[uint64]string{7: "first"}, list(system))
	assert.Empty(t, list(tenantA), "the tenant of the request does not hold it")

	// An entity the SDK wrote is honoured and can be removed.
	_, err = kv.Put(ctx, &service.PutRequest{
		EntityType: entityType, ID: 8, Data: []byte("sdk"), Consistency: service.ConsistencyLevelLinearizable})
	require.NoError(t, err)
	created, err = claims.Create(ctx, entityType, 8, []byte("other"))
	require.NoError(t, err)
	assert.False(t, created, "an entity the SDK wrote is taken")
	deleted, err := claims.CompareAndDelete(ctx, entityType, 8, []byte("other"))
	require.NoError(t, err)
	assert.False(t, deleted, "another value stays")
	deleted, err = claims.CompareAndDelete(ctx, entityType, 8, []byte("sdk"))
	require.NoError(t, err)
	assert.True(t, deleted)
	assert.Equal(t, map[uint64]string{7: "first"}, list(system))

	// Of many creates of one entity at one time, one is accepted.
	const writers = 8
	var wg sync.WaitGroup
	accepted := make([]bool, writers)
	errs := make([]error, writers)
	for i := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			accepted[i], errs[i] = claims.Create(ctx, entityType, 9, fmt.Appendf(nil, "writer-%d", i))
		}()
	}
	wg.Wait()
	winners := 0
	for i := range writers {
		require.NoError(t, errs[i])
		if accepted[i] {
			winners++
			assert.Equal(t, fmt.Sprintf("writer-%d", i), list(system)[9])
		}
	}
	assert.Equal(t, 1, winners)
}
