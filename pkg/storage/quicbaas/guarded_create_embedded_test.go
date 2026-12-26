//go:build raft

// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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
	"testing"

	"github.com/jeremyhahn/go-quicbaas/pkg/service"
	"github.com/jeremyhahn/go-quicbaas/pkg/tenantctx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestClient_GuardedCreate_Embedded: on an embedded service, whose transport
// serves no ParameterStore, the app's client still creates a key once,
// releases it (an absent key included), and creates it again after release.
func TestClient_GuardedCreate_Embedded(t *testing.T) {
	setup := newTestClient(t)
	defer setup.cleanup()
	ctx := context.Background()
	c := setup.client
	const key = "/gtp/device/profiles/7109/ek-first-use"

	require.NoError(t, c.ReleaseGuarded(ctx, "/gtp/test/absent"), "releasing an absent key")

	for round := 0; round < 3; round++ {
		created, err := c.PutIfAbsent(ctx, key, []byte("a"))
		require.NoError(t, err)
		assert.True(t, created, "round %d: the first create claims", round)

		created, err = c.PutIfAbsent(ctx, key, []byte("b"))
		require.NoError(t, err)
		assert.False(t, created, "round %d: a second create is refused", round)

		require.NoError(t, c.ReleaseGuarded(ctx, key))
	}
}

// A guarded key is one claim per cluster: a caller bound to one tenant wins
// it, and a caller bound to another tenant is refused the same key, so the
// claim is not split per tenant keyspace.
func TestClient_GuardedCreate_EmbeddedOneClaimAcrossTenants(t *testing.T) {
	setup := newTestClient(t)
	defer setup.cleanup()
	c := setup.client
	const key = "/gtp/device/profiles/7111/ek-first-use"
	tenantA := tenantctx.WithTenant(context.Background(), "tenant-a")
	tenantB := tenantctx.WithTenant(context.Background(), "tenant-b")

	created, err := c.PutIfAbsent(tenantA, key, []byte("a"))
	require.NoError(t, err)
	assert.True(t, created, "the first create claims")

	created, err = c.PutIfAbsent(tenantB, key, []byte("b"))
	require.NoError(t, err)
	assert.False(t, created, "another tenant's create of the claimed key is refused")

	require.NoError(t, c.ReleaseGuarded(tenantB, key))
	created, err = c.PutIfAbsent(context.Background(), key, []byte("c"))
	require.NoError(t, err)
	assert.True(t, created, "a released claim can be taken again")
}

// A claim written before go-quicbaas v0.16.2 is held at the unprefixed key
// {entity type}:{id}, which is the system keyspace now: it is still a claim,
// so an EK first use cannot be won a second time after the upgrade.
func TestClient_GuardedCreate_EmbeddedClaimBeforeUpgradeHolds(t *testing.T) {
	setup := newTestClient(t)
	defer setup.cleanup()
	c := setup.client
	const key = "/gtp/device/profiles/7112/ek-first-use"
	ctx := context.Background()

	_, err := c.Service().Put(tenantctx.WithSystem(ctx), &service.PutRequest{
		EntityType: guardedEntityType,
		ID:         guardedEntityID(key),
		Data:       []byte("before"),
	})
	require.NoError(t, err)

	created, err := c.PutIfAbsent(tenantctx.WithTenant(ctx, "tenant-a"), key, []byte("after"))
	require.NoError(t, err)
	assert.False(t, created, "the claim from before the upgrade was won again")
}
