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
	"strconv"
	"testing"

	"github.com/jeremyhahn/go-quicbaas/pkg/service"
	sdkparamstore "github.com/jeremyhahn/go-quicbaas/sdk/go/client/parameterstore"
	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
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

// remoteParamStore is what a remote client of the embedded service sees: the
// service's ParameterStore.
type remoteParamStore struct {
	sdkparamstore.Client
	ps embeddedParamStore
}

func (r remoteParamStore) SetParameter(ctx context.Context, req *sdkparamstore.SetParameterRequest) (*sdkparamstore.SetParameterResponse, error) {
	return r.ps.SetParameter(ctx, req)
}

func (r remoteParamStore) DeleteParameter(ctx context.Context, req *sdkparamstore.DeleteParameterRequest) (*sdkparamstore.DeleteParameterResponse, error) {
	return r.ps.DeleteParameter(ctx, req)
}

func (r remoteParamStore) ListParameters(ctx context.Context, req *sdkparamstore.ListParametersRequest) (*sdkparamstore.ListParametersResponse, error) {
	return r.ps.ListParameters(ctx, req)
}

// TestClient_GuardedCreate_EmbeddedAndRemote: a daemon that embeds the
// service and one connected to it remotely claim one key, not one each.
func TestClient_GuardedCreate_EmbeddedAndRemote(t *testing.T) {
	setup := newTestClient(t)
	defer setup.cleanup()
	ctx := context.Background()
	remote := &Client{config: &Config{}, sdk: paramStoreOnlySDK{ps: remoteParamStore{
		ps: embeddedParamStore{ps: setup.client.Service().ParameterStoreService()},
	}}}
	remote.started.Store(true)
	const key = "/gtp/dns/zones/42/name-claim"

	for name, pair := range map[string][2]*Client{
		"embedded first": {setup.client, remote},
		"remote first":   {remote, setup.client},
	} {
		t.Run(name, func(t *testing.T) {
			first, second := pair[0], pair[1]
			created, err := first.PutIfAbsent(ctx, key, []byte("a"))
			require.NoError(t, err)
			require.True(t, created)

			created, err = second.PutIfAbsent(ctx, key, []byte("b"))
			require.NoError(t, err)
			assert.False(t, created, "the key is held in the other mode")

			require.NoError(t, first.ReleaseGuarded(ctx, key))
			created, err = second.PutIfAbsent(ctx, key, []byte("b"))
			require.NoError(t, err)
			assert.True(t, created)
			require.NoError(t, second.ReleaseGuarded(ctx, key))
		})
	}
}

// TestClient_GuardedCreate_LegacyKeyStaysHeld: a key an earlier version
// claimed in the KV store of its embedded service is still held, until it is
// released.
func TestClient_GuardedCreate_LegacyKeyStaysHeld(t *testing.T) {
	setup := newTestClient(t)
	defer setup.cleanup()
	ctx := context.Background()
	c := setup.client
	const key = "/gtp/device/profiles/7110/ek-first-use"
	_, err := c.Service().Transaction(ctx, &service.TransactionRequest{
		Success: []*service.TransactionOp{{
			OpType:     service.TransactionOpTypePut,
			EntityType: legacyGuardedEntityType,
			ID:         legacyGuardedEntityID(key),
			Data:       []byte("a"),
		}},
	})
	require.NoError(t, err)

	created, err := c.PutIfAbsent(ctx, key, []byte("b"))
	require.NoError(t, err)
	assert.False(t, created)

	require.NoError(t, c.ReleaseGuarded(ctx, key))
	created, err = c.PutIfAbsent(ctx, key, []byte("b"))
	require.NoError(t, err)
	assert.True(t, created)
}

// TestZoneDAO_ForEach_Embedded: on the real service, which ignores the page
// token, the scan ends and calls back with each zone, for a table of exactly
// one page and for a longer one.
func TestZoneDAO_ForEach_Embedded(t *testing.T) {
	setup := newTestClient(t)
	defer setup.cleanup()
	ctx := context.Background()
	zoneDAO := NewZoneDAO(setup.client, logging.DefaultLogger())

	stored := uint64(0)
	for _, zones := range []uint64{forEachPageSize, forEachPageSize + 1} {
		for ; stored < zones; stored++ {
			id := stored + 1
			require.NoError(t, setup.client.Put(ctx, entityTypeZone, id, []byte(`{"id":`+strconv.FormatUint(id, 10)+`}`), 0))
		}

		seen := make(map[uint64]int)
		require.NoError(t, zoneDAO.ForEach(ctx, func(zone *entities.Zone) error {
			seen[zone.ID]++
			return nil
		}))
		require.Len(t, seen, int(zones))
		for id, n := range seen {
			require.Equal(t, 1, n, "zone %d", id)
		}
	}
}
