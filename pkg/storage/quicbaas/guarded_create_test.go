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
	"errors"
	"testing"

	quicbaas "github.com/jeremyhahn/go-quicbaas/sdk/go"
	quicbaasErrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// paramStoreOnlySDK is an SDK client whose only service is the
// ParameterStore; every other accessor panics on the nil embedded client.
type paramStoreOnlySDK struct {
	quicbaas.Client
	ps quicbaas.ParameterStoreClient
}

func (p paramStoreOnlySDK) ParameterStore() quicbaas.ParameterStoreClient { return p.ps }

// startedClient is the *Client pkg/app hands the device datastore, started
// over a ParameterStore that refuses a non-overwriting write to an existing
// path, as the server does.
func startedClient(ps *fakeParamStore) *Client {
	c := &Client{config: &Config{}, sdk: paramStoreOnlySDK{ps: ps}}
	c.started.Store(true)
	return c
}

// TestClient_PutIfAbsent_OneCreator: the app's client creates a key once;
// a second create of it is refused and leaves the first value.
func TestClient_PutIfAbsent_OneCreator(t *testing.T) {
	ctx := context.Background()
	ps := newFakeParamStore()
	c := startedClient(ps)

	created, err := c.PutIfAbsent(ctx, "/gtp/test/claim", []byte("a"))
	require.NoError(t, err)
	assert.True(t, created)

	created, err = c.PutIfAbsent(ctx, "/gtp/test/claim", []byte("b"))
	require.NoError(t, err)
	assert.False(t, created)
	assert.Equal(t, []byte("a"), ps.data["/gtp/test/claim"])
}

// TestClient_ReleaseGuarded_ReopensKey: a released key can be created again,
// and releasing a key that is not there is not an error.
func TestClient_ReleaseGuarded_ReopensKey(t *testing.T) {
	ctx := context.Background()
	c := startedClient(newFakeParamStore())

	require.NoError(t, c.ReleaseGuarded(ctx, "/gtp/test/absent"))

	_, err := c.PutIfAbsent(ctx, "/gtp/test/claim", []byte("a"))
	require.NoError(t, err)
	require.NoError(t, c.ReleaseGuarded(ctx, "/gtp/test/claim"))
	created, err := c.PutIfAbsent(ctx, "/gtp/test/claim", []byte("b"))
	require.NoError(t, err)
	assert.True(t, created)
}

// TestClient_GuardedCreate_Failures: a store failure is reported, never read
// as a claim, and a client that is not started refuses.
func TestClient_GuardedCreate_Failures(t *testing.T) {
	ctx := context.Background()
	ps := newFakeParamStore()
	ps.putErr = errors.New("store down")
	ps.delErr = errors.New("store down")
	c := startedClient(ps)

	created, err := c.PutIfAbsent(ctx, "/gtp/test/claim", []byte("a"))
	var guarded *ErrGuardedCreate
	require.ErrorAs(t, err, &guarded)
	assert.False(t, created)
	require.ErrorAs(t, c.ReleaseGuarded(ctx, "/gtp/test/claim"), &guarded)

	stopped := &Client{config: &Config{}}
	_, err = stopped.PutIfAbsent(ctx, "/gtp/test/claim", []byte("a"))
	assert.ErrorAs(t, err, &ErrServerNotStarted{})
	assert.ErrorAs(t, stopped.ReleaseGuarded(ctx, "/gtp/test/claim"), &ErrServerNotStarted{})
}

// TestClient_GuardedCreate_UnconfirmedAnswer: an "exists" or "not found" that
// is not about the key is a store failure: neither a held claim nor a
// released one.
func TestClient_GuardedCreate_UnconfirmedAnswer(t *testing.T) {
	ctx := context.Background()
	const key = "/gtp/test/claim"

	for name, putErr := range map[string]error{
		"message": errors.New("route exists but has no leader"),
		"typed":   quicbaasErrors.NewAlreadyExists("parameterstore.SetParameter", "shard already exists"),
	} {
		t.Run("create "+name, func(t *testing.T) {
			ps := newFakeParamStore()
			ps.putErr = putErr
			created, err := startedClient(ps).PutIfAbsent(ctx, key, []byte("a"))
			var guarded *ErrGuardedCreate
			require.ErrorAs(t, err, &guarded)
			require.ErrorIs(t, err, putErr)
			assert.False(t, created)
		})
	}

	t.Run("create unconfirmed", func(t *testing.T) {
		ps := newFakeParamStore()
		ps.data[key] = []byte("a")
		ps.lstErr = errors.New("store down")
		created, err := startedClient(ps).PutIfAbsent(ctx, key, []byte("b"))
		require.ErrorIs(t, err, ps.lstErr)
		assert.False(t, created)
	})

	for name, delErr := range map[string]error{
		"message": errors.New("shard not found"),
		"typed":   quicbaasErrors.NewNotFound("parameterstore.DeleteParameter", "route not found"),
	} {
		t.Run("release "+name, func(t *testing.T) {
			ps := newFakeParamStore()
			ps.data[key] = []byte("a")
			ps.delErr = delErr
			c := startedClient(ps)
			require.ErrorIs(t, c.ReleaseGuarded(ctx, key), delErr, "the key is still there")

			ps.lstErr = errors.New("store down")
			require.ErrorIs(t, c.ReleaseGuarded(ctx, key), ps.lstErr, "absence is not confirmed")

			ps.lstErr = nil
			delete(ps.data, key)
			require.NoError(t, c.ReleaseGuarded(ctx, key), "the key is confirmed gone")
		})
	}
}

// TestMockStorage_ReleaseGuarded: the mock releases a guarded key.
func TestMockStorage_ReleaseGuarded(t *testing.T) {
	ctx := context.Background()
	m := NewMockStorage()
	_, err := m.PutIfAbsent(ctx, "k", []byte("a"))
	require.NoError(t, err)
	assert.True(t, m.HasGuarded("k"))
	require.NoError(t, m.ReleaseGuarded(ctx, "k"))
	assert.False(t, m.HasGuarded("k"))
}
