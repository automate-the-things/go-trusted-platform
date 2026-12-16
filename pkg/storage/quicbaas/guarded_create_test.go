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
