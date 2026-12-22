// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL v3) - see LICENSE file
// 2. Commercial License - contact licensing@automatethethings.com
//
// See the LICENSE file for full license terms.

package app

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
)

// go-xkms requires a durable revocation store and has no in-memory fallback
// (#2735): without a QuicBaaS SDK client platformd refuses the CA.
func TestCARevocationStore_RefusesWithoutQuicBaaS(t *testing.T) {
	app := &App{CAConfig: defaultCAConfig()}

	store, err := app.caRevocationStore()

	assert.Nil(t, store)
	assert.True(t, errors.As(err, new(errCARevocationStoreUnavailable)), "got %v", err)
}

// The revocation store is the replicated ParameterStore, namespaced under the
// root CA CN. ParameterStore paths must be absolute, so a put through the
// store reaches the embedded service and reads back.
func TestCARevocationStore_PersistsInTheParameterStore(t *testing.T) {
	a := newStoresHarness(t)
	ctx := context.Background()

	store, err := a.caRevocationStore()
	require.NoError(t, err)

	require.NoError(t, store.Put(ctx, "revocations/42.json", []byte(`{"serial":42}`)))
	got, err := store.Get(ctx, "revocations/42.json")
	require.NoError(t, err)
	assert.Equal(t, []byte(`{"serial":42}`), got)

	keys, err := store.List(ctx, "revocations/")
	require.NoError(t, err)
	assert.Equal(t, []string{"revocations/42.json"}, keys, "List answers keys without the CA namespace")
}

// Two CAs sharing one store never read each other's keys, and List and Scan
// answer the CA's keys without its namespace.
func TestPrefixedBackend_NamespacesEveryKey(t *testing.T) {
	ctx := context.Background()
	inner := xkmssdk.NewStorageMemory()
	a := &prefixedBackend{inner: inner, prefix: "/ca/a/revocations/"}
	b := &prefixedBackend{inner: inner, prefix: "/ca/b/revocations/"}

	require.NoError(t, a.Put(ctx, "crl/1", []byte("a1")))
	stored, err := a.PutIfAbsent(ctx, "crl/2", []byte("a2"))
	require.NoError(t, err)
	assert.True(t, stored)
	stored, err = a.PutIfAbsent(ctx, "crl/2", []byte("again"))
	require.NoError(t, err)
	assert.False(t, stored)

	raw, err := inner.Get(ctx, "/ca/a/revocations/crl/1")
	require.NoError(t, err)
	assert.Equal(t, []byte("a1"), raw)

	exists, err := b.Exists(ctx, "crl/1")
	require.NoError(t, err)
	assert.False(t, exists, "CA b sees CA a's key")

	keys, err := a.List(ctx, "crl/")
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"crl/1", "crl/2"}, keys)

	scanned := map[string]string{}
	require.NoError(t, a.Scan(ctx, "crl/", func(k string, v []byte) error {
		scanned[k] = string(v)
		return nil
	}))
	assert.Equal(t, map[string]string{"crl/1": "a1", "crl/2": "a2"}, scanned)

	require.NoError(t, a.Delete(ctx, "crl/1"))
	exists, err = a.Exists(ctx, "crl/1")
	require.NoError(t, err)
	assert.False(t, exists)
	require.NoError(t, a.Close())
}

// The operator's tcg-config reaches the CA: go-xkms refuses every EK
// certificate when no TPM-manufacturer anchor is configured (#2735).
func TestCAParams_ForwardsTheTCGConfig(t *testing.T) {
	cfg := defaultCAConfig()
	require.NoError(t, yaml.Unmarshal([]byte("trust-anchors:\n  external_root_paths: [/etc/ek/roots.pem]\n"), &cfg.TCGConfig))
	app := &App{CAConfig: cfg}

	params := app.caParams(NewCAStoreFactory(app, t.TempDir(), nil, nil, nil))

	require.NotNil(t, params.Config)
	assert.Same(t, cfg.TCGConfig, params.Config.TCGConfig)
}
