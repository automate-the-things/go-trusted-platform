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
	"fmt"
	"io"
	"math/big"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	quicbaasca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ca"
	xkmsstorage "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/storage"

	"github.com/jeremyhahn/go-trusted-platform/pkg/store/object"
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

// A root CA with no common name, or one with a slash, would share or reach
// into another CA's revocations: it is refused.
func TestCARevocationStore_RefusesAnUnusableRootCN(t *testing.T) {
	a := newStoresHarness(t)
	identities := a.CAConfig.Identity
	t.Cleanup(func() { a.CAConfig.Identity = identities })
	for _, cn := range []string{"", "  ", "root/../other"} {
		a.CAConfig.Identity = []quicbaasca.CAIdentity{{Subject: quicbaasca.CASubject{CommonName: cn}}}
		store, err := a.caRevocationStore()
		assert.Nil(t, store)
		assert.True(t, errors.As(err, new(errCARevocationCommonName)), "%q: got %v", cn, err)
	}
	a.CAConfig.Identity = nil
	_, err := a.caRevocationStore()
	assert.True(t, errors.As(err, new(errCARevocationCommonName)), "no identity: got %v", err)
}

// A certificate revoked before the upgrade, when each CA kept its
// revocations in its own object store, is still revoked after it, whichever
// CA revoked it; a second start changes nothing.
func TestMigratedCARevocationStore_CarriesOverEveryCA(t *testing.T) {
	a := newStoresHarness(t)
	ctx := context.Background()
	require.GreaterOrEqual(t, len(a.CAConfig.Identity), 2)
	stores := NewCAStoreFactory(a, a.PlatformDir, a.Storage, nil, nil)
	want := map[string]string{}
	for i := range a.CAConfig.Identity {
		objects, err := stores.CreateObjectStore(a.CAConfig.Identity[i].Subject.CommonName)
		require.NoError(t, err)
		legacy := objects.(xkmssdk.ObjectStorage)
		for _, key := range []string{fmt.Sprintf("revocations/%d.json", 40+i), fmt.Sprintf("crl/%02x", i)} {
			want[key] = "record of " + key
			require.NoError(t, legacy.Put(key, strings.NewReader(want[key])))
		}
		require.NoError(t, legacy.Put("x509/other", strings.NewReader("not a revocation")))
	}

	for range 2 {
		store, err := a.migratedCARevocationStore(ctx, stores)
		require.NoError(t, err)
		got := map[string]string{}
		require.NoError(t, store.Scan(ctx, "", func(k string, v []byte) error {
			got[k] = string(v)
			return nil
		}))
		assert.Equal(t, want, got)
	}
}

// A real CA built over a revocation recorded before the upgrade answers the
// certificate revoked.
func TestLoadCA_ServesRevocationsRecordedBeforeTheUpgrade(t *testing.T) {
	a := newCAHarness(t)
	stores := NewCAStoreFactory(a, a.PlatformDir, a.Storage, nil, nil)
	objects, err := stores.CreateObjectStore(a.CAConfig.Identity[a.CAConfig.SelectedCA].Subject.CommonName)
	require.NoError(t, err)
	serial := big.NewInt(424242)
	require.NoError(t, objects.(xkmssdk.ObjectStorage).Put("revocations/424242.json",
		strings.NewReader(`{"serial":424242,"reason":1,"revoked_at":"2026-01-02T03:04:05Z"}`)))

	revoked, err := a.CA.IsRevoked(serial)
	require.NoError(t, err)
	require.False(t, revoked, "the record is not in the new store yet")

	so, user, err := a.ParsePINs([]byte(harnessSOPIN), []byte("123456"))
	require.NoError(t, err)
	require.NoError(t, a.LoadCA(context.Background(), so, user))
	revoked, err = a.CurrentCA().IsRevoked(serial)
	require.NoError(t, err)
	assert.True(t, revoked)
}

// brokenRevocations is a CA object store that fails to list or to read.
type brokenRevocations struct {
	keys    []string
	listErr error
}

var errLegacyRead = errors.New("read failed")

func (b brokenRevocations) ListKeys(_ context.Context, prefix string) ([]string, error) {
	if prefix != "revocations/" {
		return nil, nil
	}
	return b.keys, b.listErr
}

func (b brokenRevocations) GetWithContext(context.Context, string) (io.ReadCloser, error) {
	return nil, errLegacyRead
}

// revocationSinkErr is a revocation store whose reads or writes fail.
type revocationSinkErr struct {
	xkmsstorage.Backend
	listErr, putErr error
}

func (s revocationSinkErr) List(context.Context, string) ([]string, error) { return nil, s.listErr }

func (s revocationSinkErr) PutIfAbsent(context.Context, string, []byte) (bool, error) {
	return false, s.putErr
}

// A record that cannot be listed, read or written fails the migration: the
// CA never serves with a revocation missing.
func TestMigrateCARevocations_FailsClosed(t *testing.T) {
	ctx := context.Background()
	boom := errors.New("boom")
	readable := object.NewObjStoreAdapter(object.NewMemoryClient())
	require.NoError(t, readable.Put("revocations/1.json", strings.NewReader("{}")))
	source := readable.(legacyRevocations)
	one := []string{"revocations/1.json"}

	for name, tc := range map[string]struct {
		from legacyRevocations
		to   xkmsstorage.Backend
		want error
	}{
		"list of the object store": {brokenRevocations{listErr: boom}, xkmssdk.NewStorageMemory(), boom},
		"read of a record":         {brokenRevocations{keys: one}, xkmssdk.NewStorageMemory(), errLegacyRead},
		"list of the new store":    {source, revocationSinkErr{listErr: boom}, boom},
		"write of a record":        {source, revocationSinkErr{putErr: boom}, boom},
	} {
		_, err := migrateCARevocations(ctx, tc.from, tc.to)
		assert.ErrorIs(t, err, tc.want, name)
	}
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
