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

package store

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var testNow = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

func newTestService(t testing.TB) (*Service, *quicbaas.MockStorage) {
	t.Helper()
	storage := quicbaas.NewMockStorage()
	require.NoError(t, storage.Start(context.Background()))
	svc, err := NewService(storage, logging.DefaultLogger())
	require.NoError(t, err)
	svc.now = func() time.Time { return testNow }
	return svc, storage
}

// save writes a record as Set would, without compiling it.
func save(t testing.TB, svc *Service, name, rego string) {
	t.Helper()
	require.NoError(t, svc.modules.Save(context.Background(), &Module{
		ID: recordID(entityTypeModule, name), Name: name, Rego: rego, UpdatedAt: testNow,
	}))
}

func TestNewService_NilStorage_Refused(t *testing.T) {
	_, err := NewService(nil, nil)
	var missing *ErrMissingDependency
	require.ErrorAs(t, err, &missing)
}

// TestService_Set_RefusesInvalidName: Set refuses a name the OPA engine's
// LoadPolicy refuses, before any compile, and saves nothing.
func TestService_Set_RefusesInvalidName(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()
	rego := []byte("package custom\nimport rego.v1\ndefault allow := true\n")

	for _, name := range []string{"", "1bad", "has space", "dot.name", "a/b", strings.Repeat("a", 257)} {
		_, err := svc.Set(ctx, name, rego)
		var invalid *ErrInvalidModule
		require.ErrorAs(t, err, &invalid, "name %q", name)
		assert.Equal(t, name, invalid.Name)
	}

	stored, err := svc.List(ctx)
	require.NoError(t, err)
	assert.Empty(t, stored)
}

// TestService_Set_RefusesEmptyOrOversized: an empty or oversized module is
// refused before the engine is asked.
func TestService_Set_RefusesEmptyOrOversized(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()

	for _, rego := range [][]byte{nil, []byte(" \n\t"), []byte(strings.Repeat("#", maxModuleBytes+1))} {
		_, err := svc.Set(ctx, "custom", rego)
		var invalid *ErrInvalidModule
		require.ErrorAs(t, err, &invalid)
	}
}

// TestService_GetDelete_NotFound: an absent name is ErrModuleNotFound.
func TestService_GetDelete_NotFound(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()

	var notFound *ErrModuleNotFound
	_, err := svc.Get(ctx, "custom")
	require.ErrorAs(t, err, &notFound)
	require.ErrorAs(t, svc.Delete(ctx, "custom"), &notFound)
}

// TestService_List_OrderedByName: List and Modules return every record.
func TestService_List_OrderedByName(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()
	save(t, svc, "zeta", "package zeta")
	save(t, svc, "alpha", "package alpha")

	stored, err := svc.List(ctx)
	require.NoError(t, err)
	require.Len(t, stored, 2)
	assert.Equal(t, "alpha", stored[0].Name)
	assert.Equal(t, "zeta", stored[1].Name)

	modules, err := svc.Modules(ctx)
	require.NoError(t, err)
	assert.Equal(t, map[string][]byte{"alpha": []byte("package alpha"), "zeta": []byte("package zeta")}, modules)

	got, err := svc.Get(ctx, "zeta")
	require.NoError(t, err)
	assert.Equal(t, "package zeta", got.Rego)
}

// TestService_Modules_StoreError: a store that fails fails Modules, which
// the engine reports as ErrModuleSourceFailed.
func TestService_Modules_StoreError(t *testing.T) {
	svc, storage := newTestService(t)
	require.NoError(t, storage.Stop(context.Background()))

	_, err := svc.Modules(context.Background())
	var unavailable *ErrStoreUnavailable
	require.ErrorAs(t, err, &unavailable)
}

// TestRecordID_Stable: the record ID depends only on the name.
func TestRecordID_Stable(t *testing.T) {
	assert.Equal(t, recordID(entityTypeModule, "host"), recordID(entityTypeModule, "host"))
	assert.NotEqual(t, recordID(entityTypeModule, "host"), recordID(entityTypeModule, "vm"))
	assert.NotZero(t, recordID(entityTypeModule, ""))
}
