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

//go:build opa

package store

import (
	"context"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/config"
	"github.com/jeremyhahn/go-trusted-platform/pkg/policy/opa"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// hostAllow is a module for the embedded "host" policy's package that allows
// every input.
const hostAllow = "package attestation.host\nimport rego.v1\n# stored\ndefault allow := true\n"

// newStoreEngine is the platform's engine with the store as its source.
func newStoreEngine(t *testing.T, svc *Service) *opa.OPAEngine {
	t.Helper()
	engine := opa.NewOPAEngine()
	require.NoError(t, engine.SetModuleSource(svc))
	require.NoError(t, engine.Initialize(context.Background(), &config.PolicyConfig{Engine: config.PolicyEngineOPA}))
	t.Cleanup(func() { _ = engine.Close() })
	return engine
}

func allowed(t *testing.T, engine *opa.OPAEngine, name string) bool {
	t.Helper()
	result, err := engine.Evaluate(context.Background(), name, map[string]interface{}{})
	require.NoError(t, err)
	return result.Allowed
}

// TestService_Set_RefusesInvalidModule: a module that does not parse, does not
// compile, or clashes with the embedded set is refused and nothing is saved.
func TestService_Set_RefusesInvalidModule(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()

	for name, rego := range map[string]string{
		"parse":     "this is not rego!!!",
		"undefined": "package custom\nimport rego.v1\nallow if { no_such_function(1) }\n",
		// A second default allow in the embedded host policy's package.
		"clash": "package attestation.host\nimport rego.v1\ndefault allow := true\n",
	} {
		_, err := svc.Set(ctx, name, []byte(rego))
		var invalid *ErrInvalidModule
		require.ErrorAs(t, err, &invalid, name)
		assert.Equal(t, name, invalid.Name)
	}

	stored, err := svc.List(ctx)
	require.NoError(t, err)
	assert.Empty(t, stored, "a refused module is never saved")
}

// TestService_Set_CompilesWithStoredModules: a module that uses another stored
// module compiles, as it would in the platform's engine.
func TestService_Set_CompilesWithStoredModules(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()

	_, err := svc.Set(ctx, "zlib", []byte("package zlib\nimport rego.v1\ndouble(x) := x * 2\n"))
	require.NoError(t, err)
	_, err = svc.Set(ctx, "auser", []byte("package auser\nimport rego.v1\ndefault allow := false\nallow if { data.zlib.double(2) == 4 }\n"))
	require.NoError(t, err)

	assert.True(t, allowed(t, newStoreEngine(t, svc), "auser"))
}

// TestService_Modules_ReturnsSaved: what Set saves is what the engine loads.
func TestService_Modules_ReturnsSaved(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()

	saved, err := svc.Set(ctx, "host", []byte(hostAllow))
	require.NoError(t, err)
	assert.Equal(t, testNow, saved.UpdatedAt)
	assert.Equal(t, recordID(entityTypeModule, "host"), saved.ID)

	modules, err := svc.Modules(ctx)
	require.NoError(t, err)
	assert.Equal(t, map[string][]byte{"host": []byte(hostAllow)}, modules)

	got, err := svc.Get(ctx, "host")
	require.NoError(t, err)
	assert.Equal(t, hostAllow, got.Rego)

	engine := newStoreEngine(t, svc)
	policy, err := engine.GetPolicy("host")
	require.NoError(t, err)
	assert.Contains(t, policy.Content, "# stored")
	assert.True(t, allowed(t, engine, "host"))
}

// TestService_Delete_RestoresFloor: deleting a stored module brings back the
// embedded policy of that name at the engine's next Refresh.
func TestService_Delete_RestoresFloor(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()

	_, err := svc.Set(ctx, "host", []byte(hostAllow))
	require.NoError(t, err)
	engine := newStoreEngine(t, svc)
	require.True(t, allowed(t, engine, "host"))

	require.NoError(t, svc.Delete(ctx, "host"))
	var notFound *ErrModuleNotFound
	_, err = svc.Get(ctx, "host")
	require.ErrorAs(t, err, &notFound)

	require.NoError(t, engine.Refresh(ctx))
	policy, err := engine.GetPolicy("host")
	require.NoError(t, err)
	assert.NotContains(t, policy.Content, "# stored")
	assert.False(t, allowed(t, engine, "host"), "the embedded host policy denies empty input")
}

// TestService_EngineSourceError: a store that fails fails the engine's
// Initialize with ErrModuleSourceFailed.
func TestService_EngineSourceError(t *testing.T) {
	svc, storage := newTestService(t)
	require.NoError(t, storage.Stop(context.Background()))

	engine := opa.NewOPAEngine()
	require.NoError(t, engine.SetModuleSource(svc))
	err := engine.Initialize(context.Background(), &config.PolicyConfig{Engine: config.PolicyEngineOPA})
	var sourceErr opa.ErrModuleSourceFailed
	require.ErrorAs(t, err, &sourceErr)
}
