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

package opa

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// staticSource is a ModuleSource whose modules and error a test sets.
type staticSource struct {
	mu      sync.Mutex
	modules map[string][]byte
	err     error
}

func (s *staticSource) set(modules map[string][]byte, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.modules = modules
	s.err = err
}

func (s *staticSource) Modules(context.Context) (map[string][]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return nil, s.err
	}
	out := make(map[string][]byte, len(s.modules))
	for name, rego := range s.modules {
		out[name] = append([]byte(nil), rego...)
	}
	return out, nil
}

// hostPolicy is a module for the embedded "host" policy's package that
// answers allow with the given value, marked so a test can tell it apart.
func hostPolicy(marker, allow string) []byte {
	return []byte("package attestation.host\nimport rego.v1\n# " + marker + "\ndefault allow := " + allow + "\n")
}

func newSourcedEngine(t *testing.T, src ModuleSource, policyDir string) (*OPAEngine, error) {
	t.Helper()
	engine := NewOPAEngine()
	require.NoError(t, engine.SetModuleSource(src))
	err := engine.Initialize(context.Background(), &config.PolicyConfig{
		Engine:        config.PolicyEngineOPA,
		PolicyDir:     policyDir,
		DefaultAction: config.DefaultActionDeny,
	})
	return engine, err
}

func evaluateAllowed(t *testing.T, engine *OPAEngine, name string) bool {
	t.Helper()
	result, err := engine.Evaluate(context.Background(), name, map[string]interface{}{})
	require.NoError(t, err)
	return result.Allowed
}

// TestOPAEngine_ModuleSource_OverridesEmbedded: a module held in the source
// takes the place of the embedded module of the same name (#2612).
func TestOPAEngine_ModuleSource_OverridesEmbedded(t *testing.T) {
	embedded := NewOPAEngine()
	require.NoError(t, embedded.Initialize(context.Background(), &config.PolicyConfig{Engine: config.PolicyEngineOPA}))
	require.False(t, evaluateAllowed(t, embedded, "host"), "the embedded host policy denies empty input")

	src := &staticSource{modules: map[string][]byte{"host": hostPolicy("stored", "true")}}
	engine, err := newSourcedEngine(t, src, "")
	require.NoError(t, err)

	policy, err := engine.GetPolicy("host")
	require.NoError(t, err)
	assert.Contains(t, policy.Content, "# stored")
	assert.True(t, evaluateAllowed(t, engine, "host"))

	// The embedded modules the source does not name are still loaded.
	_, err = engine.GetPolicy("vm")
	assert.NoError(t, err)
}

// TestOPAEngine_ModuleSource_DirectoryBelowSource: the load order is source,
// then directory, then embedded.
func TestOPAEngine_ModuleSource_DirectoryBelowSource(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "host.rego"), hostPolicy("directory", "false"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "vm.rego"),
		[]byte("package attestation.vm\nimport rego.v1\n# directory\ndefault allow := true\n"), 0o600))

	src := &staticSource{modules: map[string][]byte{"host": hostPolicy("stored", "true")}}
	engine, err := newSourcedEngine(t, src, dir)
	require.NoError(t, err)

	host, err := engine.GetPolicy("host")
	require.NoError(t, err)
	assert.Contains(t, host.Content, "# stored", "the source is above the directory")

	vm, err := engine.GetPolicy("vm")
	require.NoError(t, err)
	assert.Contains(t, vm.Content, "# directory", "the directory is above the embedded set")
	assert.True(t, evaluateAllowed(t, engine, "vm"))
}

// TestOPAEngine_ModuleSource_BadSourceModuleKeepsEmbedded: a stored module
// that does not parse, has a name LoadPolicy refuses, or breaks the compile is
// skipped; the embedded module of that name stays and Initialize succeeds.
func TestOPAEngine_ModuleSource_BadSourceModuleKeepsEmbedded(t *testing.T) {
	src := &staticSource{modules: map[string][]byte{
		"host":  []byte("this is not rego!!!"),
		"vm":    []byte("package attestation.vm\nimport rego.v1\nallow if { no_such_function(1) }\n"),
		"1bad":  []byte("package bad\nimport rego.v1\ndefault allow := true\n"),
		"empty": nil,
		// auser needs zlib, which sorts after it: both are kept.
		"auser": []byte("package auser\nimport rego.v1\ndefault allow := false\nallow if { data.zlib.double(2) == 4 }\n"),
		"zlib":  []byte("package zlib\nimport rego.v1\ndouble(x) := x * 2\n"),
	}}
	engine, err := newSourcedEngine(t, src, "")
	require.NoError(t, err)

	host, err := engine.GetPolicy("host")
	require.NoError(t, err)
	assert.Contains(t, host.Content, "package attestation.host")
	assert.NotContains(t, host.Content, "this is not rego")
	assert.False(t, evaluateAllowed(t, engine, "host"), "the embedded host policy still answers")

	vm, err := engine.GetPolicy("vm")
	require.NoError(t, err)
	assert.NotContains(t, vm.Content, "no_such_function")

	for _, skipped := range []string{"1bad", "empty"} {
		_, err := engine.GetPolicy(skipped)
		assert.Error(t, err, "%s is skipped", skipped)
	}
	assert.True(t, evaluateAllowed(t, engine, "auser"), "the good stored modules are loaded")
}

// TestOPAEngine_ModuleSource_SourceErrorFailsInitialize: a source that cannot
// list its modules fails Initialize.
func TestOPAEngine_ModuleSource_SourceErrorFailsInitialize(t *testing.T) {
	src := &staticSource{err: errors.New("datastore unreachable")}
	engine, err := newSourcedEngine(t, src, "")
	require.Error(t, err)

	var sourceErr ErrModuleSourceFailed
	require.ErrorAs(t, err, &sourceErr)
	assert.Contains(t, err.Error(), "datastore unreachable")
	assert.False(t, engine.IsInitialized())
}

// TestOPAEngine_ModuleSource_SetAfterInitialize: the source is set before
// Initialize.
func TestOPAEngine_ModuleSource_SetAfterInitialize(t *testing.T) {
	engine, err := newSourcedEngine(t, nil, "")
	require.NoError(t, err)

	var already ErrEngineAlreadyInitialized
	assert.ErrorAs(t, engine.SetModuleSource(&staticSource{}), &already)
}

// TestOPAEngine_Refresh_SwapsOnlyOnCompile: Refresh picks up the source's new
// modules, and a refresh that fails leaves the policies in use as they were.
// Evaluations run beside the refreshes so -race sees the swap.
func TestOPAEngine_Refresh_SwapsOnlyOnCompile(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	src := &staticSource{modules: map[string][]byte{"host": hostPolicy("v1", "true")}}
	engine, err := newSourcedEngine(t, src, dir)
	require.NoError(t, err)
	require.True(t, evaluateAllowed(t, engine, "host"))

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				_, err := engine.Evaluate(ctx, "host", map[string]interface{}{})
				assert.NoError(t, err)
			}
		}()
	}

	// A new stored module is swapped in.
	src.set(map[string][]byte{"host": hostPolicy("v2", "false")}, nil)
	require.NoError(t, engine.Refresh(ctx))

	// The source fails: Refresh fails and v2 stays.
	src.set(nil, errors.New("datastore unreachable"))
	var sourceErr ErrModuleSourceFailed
	require.ErrorAs(t, engine.Refresh(ctx), &sourceErr)

	// The floor breaks: Refresh fails and v2 stays.
	src.set(map[string][]byte{"host": hostPolicy("v3", "true")}, nil)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "broken.rego"), []byte("this is not rego!!!"), 0o600))
	require.Error(t, engine.Refresh(ctx))

	close(stop)
	wg.Wait()

	host, err := engine.GetPolicy("host")
	require.NoError(t, err)
	assert.Contains(t, host.Content, "# v2")
	assert.False(t, evaluateAllowed(t, engine, "host"))

	// The floor is repaired: v3 is swapped in.
	require.NoError(t, os.Remove(filepath.Join(dir, "broken.rego")))
	require.NoError(t, engine.Refresh(ctx))
	assert.True(t, evaluateAllowed(t, engine, "host"))
}
