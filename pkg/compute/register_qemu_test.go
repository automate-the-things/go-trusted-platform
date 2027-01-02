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

package compute

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// cov964VMConfig returns a VM orchestrator config whose firmware is
// placeholder files and whose OVSDB socket is a path nothing listens on.
func cov964VMConfig(t *testing.T) *OrchestratorConfig {
	t.Helper()
	config := DefaultOrchestratorConfig(ComputeTypeVM)
	hostDir := t.TempDir()
	config.WorkDir = filepath.Join(hostDir, "work")
	config.OVSSocketPath = filepath.Join(hostDir, "ovsdb.sock")
	config.OVMFCode = writePlaceholder(t, hostDir, "OVMF_CODE.fd")
	config.OVMFCodeSecure = writePlaceholder(t, hostDir, "OVMF_CODE.secboot.fd")
	config.OVMFVars = writePlaceholder(t, hostDir, "OVMF_VARS.fd")
	return config
}

func TestCov964_QEMUFactory(t *testing.T) {
	ctx := context.Background()

	t.Run("nil config", func(t *testing.T) {
		orch, err := newQEMUOrchestratorForConfig(ctx, nil, nil)

		assert.Nil(t, orch)
		assert.ErrorIs(t, err, ErrInvalidConfiguration)
	})

	t.Run("alias resolves to a VM orchestrator carrying the generator", func(t *testing.T) {
		config := cov964VMConfig(t)
		config.Provider = "qemu"
		gen := &cov964Generator{}

		orch, err := NewOrchestratorForConfig(ctx, config, &Deps{VTPMGenerator: gen})
		require.NoError(t, err)
		t.Cleanup(func() { assert.NoError(t, orch.Close()) })

		qemuOrch, ok := orch.(*QEMUOrchestrator)
		require.True(t, ok)
		assert.Same(t, gen, qemuOrch.vtpmGenerator)
		assert.Equal(t, ComputeTypeVM, qemuOrch.config.Type)
		assert.Equal(t, ProviderLocalQEMU, qemuOrch.config.Provider)
		assert.Equal(t, ProviderKind("qemu"), config.Provider, "the caller's config is not modified")
	})

	t.Run("nil deps leaves the generator unset", func(t *testing.T) {
		orch, err := newQEMUOrchestratorForConfig(ctx, cov964VMConfig(t), nil)
		require.NoError(t, err)
		t.Cleanup(func() { assert.NoError(t, orch.Close()) })

		assert.Nil(t, orch.(*QEMUOrchestrator).vtpmGenerator)
	})

	t.Run("invalid config is refused", func(t *testing.T) {
		config := cov964VMConfig(t)
		config.WorkDir = ""

		orch, err := newQEMUOrchestratorForConfig(ctx, config, &Deps{})

		assert.Nil(t, orch)
		assert.Error(t, err)
	})
}
