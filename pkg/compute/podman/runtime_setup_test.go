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

package podman

import (
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The tests of this file check how a runtime is configured, prepared and closed,
// and the container IDs it generates.

// =============================================================================
// Runtime — verifyOCIRuntime error path
// =============================================================================

func TestRuntime_VerifyOCIRuntime_NotFound(t *testing.T) {
	r := &Runtime{
		config: &RuntimeConfig{
			OCIRuntime: "nonexistent-oci-runtime-that-does-not-exist-12345",
		},
	}
	err := r.verifyOCIRuntime()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not found")
}

// =============================================================================
// Runtime — ensureDirectories with empty dir paths
// =============================================================================

func TestRuntime_EnsureDirectories_EmptyDirSkipped(t *testing.T) {
	tmpDir := t.TempDir()
	r := &Runtime{
		config: &RuntimeConfig{
			Root:           tmpDir + "/root",
			RunRoot:        tmpDir + "/runroot",
			TmpDir:         "",
			StaticDir:      "",
			VolumePath:     "",
			ImageStorePath: "",
		},
	}
	err := r.ensureDirectories()
	assert.NoError(t, err)
}

// TestRuntime_Close verifies the runtime Close method.
func TestRuntime_Close(t *testing.T) {
	tmpDir := t.TempDir()
	cfg := DefaultRuntimeConfig()
	cfg.Root = tmpDir + "/root"
	cfg.RunRoot = tmpDir + "/run"
	cfg.TmpDir = tmpDir + "/tmp"
	cfg.StaticDir = tmpDir + "/static"
	cfg.VolumePath = tmpDir + "/volumes"
	cfg.ImageStorePath = tmpDir + "/images"

	// Runtime needs a real OCI runtime in PATH - skip if not available
	r := &Runtime{
		config: cfg,
		logger: slog.Default(),
	}
	r.initialized.Store(true)

	t.Run("first_close", func(t *testing.T) {
		err := r.Close()
		require.NoError(t, err)
		assert.False(t, r.IsInitialized())
	})

	t.Run("double_close", func(t *testing.T) {
		err := r.Close()
		require.NoError(t, err)
	})
}

// TestRuntime_Config verifies the runtime Config accessor.
func TestRuntime_Config(t *testing.T) {
	cfg := DefaultRuntimeConfig()
	r := &Runtime{
		config: cfg,
		logger: slog.Default(),
	}
	assert.Equal(t, cfg, r.Config())
}

// TestRuntime_IsInitialized verifies the initialized state.
func TestRuntime_IsInitialized(t *testing.T) {
	r := &Runtime{
		config: DefaultRuntimeConfig(),
		logger: slog.Default(),
	}

	assert.False(t, r.IsInitialized())
	r.initialized.Store(true)
	assert.True(t, r.IsInitialized())
}

// TestRuntime_GenerateContainerID verifies unique ID generation.
func TestRuntime_GenerateContainerID(t *testing.T) {
	r := &Runtime{
		config: DefaultRuntimeConfig(),
		logger: slog.Default(),
	}

	id1 := r.generateContainerID()
	id2 := r.generateContainerID()

	assert.Len(t, id1, 64)
	assert.Len(t, id2, 64)
	assert.NotEqual(t, id1, id2, "container IDs should be unique")
}

// TestRuntime_GenerateContainerID_IsHex verifies ID is hex-encoded.
func TestRuntime_GenerateContainerID_IsHex(t *testing.T) {
	r := &Runtime{
		config: DefaultRuntimeConfig(),
		logger: slog.Default(),
	}

	id := r.generateContainerID()
	for _, c := range id {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			t.Errorf("expected hex character, got %c", c)
		}
	}
}

// TestWithRuntimeLogger verifies the runtime logger option.
func TestWithRuntimeLogger(t *testing.T) {
	logger := slog.Default()
	r := &Runtime{}
	opt := WithRuntimeLogger(logger)
	opt(r)
	assert.Equal(t, logger, r.logger)
}
