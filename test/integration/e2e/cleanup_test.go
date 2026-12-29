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

//go:build integration

package e2e_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/swtpm"
)

// TestCleanupToleratesUnbuiltVMs covers a setup that failed before any VM
// was built: Cleanup used to pass the nil *qemu.VM through an interface{},
// miss the nil check and panic in IsRunning (#949).
func TestCleanupToleratesUnbuiltVMs(t *testing.T) {
	infra := &TestInfrastructure{
		Config: DefaultTestConfig(),
		Logger: logging.DefaultLogger(),
	}

	require.NotPanics(t, func() { Cleanup(t, infra) })
}

// TestTPMStateOutsideWorkspace starts the TPMs of both VMs with the real
// swtpm: their state and sockets are under the run's TPM directory, outside
// the workspace a host's AppArmor profile can refuse swtpm (#3806), they
// outlive the subtest that starts them, and nothing is left when the run ends.
// The TPM directory need not be under TMPDIR: socktest.Dir keeps it short.
func TestTPMStateOutsideWorkspace(t *testing.T) {
	workspace, err := filepath.Abs(filepath.Join("..", "..", ".."))
	require.NoError(t, err)
	require.FileExists(t, filepath.Join(workspace, "go.mod"), "the workspace is the module's root")
	workspace, err = filepath.EvalSymlinks(workspace)
	require.NoError(t, err)

	var tpmDir string
	ran := t.Run("run", func(t *testing.T) {
		infra := newTestInfrastructure(t, DefaultTestConfig())
		tpmDir = infra.TPMDir
		resolved, err := filepath.EvalSymlinks(tpmDir)
		require.NoError(t, err)
		require.False(t, isUnder(resolved, workspace), "%s is in the workspace %s", resolved, workspace)
		t.Cleanup(func() {
			cleanupVM(t, infra.Logger, "server", nil, infra.ServerTPM)
			cleanupVM(t, infra.Logger, "client", nil, infra.ClientTPM)
		})

		setup := t.Run("setup", func(t *testing.T) {
			infra.ServerTPM, err = infra.startTPM(context.Background(), "server")
			require.NoError(t, err)
			infra.ClientTPM, err = infra.startTPM(context.Background(), "client")
			require.NoError(t, err)
		})
		require.True(t, setup, "TPM setup failed")

		assert.NotEqual(t, infra.ServerTPM.StateDir(), infra.ClientTPM.StateDir())
		for _, tpm := range []*swtpm.SWTPM{infra.ServerTPM, infra.ClientTPM} {
			require.NoError(t, waitForSocket(t, tpm.SocketPath(), 30*time.Second))
			assert.True(t, tpm.IsInitialized())
			for _, path := range []string{tpm.StateDir(), tpm.SocketPath()} {
				assert.True(t, isUnder(path, tpmDir), "%s is not under %s", path, tpmDir)
			}
		}
	})
	require.True(t, ran, "the run failed")
	assert.NoDirExists(t, tpmDir, "the TPM state must be removed after the run")
}

// isUnder reports whether path is dir or is below it.
func isUnder(path, dir string) bool {
	return path == dir || strings.HasPrefix(path, dir+string(os.PathSeparator))
}

// TestCleanupToleratesNilInfrastructure covers SetupTestInfrastructure
// returning no infrastructure at all.
func TestCleanupToleratesNilInfrastructure(t *testing.T) {
	require.NotPanics(t, func() { Cleanup(t, nil) })
}
