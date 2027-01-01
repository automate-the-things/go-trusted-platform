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
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/qemu"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCov964_QEMUIncomingReceiver(t *testing.T) {
	ctx := context.Background()
	_, qi := cov964Created(t)
	mon := qemu.NewMonitor(filepath.Join(shortSocketDir(t), "qmp.sock"), time.Second, logging.DefaultLogger())
	receiver := &qemuIncomingReceiver{vm: qi.vm, monitor: mon, port: 49152}

	assert.Equal(t, 49152, receiver.Port())

	err := receiver.Commit(ctx)
	assert.ErrorIs(t, err, qemu.ErrMonitorNotConnected{})
	cov964WrappedMsg(t, err, "resume received guest")

	assert.ErrorIs(t, receiver.Abort(ctx), qemu.ErrVMNotRunning)
}

func TestCov964_DefaultNewIncomingReceiverHostFailures(t *testing.T) {
	ctx := context.Background()

	t.Run("work directory cannot be created", func(t *testing.T) {
		orch := newSWTPMTestOrchestrator(t, &fakeHost{})
		blocker := filepath.Join(t.TempDir(), "file")
		require.NoError(t, os.WriteFile(blocker, nil, 0600))
		orch.config.WorkDir = blocker

		receiver, err := defaultNewIncomingReceiver(ctx, &incomingReceiverParams{
			orchestrator: orch,
			spec:         MigrationSpec{Config: &InstanceConfig{}},
		})

		assert.Nil(t, receiver)
		cov964WrappedMsg(t, err, "create receiver work directory")
	})

	t.Run("receiver VM refused before any disk is made", func(t *testing.T) {
		orch := newSWTPMTestOrchestrator(t, &fakeHost{})
		require.NoError(t, os.Remove(orch.config.OVMFCode))

		receiver, err := defaultNewIncomingReceiver(ctx, &incomingReceiverParams{
			orchestrator: orch,
			spec:         MigrationSpec{Config: &InstanceConfig{}},
		})

		assert.Nil(t, receiver)
		cov964WrappedMsg(t, err, "create receiver VM")
		assert.ErrorIs(t, err, qemu.ErrOVMFNotFound)
		dirs, globErr := filepath.Glob(filepath.Join(orch.config.WorkDir, "incoming-*"))
		require.NoError(t, globErr)
		// A receiver that fails to launch leaves no work directory (#2021 C6).
		assert.Empty(t, dirs, "a failed launch must remove its incoming-* work directory")
	})
}
