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
	"errors"
	"fmt"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/swtpm"
)

var errStateDiskFull = errors.New("no space left on device")

// runDirEmulator is a swtpm that runs on a copy of its state, as the real one
// does for a socket path past the Unix limit. Every run changes the state, and
// Stop writes it back to the state file unless copyErr is set.
type runDirEmulator struct {
	*fakeEmulator
	copyErr  error
	pending  bool     // runState is newer than the state file
	runState string   // the state in the run directory
	began    []string // the state each run began with
}

func (e *runDirEmulator) Start(ctx context.Context) error {
	if e.pending && !e.running.Load() {
		if err := e.copyBack(); err != nil {
			return err
		}
	}
	if err := e.fakeEmulator.Start(ctx); err != nil {
		return err
	}
	state, err := os.ReadFile(e.stateFile())
	if err != nil {
		return err
	}
	e.began = append(e.began, string(state))
	e.runState = fmt.Sprintf("state after run %d", len(e.began))
	e.pending = true
	return nil
}

func (e *runDirEmulator) Stop() error {
	if !e.pending {
		return swtpm.ErrNotRunning
	}
	e.running.Store(false)
	return e.copyBack()
}

func (e *runDirEmulator) copyBack() error {
	if e.copyErr != nil {
		return e.copyErr
	}
	if err := os.WriteFile(e.stateFile(), []byte(e.runState), 0o600); err != nil {
		return err
	}
	e.pending = false
	return nil
}

// newRunDirMachine is newStartableMachine with a runDirEmulator.
func newRunDirMachine(t *testing.T) (*QEMUOrchestrator, *fakeNetHost, *qemuInstance, *runDirEmulator) {
	t.Helper()
	orch, host, id, _ := newStartableMachine(t, VMSpec{})
	inst := orch.instances[id]
	tpm := &runDirEmulator{fakeEmulator: inst.swtpm.(*fakeEmulator)}
	inst.swtpm = tpm
	return orch, host, inst, tpm
}

// While the newest TPM state cannot be copied back, every start is refused and
// the machine stays stopped. The first start after that begins with the newest
// state.
func TestStart_AfterTPMStateCouldNotBeCopiedBack(t *testing.T) {
	ctx := context.Background()
	orch, _, inst, tpm := newRunDirMachine(t)
	id := inst.instance.ID
	startMachine(t, orch, id)
	tpm.copyErr = errStateDiskFull
	require.NoError(t, orch.Stop(ctx, id))

	for range 2 {
		require.ErrorIs(t, orch.Start(ctx, id), errStateDiskFull)
		assertVMState(t, orch, inst, StateStopped)
	}
	require.Len(t, tpm.began, 1, "no run begins with an older state")

	tpm.copyErr = nil
	startMachine(t, orch, id)
	assertVMState(t, orch, inst, StateRunning)
	require.Len(t, tpm.began, 2)
	assert.Equal(t, "state after run 1", tpm.began[1])
	require.NoError(t, orch.Stop(ctx, id))
}

// A delete that cannot copy the newest TPM state back to the profile's bundle
// is refused before it removes anything, and can be repeated.
func TestDelete_KeepsMachineWhileTPMStateCannotBeCopiedBack(t *testing.T) {
	ctx := context.Background()
	for name, prepare := range map[string]func(*testing.T, *QEMUOrchestrator, *qemuInstance) InstanceState{
		"running": func(*testing.T, *QEMUOrchestrator, *qemuInstance) InstanceState { return StateStopped },
		"stopped": func(t *testing.T, orch *QEMUOrchestrator, inst *qemuInstance) InstanceState {
			require.NoError(t, orch.Stop(ctx, inst.instance.ID))
			return StateStopped
		},
		"error": func(t *testing.T, orch *QEMUOrchestrator, inst *qemuInstance) InstanceState {
			require.NoError(t, orch.Stop(ctx, inst.instance.ID))
			require.NoError(t, orch.lifecycle.SetState(inst.instance.ID, StateError))
			inst.instance.State = StateError
			return StateError
		},
	} {
		t.Run(name, func(t *testing.T) {
			orch, host, inst, tpm := newRunDirMachine(t)
			id := inst.instance.ID
			startMachine(t, orch, id)
			tpm.copyErr = errStateDiskFull
			kept := prepare(t, orch, inst)
			port := &fakePort{host: host, tap: "tap0"}
			if name != "running" { // the exit of a running machine removes its ports
				inst.ports = interfacePorts{"nic": port}
			}

			require.ErrorIs(t, orch.Delete(ctx, id), errStateDiskFull)

			assert.False(t, port.released)
			assertVMState(t, orch, inst, kept)
			listed, err := orch.List(ctx, nil)
			require.NoError(t, err)
			require.Len(t, listed, 1)
			assert.Equal(t, id, listed[0].ID)
			assert.FileExists(t, inst.instance.Config.DiskPath)

			tpm.copyErr = nil
			require.NoError(t, orch.Delete(ctx, id))

			state, err := os.ReadFile(tpm.stateFile())
			require.NoError(t, err)
			assert.Equal(t, "state after run 1", string(state))
			assert.NoDirExists(t, inst.instance.Config.WorkDir)
			assert.Empty(t, orch.instances)
		})
	}
}

// A machine whose guest is still shutting down cannot be deleted, and the
// refused delete does not take the TPM from the guest.
func TestDelete_StoppingMachineKeepsItsEmulator(t *testing.T) {
	ctx := context.Background()
	orch, _, inst, tpm := newRunDirMachine(t)
	id := inst.instance.ID
	require.NoError(t, tpm.Start(ctx))
	inst.swtpmStarted = true
	for _, state := range []InstanceState{StateStarting, StateRunning, StateStopping} {
		require.NoError(t, orch.lifecycle.SetState(id, state))
	}

	require.ErrorIs(t, orch.Delete(ctx, id), ErrInvalidState)

	assert.True(t, tpm.IsRunning())
	assert.DirExists(t, inst.instance.Config.WorkDir)
}
