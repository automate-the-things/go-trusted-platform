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
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/compute/internal/quotatest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/internal/computequota"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/qemu"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant/quota"
)

// quotaDiskGB is the disk the tenant of the tests may have: two machines of
// createQuotaVM and 10 GB more.
const quotaDiskGB = 50

// newQuotaVMOrchestrator is a QEMU orchestrator on a fake host whose caller may
// have maxVMs machines.
func newQuotaVMOrchestrator(t *testing.T, maxVMs int64) (*QEMUOrchestrator, *quotatest.Store) {
	t.Helper()
	store, guard := quotatest.New(t, map[quota.ResourceType]int64{
		quota.ResourceVMs:    maxVMs,
		quota.ResourceVCPUs:  100,
		quota.ResourceMemory: 100000,
		quota.ResourceDisk:   quotaDiskGB,
	})
	return quotaVMOrchestratorIn(t, t.TempDir(), guard), store
}

// quotaVMOrchestratorIn is an orchestrator of the work directory, as a daemon
// that was started again has it when dir is in use already.
func quotaVMOrchestratorIn(t *testing.T, dir string, guard *computequota.Guard) *QEMUOrchestrator {
	t.Helper()
	config := DefaultOrchestratorConfig(ComputeTypeVM)
	config.WorkDir = dir
	orch, _, err := newFakeHostOrchestratorWith(t, config, logging.DefaultLogger(), &fakeHost{})
	require.NoError(t, err)
	require.True(t, computequota.Install(orch, guard))
	return orch
}

// requireVMsTaken fails unless exactly count machines of createQuotaVM are in
// use and nothing is reserved.
func requireVMsTaken(t *testing.T, store *quotatest.Store, count int64) {
	t.Helper()
	store.RequireTaken(t, quota.ResourceVMs, count)
	store.RequireTaken(t, quota.ResourceVCPUs, 2*count)
	store.RequireTaken(t, quota.ResourceMemory, 1024*count)
	store.RequireTaken(t, quota.ResourceDisk, 20*count)
}

func createQuotaVM(ctx context.Context, orch *QEMUOrchestrator) (*Instance, error) {
	return orch.CreateWithSpec(ctx, &entities.DeviceProfile{Name: "vm"},
		VMSpec{DisableTPM: true, CPUs: 2, MemoryMB: 1024, DiskSizeGB: 20})
}

func TestCreateVM_AtTheLimitRefused(t *testing.T) {
	orch, store := newQuotaVMOrchestrator(t, 1)
	_, err := createQuotaVM(context.Background(), orch)
	require.NoError(t, err)
	requireVMsTaken(t, store, 1)

	disks := 0
	orch.createDisk = func(*qemu.VM) error { disks++; return nil }
	_, err = createQuotaVM(context.Background(), orch)
	var exceeded quota.ErrQuotaExceeded
	require.ErrorAs(t, err, &exceeded)
	assert.Equal(t, quota.ErrQuotaExceeded{TenantID: quotatest.Tenant, Resource: quota.ResourceVMs, Requested: 1}, exceeded)
	assert.Zero(t, disks, "a refused VM gets no disk")
	assert.Len(t, orch.instances, 1)
}

func TestCreateVM_FailureGivesBack(t *testing.T) {
	refused := errors.New("refused")

	t.Run("a step of the create fails", func(t *testing.T) {
		orch, store := newQuotaVMOrchestrator(t, 1)
		orch.createDisk = func(*qemu.VM) error { return refused }
		_, err := createQuotaVM(context.Background(), orch)
		require.ErrorIs(t, err, refused)
		requireVMsTaken(t, store, 0)
	})
	t.Run("the request is cancelled during the create", func(t *testing.T) {
		orch, store := newQuotaVMOrchestrator(t, 1)
		ctx, cancel := context.WithCancel(context.Background())
		orch.createDisk = func(*qemu.VM) error { cancel(); return ctx.Err() }
		_, err := createQuotaVM(ctx, orch)
		require.ErrorIs(t, err, context.Canceled)
		requireVMsTaken(t, store, 0)
	})
	t.Run("the store fails at the second reservation", func(t *testing.T) {
		orch, store := newQuotaVMOrchestrator(t, 1)
		store.FailUpdate = map[int]error{2: refused}
		_, err := createQuotaVM(context.Background(), orch)
		require.ErrorAs(t, err, new(quota.ErrStoreFailed))
		assert.Empty(t, orch.instances)
		requireVMsTaken(t, store, 0)
	})
	t.Run("the store fails at the commit", func(t *testing.T) {
		orch, store := newQuotaVMOrchestrator(t, 1)
		// Four reservations, then the one write that commits them all.
		store.FailUpdate = map[int]error{5: refused}
		_, err := createQuotaVM(context.Background(), orch)
		require.ErrorAs(t, err, new(quota.ErrStoreFailed))
		assert.Empty(t, orch.instances)
		requireVMsTaken(t, store, 0)
	})
	t.Run("the caller has no tenant", func(t *testing.T) {
		orch, store := newQuotaVMOrchestrator(t, 1)
		require.True(t, computequota.Install(orch, store.Guard(t, computequota.CallerTenant("platform"))))
		_, err := createQuotaVM(context.Background(), orch)
		require.ErrorAs(t, err, new(computequota.ErrNoTenant))
		assert.Empty(t, orch.instances)
		requireVMsTaken(t, store, 0)
	})
}

func TestDeleteVM_Frees(t *testing.T) {
	orch, store := newQuotaVMOrchestrator(t, 2)
	first, err := createQuotaVM(context.Background(), orch)
	require.NoError(t, err)
	second, err := createQuotaVM(context.Background(), orch)
	require.NoError(t, err)

	require.NoError(t, orch.Delete(context.Background(), first.ID))
	require.ErrorIs(t, orch.Delete(context.Background(), first.ID), ErrInstanceNotFound)
	requireVMsTaken(t, store, 1)

	_, err = createQuotaVM(context.Background(), orch)
	require.NoError(t, err, "the freed VM can be created again")

	// A VM in a state that cannot be deleted keeps its amounts.
	require.NoError(t, orch.lifecycle.DeleteInstance(second.ID))
	require.Error(t, orch.Delete(context.Background(), second.ID))
	requireVMsTaken(t, store, 2)
}

// The store refuses the delete of a running VM before the guest is stopped, and
// a stop that fails gives the mark of the delete back.
func TestDeleteVM_RunningGuest(t *testing.T) {
	ctx := context.Background()
	orch, store := newQuotaVMOrchestrator(t, 1)
	created, err := createQuotaVM(ctx, orch)
	require.NoError(t, err)
	require.NoError(t, orch.lifecycle.SetState(created.ID, StateStarting))
	require.NoError(t, orch.lifecycle.SetState(created.ID, StateRunning))
	refused, stops := errors.New("no answer"), 0
	original := stopVMProcess
	t.Cleanup(func() { stopVMProcess = original })
	stopVMProcess = func(*qemuInstance, StopOptions) error { stops++; return refused }

	store.Unavailable = errors.New("down")
	require.ErrorAs(t, orch.Delete(ctx, created.ID), new(quota.ErrStoreFailed))
	store.Unavailable = nil
	assert.Zero(t, stops)
	state, err := orch.lifecycle.GetState(created.ID)
	require.NoError(t, err)
	assert.Equal(t, StateRunning, state)

	require.ErrorIs(t, orch.Delete(ctx, created.ID), refused)
	assert.Equal(t, 1, stops)
	for _, r := range store.Record(t).Reservations {
		assert.Equal(t, computequota.KindVM, r.Purpose.Kind, "nothing is being deleted")
	}
	requireVMsTaken(t, store, 1)
}

func TestDeleteVM_StoreDownIsMadeGood(t *testing.T) {
	for name, restart := range map[string]bool{"at the next create": false, "after a restart": true} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			orch, store := newQuotaVMOrchestrator(t, 1)
			created, err := createQuotaVM(ctx, orch)
			require.NoError(t, err)

			store.Unavailable = errors.New("down")
			require.ErrorAs(t, orch.Delete(ctx, created.ID), new(quota.ErrStoreFailed))
			assert.DirExists(t, filepath.Join(orch.config.WorkDir, created.ID), "the store has no record of the delete, so nothing is removed")
			store.Unavailable = nil
			requireVMsTaken(t, store, 1)

			store.FailAfter(t, 1, errors.New("down"))
			require.NoError(t, orch.Delete(ctx, created.ID))
			store.FailUpdate = nil
			store.RequireHeld(t, quota.ResourceVMs, 1)

			if restart {
				orch = quotaVMOrchestratorIn(t, orch.config.WorkDir, store.Guard(t, quotatest.Caller))
				store.Expire(t)
			}
			_, err = createQuotaVM(ctx, orch)
			require.NoError(t, err, "the deleted VM's amounts were returned")
			requireVMsTaken(t, store, 1)
		})
	}
}

func TestRestart_DecidesWhatADaemonLeftBehind(t *testing.T) {
	ctx := context.Background()

	t.Run("a create that never finished is returned", func(t *testing.T) {
		orch, store := newQuotaVMOrchestrator(t, 1)
		_, err := orch.quotaGuard.Reserve(ctx, computequota.KindVM, "vm-lost", 2, 1024, 20)
		require.NoError(t, err)

		restarted := quotaVMOrchestratorIn(t, orch.config.WorkDir, store.Guard(t, quotatest.Caller))
		_, err = createQuotaVM(ctx, restarted)
		require.ErrorAs(t, err, new(quota.ErrQuotaExceeded), "another process may still be making it")
		store.Expire(t)
		_, err = createQuotaVM(ctx, restarted)
		require.NoError(t, err)
		requireVMsTaken(t, store, 1)
	})
	t.Run("a VM that is still there keeps its amounts until it is gone", func(t *testing.T) {
		orch, store := newQuotaVMOrchestrator(t, 1)
		created, err := createQuotaVM(ctx, orch)
		require.NoError(t, err)

		restarted := quotaVMOrchestratorIn(t, orch.config.WorkDir, store.Guard(t, quotatest.Caller))
		store.Expire(t)
		_, err = createQuotaVM(ctx, restarted)
		require.ErrorAs(t, err, new(quota.ErrQuotaExceeded))
		requireVMsTaken(t, store, 1)

		require.NoError(t, os.RemoveAll(filepath.Join(orch.config.WorkDir, created.ID)))
		_, err = createQuotaVM(ctx, restarted)
		require.NoError(t, err)
		requireVMsTaken(t, store, 1)
	})
}

func TestMigrateVM_ItsQuotaMovesWithIt(t *testing.T) {
	ctx := context.Background()
	source, coord, _, _ := migrateTestOrchestrator(t, false)
	store, guard := quotatest.New(t, map[quota.ResourceType]int64{
		quota.ResourceVMs: 1, quota.ResourceVCPUs: 2, quota.ResourceMemory: 1024, quota.ResourceDisk: 20,
	})
	require.True(t, computequota.Install(source, guard))
	hold, err := guard.Reserve(ctx, computequota.KindVM, "vm1", 2, 1024, 20)
	require.NoError(t, err)
	require.NoError(t, hold.Commit(ctx))
	source.instances["vm1"].hold = hold
	source.instances["vm1"].instance.Config.Memory = 1024

	_, err = migrateOnFakeClock(t, source, MigrateOptions{})
	require.NoError(t, err)
	requireVMsTaken(t, store, 1)

	destination := newOpsOrchestrator(t)
	require.True(t, computequota.Install(destination, store.Guard(t, quotatest.Caller)))
	commitReceivedGuest(t, destination, coord.spec)
	requireVMsTaken(t, store, 1)
	for _, r := range store.Record(t).Reservations {
		assert.Equal(t, computequota.KindVM, r.Purpose.Kind, "the transfer is complete")
	}
	received, err := destination.Get(ctx, "vm1")
	require.NoError(t, err)
	assert.NotContains(t, received.Config.Metadata, computequota.RefKey, "the reference is not shown to a caller")

	// The source has no such VM any more, and may not take that for a VM that
	// is gone.
	store.Expire(t)
	_, err = guard.Reserve(ctx, computequota.KindVM, "vm2", 2, 1024, 20)
	require.ErrorAs(t, err, new(quota.ErrQuotaExceeded))
	requireVMsTaken(t, store, 1)

	require.NoError(t, destination.Stop(ctx, "vm1"))
	require.NoError(t, destination.Delete(ctx, "vm1"))
	requireVMsTaken(t, store, 0)
}

// movedVM has the VM vm1, with the metadata of its client, sent from a source
// under a guard that has its allocation. The destination has a guard of its
// own over the same store. again has the source give the move up and send the VM
// a second time.
func movedVM(t *testing.T) (destination *QEMUOrchestrator, spec MigrationSpec, store *quotatest.Store, again func()) {
	t.Helper()
	ctx := context.Background()
	source, coord, _, session := migrateTestOrchestrator(t, false)
	store, guard := quotatest.New(t, map[quota.ResourceType]int64{
		quota.ResourceVMs: 1, quota.ResourceVCPUs: 2, quota.ResourceMemory: 2048, quota.ResourceDisk: 20,
	})
	require.True(t, computequota.Install(source, guard))
	hold, err := guard.Reserve(ctx, computequota.KindVM, "vm1", 2, 2048, 20)
	require.NoError(t, err)
	require.NoError(t, hold.Commit(ctx))
	source.instances["vm1"].hold = hold

	// The move is still under way when the destination answers.
	var release chan struct{}
	var ended chan error
	send := func() {
		release, ended = make(chan struct{}), make(chan error, 1)
		prepared := make(chan struct{})
		coord.prepareHook = func() { close(prepared); <-release }
		go func() {
			_, err := source.MigrateVM(ctx, "vm1", "dest.example:10443", MigrateOptions{})
			ended <- err
		}()
		<-prepared
	}
	send()
	t.Cleanup(func() { close(release); <-ended })
	again = func() {
		session.failAt, session.failErr = "SetParameters", errors.New("destination refused")
		close(release)
		require.ErrorIs(t, <-ended, ErrMigrationFailed)
		session.failAt = ""
		send()
	}

	destination = newOpsOrchestrator(t)
	require.True(t, computequota.Install(destination, store.Guard(t, computequota.CallerTenant("platform"))))
	destination.config.MigrationTLS = &fakeServerTLS{dir: t.TempDir()}
	spec = coord.spec
	spec.Arch = destination.config.Arch
	return destination, spec, store, again
}

func TestReceiveIncoming_NoReceiverWithoutTheVMsAllocation(t *testing.T) {
	owner := computequota.WithCaller(context.Background(), quotatest.Tenant)
	for name, tc := range map[string]struct {
		ctx    context.Context
		change func(*InstanceConfig)
	}{
		"no reference": {owner, func(c *InstanceConfig) { delete(c.Metadata, computequota.RefKey) }},
		"an unknown reference": {owner, func(c *InstanceConfig) {
			c.Metadata[computequota.RefKey] = "00000000-0000-4000-8000-000000000000 tenant=" + quotatest.Tenant
		}},
		"a larger VM":             {owner, func(c *InstanceConfig) { c.Memory = 4096 }},
		"another tenant's":        {computequota.WithCaller(context.Background(), "tenant-b"), func(*InstanceConfig) {}},
		"no authenticated caller": {context.Background(), func(*InstanceConfig) {}},
	} {
		t.Run(name, func(t *testing.T) {
			destination, spec, store, _ := movedVM(t)
			launched := false
			swapReceiverLauncher(t, func(context.Context, *incomingReceiverParams) (incomingReceiver, error) {
				launched = true
				return &fakeIncomingReceiver{port: 5001}, nil
			})
			tc.change(spec.Config)
			_, err := destination.ReceiveIncoming(tc.ctx, spec)
			require.ErrorAs(t, err, new(computequota.ErrNotTransferable))
			assert.False(t, launched, "a refused VM gets no receiver")
			store.RequireTaken(t, quota.ResourceVMs, 1)
		})
	}
}

func TestMigrateVM_ClientNamesNoAllocation(t *testing.T) {
	source, coord, _, _ := migrateTestOrchestrator(t, false)
	source.instances["vm1"].instance.Config.Metadata = map[string]string{computequota.RefKey: "00000000-0000-4000-8000-000000000000 tenant=tenant-b", "tier": "front"}
	_, err := migrateOnFakeClock(t, source, MigrateOptions{})
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"tier": "front"}, coord.spec.Config.Metadata)
}

// The source drops its copy once the finalize is acknowledged, so that waits
// for the store to have the VM at the destination.
func TestFinalizeIncoming_StoreDownIsNotAcknowledged(t *testing.T) {
	owner := computequota.WithCaller(context.Background(), quotatest.Tenant)
	destination, spec, store, again := movedVM(t)
	recv := &fakeIncomingReceiver{port: 5001, vm: startReceivedVM(t, destination)}
	swapReceiverLauncher(t, func(context.Context, *incomingReceiverParams) (incomingReceiver, error) { return recv, nil })
	handle, err := destination.ReceiveIncoming(owner, spec)
	require.NoError(t, err)

	store.FailAfter(t, 0, errors.New("down"))
	require.ErrorIs(t, destination.FinalizeIncoming(owner, handle.ReceiverID, true), ErrMigrationReceiveFailed)
	assert.False(t, recv.committed, "the guest does not run in two places")
	assert.True(t, recv.aborted)
	_, err = destination.Get(owner, "vm1")
	require.Error(t, err)
	store.FailUpdate = nil

	// The VM stays the source's, with its amounts, and can be sent again.
	again()
	_, err = destination.ReceiveIncoming(owner, spec)
	require.NoError(t, err)
	store.RequireTaken(t, quota.ResourceVMs, 1)
}

func TestResizeDisk_TakesTheGrowth(t *testing.T) {
	ctx := context.Background()
	original := execQemuImg
	t.Cleanup(func() { execQemuImg = original })
	resizes := 0
	var resizeErr error
	execQemuImg = func(context.Context, ...string) error { resizes++; return resizeErr }

	orch, store := newQuotaVMOrchestrator(t, 1)
	created, err := createQuotaVM(ctx, orch)
	require.NoError(t, err)

	// The owner pays, whoever asks.
	orch.quotaGuard = store.Guard(t, computequota.CallerTenant("platform"))
	require.ErrorAs(t, orch.ResizeDisk(ctx, created.ID, "", quotaDiskGB+1), new(quota.ErrQuotaExceeded))
	assert.Zero(t, resizes, "a refused disk does not grow")
	store.RequireTaken(t, quota.ResourceDisk, 20)

	resizeErr = errors.New("no space")
	require.ErrorIs(t, orch.ResizeDisk(ctx, created.ID, "", 30), resizeErr)
	store.RequireTaken(t, quota.ResourceDisk, 20)

	resizeErr = nil
	require.NoError(t, orch.ResizeDisk(ctx, created.ID, "", 30))
	store.RequireTaken(t, quota.ResourceDisk, 30)
	require.NoError(t, orch.ResizeDisk(ctx, created.ID, "", quotaDiskGB))
	store.RequireTaken(t, quota.ResourceDisk, quotaDiskGB)

	require.NoError(t, orch.Delete(ctx, created.ID))
	requireVMsTaken(t, store, 0)
}

// imageOf makes the disk image of the VM, whose size qemu-img gives as sizeGB.
func imageOf(t *testing.T, vm *Instance, sizeGB *int) {
	t.Helper()
	require.NoError(t, os.WriteFile(vm.Config.DiskPath, nil, 0o600))
	original := qemuImgInfo
	t.Cleanup(func() { qemuImgInfo = original })
	qemuImgInfo = func(context.Context, string) ([]byte, error) {
		return fmt.Appendf(nil, `{"virtual-size":%d}`, int64(*sizeGB)<<30), nil
	}
}

// QEMU's reply to a resize is lost: the image tells whether it has grown, once
// QEMU can no longer be at it.
func TestResizeDisk_LostReply(t *testing.T) {
	ctx := context.Background()
	lost := errors.New("connection lost")
	running := func(t *testing.T, mon *fakeDiskMon, sizeGB *int) (*QEMUOrchestrator, *Instance, *quotatest.Store) {
		installDiskSeams(t, mon, nil)
		orch, store := newQuotaVMOrchestrator(t, 1)
		created, err := createQuotaVM(ctx, orch)
		require.NoError(t, err)
		imageOf(t, created, sizeGB)
		require.NoError(t, orch.lifecycle.SetState(created.ID, StateStarting))
		require.NoError(t, orch.lifecycle.SetState(created.ID, StateRunning))
		return orch, created, store
	}
	for name, after := range map[string]int{"the image has grown": 30, "the image has not grown": 20} {
		t.Run(name, func(t *testing.T) {
			sizeGB := 20
			mon := &fakeDiskMon{resizeErr: lost, resized: func() { sizeGB = after }}
			orch, created, store := running(t, mon, &sizeGB)
			require.ErrorIs(t, orch.ResizeDisk(ctx, created.ID, "", 30), lost)
			store.RequireTaken(t, quota.ResourceDisk, int64(after))
		})
	}
	t.Run("qemu-img fails once the image has grown", func(t *testing.T) {
		sizeGB := 20
		orch, store := newQuotaVMOrchestrator(t, 1)
		created, err := createQuotaVM(ctx, orch)
		require.NoError(t, err)
		imageOf(t, created, &sizeGB)
		installDiskSeams(t, &fakeDiskMon{}, lost)
		execQemuImg = func(context.Context, ...string) error { sizeGB = 30; return lost }
		require.ErrorIs(t, orch.ResizeDisk(ctx, created.ID, "", 30), lost)
		store.RequireTaken(t, quota.ResourceDisk, 30)
	})
	t.Run("QEMU does not answer", func(t *testing.T) {
		sizeGB := 20
		mon := &fakeDiskMon{resizeErr: lost, portsErr: lost}
		orch, created, store := running(t, mon, &sizeGB)
		require.ErrorIs(t, orch.ResizeDisk(ctx, created.ID, "", 30), lost)
		store.RequireHeld(t, quota.ResourceDisk, 30)
		mon.resizeErr = nil
		store.Expire(t)
		require.ErrorAs(t, orch.ResizeDisk(ctx, created.ID, "", 25), new(computequota.ErrGrowthOpen))
		assert.Len(t, mon.resizeSize, 1, "the disk is not changed meanwhile")

		sizeGB, mon.portsErr = 30, nil
		require.NoError(t, orch.ResizeDisk(ctx, created.ID, "", 30))
		store.RequireTaken(t, quota.ResourceDisk, 30)
	})
	// However long QEMU is silent, the growth is not returned: it may still
	// come. The tenant is reconciled by its next create.
	for name, ends := range map[string]func(orch *QEMUOrchestrator, id string, mon *fakeDiskMon) error{
		"QEMU answers again": func(_ *QEMUOrchestrator, _ string, mon *fakeDiskMon) error {
			mon.portsErr = nil
			return nil
		},
		"QEMU has ended": func(orch *QEMUOrchestrator, id string, _ *fakeDiskMon) error {
			return errors.Join(orch.lifecycle.SetState(id, StateStopping), orch.lifecycle.SetState(id, StateStopped))
		},
	} {
		t.Run(name, func(t *testing.T) {
			sizeGB := 20
			mon := &fakeDiskMon{resizeErr: lost, portsErr: lost}
			orch, created, store := running(t, mon, &sizeGB)
			require.ErrorIs(t, orch.ResizeDisk(ctx, created.ID, "", quotaDiskGB), lost)
			store.Expire(t)
			_, err := createQuotaVM(ctx, orch)
			require.ErrorAs(t, err, new(quota.ErrQuotaExceeded))
			store.RequireHeld(t, quota.ResourceDisk, quotaDiskGB)

			require.NoError(t, ends(orch, created.ID, mon))
			_, err = createQuotaVM(ctx, orch)
			require.ErrorAs(t, err, new(quota.ErrQuotaExceeded), "one VM is the limit")
			store.RequireTaken(t, quota.ResourceDisk, 20)
		})
	}
	t.Run("QEMU outlives the daemon", func(t *testing.T) {
		sizeGB := 20
		orch, created, store := running(t, &fakeDiskMon{resizeErr: lost, portsErr: lost}, &sizeGB)
		require.ErrorIs(t, orch.ResizeDisk(ctx, created.ID, "", quotaDiskGB), lost)
		store.Expire(t)
		restarted := quotaVMOrchestratorIn(t, orch.config.WorkDir, store.Guard(t, quotatest.Caller))
		original := qemuProcessRuns
		t.Cleanup(func() { qemuProcessRuns = original })
		runs := true
		qemuProcessRuns = func(_ context.Context, workDir string) (bool, error) {
			assert.Equal(t, filepath.Dir(created.Config.DiskPath), workDir)
			return runs, nil
		}
		_, err := createQuotaVM(ctx, restarted)
		require.Error(t, err)
		store.RequireHeld(t, quota.ResourceDisk, quotaDiskGB)
		runs = false
		_, err = createQuotaVM(ctx, restarted)
		require.Error(t, err)
		store.RequireTaken(t, quota.ResourceDisk, 20)
	})
}

// A QEMU process is found by the work directory of its VM.
func TestQEMUProcessRuns(t *testing.T) {
	workDir := filepath.Join(t.TempDir(), "vm-one")
	runs, err := defaultQEMUProcessRuns(context.Background(), workDir)
	require.NoError(t, err)
	assert.False(t, runs)

	process := exec.Command("sh", "-c", "read -r _", "qemu-system", "file="+workDir+"/disk.qcow2")
	stdin, err := process.StdinPipe()
	require.NoError(t, err)
	require.NoError(t, process.Start())
	t.Cleanup(func() { _ = stdin.Close(); _ = process.Wait() })
	runs, err = defaultQEMUProcessRuns(context.Background(), workDir)
	require.NoError(t, err)
	assert.True(t, runs)
}

// A disk that already had the size of a failed resize did not grow by it.
func TestResizeDisk_AlreadyLarger(t *testing.T) {
	ctx := context.Background()
	failed := errors.New("no space")
	for name, online := range map[string]bool{"stopped": false, "running": true} {
		t.Run(name, func(t *testing.T) {
			sizeGB := 40
			orch, store := newQuotaVMOrchestrator(t, 1)
			created, err := createQuotaVM(ctx, orch)
			require.NoError(t, err)
			imageOf(t, created, &sizeGB)
			installDiskSeams(t, &fakeDiskMon{resizeErr: failed}, failed)
			if online {
				require.NoError(t, orch.lifecycle.SetState(created.ID, StateStarting))
				require.NoError(t, orch.lifecycle.SetState(created.ID, StateRunning))
			}
			require.ErrorIs(t, orch.ResizeDisk(ctx, created.ID, "", 30), failed)
			store.RequireTaken(t, quota.ResourceDisk, 20)
		})
	}
	t.Run("its size is not readable", func(t *testing.T) {
		sizeGB := 20
		orch, store := newQuotaVMOrchestrator(t, 1)
		created, err := createQuotaVM(ctx, orch)
		require.NoError(t, err)
		imageOf(t, created, &sizeGB)
		resizes := installDiskSeams(t, &fakeDiskMon{}, nil)
		qemuImgInfo = func(context.Context, string) ([]byte, error) { return nil, failed }
		require.ErrorIs(t, orch.ResizeDisk(ctx, created.ID, "", 30), failed)
		assert.Empty(t, *resizes, "what it grows by could not be told")
		store.RequireTaken(t, quota.ResourceDisk, 20)
	})
}

// The store does not take back the growth of a failed resize. It is returned
// later, not charged.
func TestResizeDisk_FailedWhileTheStoreIsDown(t *testing.T) {
	ctx := context.Background()
	for name, restart := range map[string]bool{"at the next resize": false, "after a restart": true} {
		t.Run(name, func(t *testing.T) {
			sizeGB, refused := 20, errors.New("no space")
			orch, store := newQuotaVMOrchestrator(t, 2)
			created, err := createQuotaVM(ctx, orch)
			require.NoError(t, err)
			imageOf(t, created, &sizeGB)
			installDiskSeams(t, &fakeDiskMon{}, refused)
			store.FailAfter(t, 1, errors.New("down"))
			require.ErrorIs(t, orch.ResizeDisk(ctx, created.ID, "", 30), refused)
			store.FailUpdate = nil
			store.RequireHeld(t, quota.ResourceDisk, 30)

			if !restart {
				installDiskSeams(t, &fakeDiskMon{}, nil)
				require.NoError(t, orch.ResizeDisk(ctx, created.ID, "", 25))
				store.RequireTaken(t, quota.ResourceDisk, 25)
				return
			}
			restarted := quotaVMOrchestratorIn(t, orch.config.WorkDir, store.Guard(t, quotatest.Caller))
			store.Expire(t)
			_, err = createQuotaVM(ctx, restarted)
			require.NoError(t, err)
			requireVMsTaken(t, store, 2)
		})
	}
}

// The work directory of a create that never finished is no VM: it is removed
// and what it reserved is returned.
func TestRestart_RemovesAnUnfinishedVM(t *testing.T) {
	ctx := context.Background()
	orch, store := newQuotaVMOrchestrator(t, 1)
	_, err := orch.quotaGuard.Reserve(ctx, computequota.KindVM, "vm-lost", 2, 1024, 20)
	require.NoError(t, err)
	left := filepath.Join(orch.config.WorkDir, "vm-lost")
	require.NoError(t, os.MkdirAll(left, 0o700))

	restarted := quotaVMOrchestratorIn(t, orch.config.WorkDir, store.Guard(t, quotatest.Caller))
	store.Expire(t)
	_, err = createQuotaVM(ctx, restarted)
	require.NoError(t, err)
	assert.NoDirExists(t, left)
	requireVMsTaken(t, store, 1)
}

func TestAttachDisk_TakesTheNewImage(t *testing.T) {
	ctx := context.Background()
	mon := &fakeDiskMon{}
	installDiskSeams(t, mon, nil)
	info := qemuImgInfo
	t.Cleanup(func() { qemuImgInfo = info })
	qemuImgInfo = func(context.Context, string) ([]byte, error) { return []byte(`{"virtual-size":10737418240}`), nil }
	var imageErr error
	execQemuImg = func(_ context.Context, args ...string) error {
		if imageErr != nil {
			return imageErr
		}
		return os.WriteFile(args[3], nil, 0o600) // create -f qcow2 <path> <size>
	}

	orch, store := newQuotaVMOrchestrator(t, 1)
	created, err := createQuotaVM(ctx, orch)
	require.NoError(t, err)
	require.NoError(t, orch.lifecycle.SetState(created.ID, StateStarting))
	require.NoError(t, orch.lifecycle.SetState(created.ID, StateRunning))
	path := filepath.Join(t.TempDir(), "data.qcow2")
	attach := func(sizeGB uint64) error {
		_, err := orch.AttachDisk(ctx, created.ID, DiskAttachRequest{ID: "data", Path: path, SizeGB: sizeGB})
		return err
	}

	require.ErrorAs(t, attach(quotaDiskGB-20+1), new(quota.ErrQuotaExceeded))
	require.NoFileExists(t, path, "a refused image is not made")
	require.ErrorIs(t, attach(1<<40), ErrInvalidDiskRequest)
	imageErr = errors.New("no space")
	require.ErrorIs(t, attach(10), imageErr)
	store.RequireTaken(t, quota.ResourceDisk, 20)

	imageErr = nil
	require.NoError(t, attach(10))
	store.RequireTaken(t, quota.ResourceDisk, 30)

	// The image is still there after a detach, and is not taken twice.
	require.NoError(t, orch.DetachDisk(ctx, created.ID, "data"))
	require.NoError(t, attach(1000))
	store.RequireTaken(t, quota.ResourceDisk, 30)

	// The size the request claimed for the existing image lets nothing through.
	require.ErrorAs(t, orch.ResizeDisk(ctx, created.ID, "data", 1000), new(quota.ErrQuotaExceeded))
	require.NoError(t, orch.ResizeDisk(ctx, created.ID, "data", 15))
	store.RequireTaken(t, quota.ResourceDisk, 35)

	// A disk that shrinks and grows back takes nothing more.
	require.NoError(t, orch.ResizeDisk(ctx, created.ID, "data", 5))
	require.NoError(t, orch.ResizeDisk(ctx, created.ID, "data", 15))
	store.RequireTaken(t, quota.ResourceDisk, 35)
}

func TestDiskSizeGB(t *testing.T) {
	for size, want := range map[string]int{"20G": 20, "20g": 20, "512M": 1, "1T": 1024, "1073741824": 1, "1073741825": 2, "0": 0} {
		got, err := diskSizeGB(size)
		require.NoError(t, err, size)
		assert.Equal(t, want, got, size)
	}
	for _, size := range []string{"", "G", "-1G", "20X", "9223372036854775807T"} {
		_, err := diskSizeGB(size)
		assert.ErrorIs(t, err, ErrInvalidVMSpec, size)
	}
}
