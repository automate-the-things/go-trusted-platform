//go:build gcpcompute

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

package gcp

import (
	"context"
	"errors"
	"strings"
	"testing"

	computepb "cloud.google.com/go/compute/apiv1/computepb"
	"google.golang.org/api/googleapi"

	"github.com/jeremyhahn/go-trusted-platform/pkg/compute"
)

func TestCreateSnapshot_Happy(t *testing.T) {
	inst := runningInstance("node-01")
	var snappedDisk string
	client := &fakeGCE{
		getInstance: func(context.Context, string) (*computepb.Instance, error) { return inst, nil },
		createDiskSnapshot: func(_ context.Context, diskName string, snap *computepb.Snapshot) (*computepb.Snapshot, error) {
			snappedDisk = diskName
			return &computepb.Snapshot{
				Name:              ptr("backup-1"),
				DiskSizeGb:        ptr(int64(20)),
				CreationTimestamp: ptr("2023-11-14T22:13:20Z"),
			}, nil
		},
	}
	o := newTestOrchestrator(t, client)

	snap, err := o.CreateSnapshot(context.Background(), "node-01", "backup-1")
	if err != nil {
		t.Fatalf("CreateSnapshot: %v", err)
	}
	if snappedDisk != "node-01" {
		t.Errorf("snapped disk = %q, want node-01", snappedDisk)
	}
	if snap.Name != "backup-1" || snap.VMID != "node-01" {
		t.Errorf("snap = %+v", snap)
	}
	if snap.SizeBytes != 20*gibiBytes {
		t.Errorf("size = %d, want %d", snap.SizeBytes, 20*gibiBytes)
	}
}

func TestCreateSnapshot_NoBootDisk(t *testing.T) {
	inst := runningInstance("node-01")
	inst.Disks = nil
	client := &fakeGCE{getInstance: func(context.Context, string) (*computepb.Instance, error) {
		return inst, nil
	}}
	o := newTestOrchestrator(t, client)
	_, err := o.CreateSnapshot(context.Background(), "node-01", "backup-1")
	if err == nil {
		t.Fatal("expected error for instance without boot disk")
	}
}

func TestCreateSnapshot_InvalidName(t *testing.T) {
	o := newTestOrchestrator(t, &fakeGCE{})
	_, err := o.CreateSnapshot(context.Background(), "node-01", "")
	if !errors.Is(err, compute.ErrInvalidSnapshotName) {
		t.Fatalf("err = %v, want ErrInvalidSnapshotName", err)
	}
}

func TestDeleteSnapshot_Happy(t *testing.T) {
	var deleted string
	client := &fakeGCE{
		listSnapshots: func(context.Context, string) ([]*computepb.Snapshot, error) {
			return []*computepb.Snapshot{{
				Name:   ptr("snap-9"),
				Labels: map[string]string{snapNameLabelKey: "backup-1"},
			}}, nil
		},
		deleteSnapshot: func(_ context.Context, name string) error {
			deleted = name
			return nil
		},
	}
	o := newTestOrchestrator(t, client)
	if err := o.DeleteSnapshot(context.Background(), "node-01", "backup-1"); err != nil {
		t.Fatalf("DeleteSnapshot: %v", err)
	}
	if deleted != "snap-9" {
		t.Errorf("deleted = %q, want snap-9", deleted)
	}
}

func TestDeleteSnapshot_NotFound(t *testing.T) {
	client := &fakeGCE{listSnapshots: func(context.Context, string) ([]*computepb.Snapshot, error) {
		return nil, nil
	}}
	o := newTestOrchestrator(t, client)
	err := o.DeleteSnapshot(context.Background(), "node-01", "missing")
	if !errors.Is(err, compute.ErrSnapshotNotFound) {
		t.Fatalf("err = %v, want ErrSnapshotNotFound", err)
	}
}

func TestListSnapshots_Happy(t *testing.T) {
	client := &fakeGCE{listSnapshots: func(context.Context, string) ([]*computepb.Snapshot, error) {
		return []*computepb.Snapshot{
			{Name: ptr("snap-1"), DiskSizeGb: ptr(int64(10)), Labels: map[string]string{snapNameLabelKey: "a"}},
			{Name: ptr("snap-2"), DiskSizeGb: ptr(int64(30)), Labels: map[string]string{snapNameLabelKey: "b"}},
		}, nil
	}}
	o := newTestOrchestrator(t, client)
	snaps, err := o.ListSnapshots(context.Background(), "node-01")
	if err != nil {
		t.Fatalf("ListSnapshots: %v", err)
	}
	if len(snaps) != 2 {
		t.Fatalf("len = %d, want 2", len(snaps))
	}
	if snaps[0].Name != "a" || snaps[1].SizeBytes != 30*gibiBytes {
		t.Errorf("snaps = %+v", snaps)
	}
}

func TestListSnapshots_InvalidInstanceID(t *testing.T) {
	o := newTestOrchestrator(t, &fakeGCE{})
	_, err := o.ListSnapshots(context.Background(), "")
	if !errors.Is(err, compute.ErrInvalidInstanceID) {
		t.Fatalf("err = %v, want ErrInvalidInstanceID", err)
	}
}

func TestRestoreSnapshot_FullSequence(t *testing.T) {
	// Instance is already TERMINATED so the stop wait resolves immediately.
	inst := runningInstance("node-01")
	inst.Status = ptr(statusTerminated)

	var detached, inserted, attached, started bool
	client := &fakeGCE{
		listSnapshots: func(context.Context, string) ([]*computepb.Snapshot, error) {
			return []*computepb.Snapshot{{
				Name:   ptr("snap-1"),
				Labels: map[string]string{snapNameLabelKey: "backup-1"},
			}}, nil
		},
		getInstance:  func(context.Context, string) (*computepb.Instance, error) { return inst, nil },
		stopInstance: func(context.Context, string) error { return nil },
		detachDisk: func(context.Context, string, string) error {
			detached = true
			return nil
		},
		insertDisk: func(_ context.Context, d *computepb.Disk) error {
			inserted = true
			if d.GetSourceSnapshot() == "" {
				t.Error("expected source snapshot on restore disk")
			}
			return nil
		},
		attachDisk: func(_ context.Context, _ string, d *computepb.AttachedDisk) error {
			attached = true
			if !d.GetBoot() {
				t.Error("restore disk must be attached as boot")
			}
			return nil
		},
		startInstance: func(context.Context, string) error {
			started = true
			return nil
		},
	}
	o := newTestOrchestrator(t, client)

	if err := o.RestoreSnapshot(context.Background(), "node-01", "backup-1"); err != nil {
		t.Fatalf("RestoreSnapshot: %v", err)
	}
	if !detached || !inserted || !attached || !started {
		t.Fatalf("sequence incomplete: detached=%v inserted=%v attached=%v started=%v", detached, inserted, attached, started)
	}
}

func TestRestoreSnapshot_SnapshotNotFound(t *testing.T) {
	client := &fakeGCE{listSnapshots: func(context.Context, string) ([]*computepb.Snapshot, error) {
		return nil, nil
	}}
	o := newTestOrchestrator(t, client)
	err := o.RestoreSnapshot(context.Background(), "node-01", "missing")
	if !errors.Is(err, compute.ErrSnapshotNotFound) {
		t.Fatalf("err = %v, want ErrSnapshotNotFound", err)
	}
}

// errRestoreStep is the failure a restore test injects into one GCE call.
var errRestoreStep = errors.New("restore step refused")

// restoreVM is a GCE instance whose power state and boot disk follow the calls
// a restore makes, so a test can see what a failed restore leaves behind.
type restoreVM struct {
	status string
	boot   *computepb.AttachedDisk
	// disks maps each disk to its description.
	disks map[string]string
	// failing calls do nothing and fail. Of an interrupted call GCE accepted
	// the operation, the caller left, and it takes effect when it is waited
	// for. A lost call takes effect and fails without an operation.
	failing     map[string]bool
	interrupted map[string]bool
	lost        map[string]bool
}

func newRestoreVM() *restoreVM {
	boot := runningInstance("node-01").Disks[0]
	boot.AutoDelete = ptr(true)
	return &restoreVM{
		status:      statusRunning,
		boot:        boot,
		disks:       map[string]string{"node-01": ""},
		failing:     map[string]bool{},
		interrupted: map[string]bool{},
		lost:        map[string]bool{},
	}
}

// do runs the call op, whose operation has the given effect.
func (vm *restoreVM) do(op string, effect func()) error {
	switch {
	case vm.failing[op]:
		return errRestoreStep
	case vm.interrupted[op]:
		delete(vm.interrupted, op)
		ended := false
		return &operationError{
			wait: func(ctx context.Context) error {
				if err := ctx.Err(); err != nil {
					return err
				}
				effect()
				ended = true
				return nil
			},
			done: func() bool { return ended },
			err:  context.Canceled,
		}
	}
	effect()
	if vm.lost[op] {
		return errRestoreStep
	}
	return nil
}

// assertUntouched checks that a failed restore left the running instance as it
// was: its own boot disk attached, running, no disk left over.
func (vm *restoreVM) assertUntouched(t *testing.T) {
	t.Helper()
	if vm.boot == nil || resourceName(vm.boot.GetSource()) != "node-01" {
		t.Fatalf("boot disk = %v, want the original disk node-01", vm.boot)
	}
	if !vm.boot.GetBoot() || !vm.boot.GetAutoDelete() || vm.boot.GetDeviceName() != "persistent-disk-0" {
		t.Errorf("boot disk = %v, want the original attachment", vm.boot)
	}
	if vm.status != statusRunning {
		t.Errorf("status = %s, want %s", vm.status, statusRunning)
	}
	if len(vm.disks) != 1 {
		t.Errorf("disks = %v, want only the original", vm.disks)
	}
}

func (vm *restoreVM) step(op string) error {
	if vm.failing[op] {
		return errRestoreStep
	}
	return nil
}

func (vm *restoreVM) client() *fakeGCE {
	return &fakeGCE{
		listSnapshots: func(context.Context, string) ([]*computepb.Snapshot, error) {
			return []*computepb.Snapshot{{Name: ptr("snap-1")}}, nil
		},
		getInstance: func(context.Context, string) (*computepb.Instance, error) {
			inst := runningInstance("node-01")
			inst.Status = ptr(vm.status)
			inst.Disks = nil
			if vm.boot != nil {
				inst.Disks = []*computepb.AttachedDisk{vm.boot}
			}
			return inst, nil
		},
		stopInstance: func(context.Context, string) error {
			return vm.do("StopInstance", func() { vm.status = statusTerminated })
		},
		startInstance: func(context.Context, string) error {
			if vm.boot == nil {
				return errors.New("the instance has no boot disk")
			}
			op := "StartInstance"
			if resourceName(vm.boot.GetSource()) == "node-01" {
				op = "StartAgain"
			}
			return vm.do(op, func() { vm.status = statusRunning })
		},
		insertDisk: func(_ context.Context, d *computepb.Disk) error {
			if _, ok := vm.disks[d.GetName()]; ok {
				return errors.New("disk exists")
			}
			return vm.do("InsertDisk", func() { vm.disks[d.GetName()] = d.GetDescription() })
		},
		getDisk: func(_ context.Context, name string) (*computepb.Disk, error) {
			if err := vm.step("GetDisk"); err != nil {
				return nil, err
			}
			description, ok := vm.disks[name]
			if !ok {
				return nil, &googleapi.Error{Code: 404}
			}
			return &computepb.Disk{Name: ptr(name), Description: ptr(description)}, nil
		},
		deleteDisk: func(_ context.Context, name string) error {
			if vm.boot != nil && resourceName(vm.boot.GetSource()) == name {
				return errors.New("disk in use")
			}
			delete(vm.disks, name)
			return vm.step("DeleteDisk")
		},
		detachDisk: func(context.Context, string, string) error {
			if vm.status != statusTerminated {
				return errors.New("boot disk detached from an instance that is not stopped")
			}
			return vm.do("DetachDisk", func() { vm.boot = nil })
		},
		attachDisk: func(ctx context.Context, _ string, d *computepb.AttachedDisk) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if vm.boot != nil {
				return errors.New("the instance has a boot disk")
			}
			op := "AttachDisk"
			if resourceName(d.GetSource()) == "node-01" {
				op = "ReattachDisk"
			}
			return vm.do(op, func() { vm.boot = d })
		},
	}
}

// A restore that fails leaves the instance as it was, the start on the restored
// disk included.
func TestRestoreSnapshot_FailureKeepsOriginalBootDisk(t *testing.T) {
	for _, op := range []string{"InsertDisk", "StopInstance", "DetachDisk", "AttachDisk", "StartInstance"} {
		t.Run(op, func(t *testing.T) {
			vm := newRestoreVM()
			vm.failing[op] = true

			err := newTestOrchestrator(t, vm.client()).RestoreSnapshot(context.Background(), "node-01", "backup-1")

			var apiErr *APIError
			if !errors.As(err, &apiErr) || apiErr.Op != op {
				t.Fatalf("err = %v, want an APIError of %s", err, op)
			}
			vm.assertUntouched(t)
		})
	}
}

// An operation GCE accepted takes effect after its caller has left, and so can
// a call whose answer was lost. The rollback waits for it before it decides.
func TestRestoreSnapshot_InterruptedStepKeepsOriginalBootDisk(t *testing.T) {
	for _, op := range []string{"InsertDisk", "StopInstance", "DetachDisk", "AttachDisk"} {
		for name, set := range map[string]func(*restoreVM){
			"interrupted": func(vm *restoreVM) { vm.interrupted[op] = true },
			"lost":        func(vm *restoreVM) { vm.lost[op] = true },
		} {
			t.Run(op+" "+name, func(t *testing.T) {
				vm := newRestoreVM()
				set(vm)
				client := vm.client()
				// Only the restore's own call fails: the rollback detaches too.
				if attach := client.attachDisk; op == "DetachDisk" {
					client.attachDisk = func(ctx context.Context, instance string, d *computepb.AttachedDisk) error {
						delete(vm.lost, op)
						return attach(ctx, instance, d)
					}
				}

				err := newTestOrchestrator(t, client).RestoreSnapshot(context.Background(), "node-01", "backup-1")

				var apiErr *APIError
				if !errors.As(err, &apiErr) || apiErr.Op != op {
					t.Fatalf("err = %v, want an APIError of %s", err, op)
				}
				vm.assertUntouched(t)
			})
		}
	}
}

// A start that took effect restored the instance, whatever the call answered.
func TestRestoreSnapshot_InterruptedStartIsARestore(t *testing.T) {
	vm := newRestoreVM()
	vm.interrupted["StartInstance"] = true

	if err := newTestOrchestrator(t, vm.client()).RestoreSnapshot(context.Background(), "node-01", "backup-1"); err != nil {
		t.Fatalf("RestoreSnapshot: %v", err)
	}
	if resourceName(vm.boot.GetSource()) != "node-01-restore" || vm.status != statusRunning {
		t.Errorf("boot disk = %v, status = %s, want the restored disk running", vm.boot, vm.status)
	}
}

// A disk of the same name that this restore did not make stays.
func TestRestoreSnapshot_KeepsTheDiskOfAnEarlierRestore(t *testing.T) {
	vm := newRestoreVM()
	vm.disks["node-01-restore"] = "trusted-platform restore earlier"

	if err := newTestOrchestrator(t, vm.client()).RestoreSnapshot(context.Background(), "node-01", "backup-1"); err == nil {
		t.Fatal("expected the insert failure")
	}
	if _, ok := vm.disks["node-01-restore"]; !ok {
		t.Error("the disk of an earlier restore was deleted")
	}
}

// A disk whose maker cannot be read is not deleted, and the error says so.
func TestRestoreSnapshot_ReportsAnUnknownDisk(t *testing.T) {
	vm := newRestoreVM()
	vm.lost["InsertDisk"] = true
	vm.failing["GetDisk"] = true

	err := newTestOrchestrator(t, vm.client()).RestoreSnapshot(context.Background(), "node-01", "backup-1")

	if err == nil || !strings.Contains(err.Error(), "GetDisk") {
		t.Fatalf("err = %v, want it to name GetDisk", err)
	}
	if len(vm.disks) != 2 {
		t.Errorf("disks = %v, want the unknown disk kept", vm.disks)
	}
}

// A disk that something else put in the original's place is not detached, even
// one that has the name of the original or of the restored disk.
func TestRestoreSnapshot_ThirdDiskIsAConflict(t *testing.T) {
	for _, name := range []string{"node-01", "node-01-restore", "other"} {
		t.Run(name, func(t *testing.T) {
			vm := newRestoreVM()
			client := vm.client()
			third := &computepb.AttachedDisk{
				Boot: ptr(true), DeviceName: ptr("persistent-disk-0"),
				Source: ptr("projects/another/zones/us-east1-b/disks/" + name),
			}
			client.attachDisk = func(context.Context, string, *computepb.AttachedDisk) error {
				vm.boot = third
				return errRestoreStep
			}

			err := newTestOrchestrator(t, client).RestoreSnapshot(context.Background(), "node-01", "backup-1")

			var conflict *BootDiskConflictError
			if !errors.As(err, &conflict) || conflict.Disk != third.GetSource() {
				t.Fatalf("err = %v, want a conflict with %s", err, third.GetSource())
			}
			if vm.boot != third {
				t.Errorf("boot disk = %v, want the third disk left attached", vm.boot)
			}
			if vm.status != statusTerminated {
				t.Errorf("status = %s: the instance was started on another disk", vm.status)
			}
		})
	}
}

// An instance that runs on the restored disk is stopped before the disk is
// taken from it.
func TestUndoRestore_StopsAnInstanceThatRuns(t *testing.T) {
	vm := newRestoreVM()
	before := runningInstance("node-01")
	before.Disks = []*computepb.AttachedDisk{vm.boot}
	o := newTestOrchestrator(t, vm.client())
	vm.disks["node-01-restore"] = ""
	vm.boot = &computepb.AttachedDisk{
		Boot: ptr(true), DeviceName: ptr("persistent-disk-0"), Source: ptr(o.diskSource("node-01-restore")),
	}

	if err := o.undoRestore(context.Background(), "node-01", before, "node-01-restore", errRestoreStep); err != nil {
		t.Fatalf("undoRestore: %v", err)
	}
	vm.assertUntouched(t)
}

// An operation that does not end in time leaves the instance alone: nothing
// shows what it will still do.
func TestUndoRestore_ReportsAnOperationThatDoesNotEnd(t *testing.T) {
	vm := newRestoreVM()
	client := vm.client()
	client.attachDisk = func(context.Context, string, *computepb.AttachedDisk) error {
		t.Error("a disk was attached beside a pending operation")
		return nil
	}
	pending := &operationError{
		wait: func(context.Context) error { return errRestoreStep },
		done: func() bool { return false },
		err:  context.Canceled,
	}

	err := newTestOrchestrator(t, client).undoRestore(
		context.Background(), "node-01", runningInstance("node-01"), "node-01-restore", &APIError{Op: "DetachDisk", Err: pending})

	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Op != "WaitOperation" {
		t.Fatalf("err = %v, want the unfinished wait", err)
	}
}

// The original boot disk goes back even when the caller has given up.
func TestRestoreSnapshot_CancelledCallerKeepsOriginalBootDisk(t *testing.T) {
	vm := newRestoreVM()
	ctx, cancel := context.WithCancel(context.Background())
	client := vm.client()
	vm.interrupted["DetachDisk"] = true
	detach := client.detachDisk
	client.detachDisk = func(ctx context.Context, instance, device string) error {
		defer cancel()
		return detach(ctx, instance, device)
	}

	err := newTestOrchestrator(t, client).RestoreSnapshot(ctx, "node-01", "backup-1")

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if vm.boot == nil || resourceName(vm.boot.GetSource()) != "node-01" {
		t.Fatalf("boot disk = %v, want the original disk node-01", vm.boot)
	}
}

// A stopped instance stays stopped when its restore fails.
func TestRestoreSnapshot_FailureKeepsAStoppedInstanceStopped(t *testing.T) {
	vm := newRestoreVM()
	vm.status = statusTerminated
	vm.failing["AttachDisk"] = true

	if err := newTestOrchestrator(t, vm.client()).RestoreSnapshot(context.Background(), "node-01", "backup-1"); err == nil {
		t.Fatal("expected the attach failure")
	}
	if vm.status != statusTerminated {
		t.Errorf("status = %s, want %s", vm.status, statusTerminated)
	}
}

// When the original disk cannot go back either, the error names both failures.
func TestRestoreSnapshot_ReportsAFailedReattach(t *testing.T) {
	vm := newRestoreVM()
	for _, op := range []string{"AttachDisk", "ReattachDisk", "DeleteDisk"} {
		vm.failing[op] = true
	}

	err := newTestOrchestrator(t, vm.client()).RestoreSnapshot(context.Background(), "node-01", "backup-1")

	if !errors.Is(err, errRestoreStep) {
		t.Fatalf("err = %v, want %v", err, errRestoreStep)
	}
	for _, op := range []string{"AttachDisk", "ReattachDisk", "DeleteDisk"} {
		if !strings.Contains(err.Error(), op) {
			t.Errorf("err = %v, want it to name %s", err, op)
		}
	}
	if vm.status != statusTerminated {
		t.Errorf("status = %s: an instance without a boot disk was started", vm.status)
	}
}
