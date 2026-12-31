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
	status  string
	boot    *computepb.AttachedDisk
	disks   map[string]bool
	failing map[string]bool
}

func newRestoreVM() *restoreVM {
	boot := runningInstance("node-01").Disks[0]
	boot.AutoDelete = ptr(true)
	return &restoreVM{
		status:  statusRunning,
		boot:    boot,
		disks:   map[string]bool{"node-01": true},
		failing: map[string]bool{},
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
			if err := vm.step("StopInstance"); err != nil {
				return err
			}
			vm.status = statusTerminated
			return nil
		},
		startInstance: func(context.Context, string) error {
			if err := vm.step("StartInstance"); err != nil {
				return err
			}
			vm.status = statusRunning
			return nil
		},
		insertDisk: func(_ context.Context, d *computepb.Disk) error {
			if err := vm.step("InsertDisk"); err != nil {
				return err
			}
			vm.disks[d.GetName()] = true
			return nil
		},
		deleteDisk: func(_ context.Context, name string) error {
			delete(vm.disks, name)
			return vm.step("DeleteDisk")
		},
		detachDisk: func(context.Context, string, string) error {
			if err := vm.step("DetachDisk"); err != nil {
				return err
			}
			vm.boot = nil
			return nil
		},
		attachDisk: func(ctx context.Context, _ string, d *computepb.AttachedDisk) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if resourceName(d.GetSource()) != "node-01" {
				if err := vm.step("AttachDisk"); err != nil {
					return err
				}
			} else if err := vm.step("ReattachDisk"); err != nil {
				return err
			}
			vm.boot = d
			return nil
		},
	}
}

// A restore that fails before the restored disk is in place leaves the
// instance as it was: its own boot disk attached, running, no disk left over.
func TestRestoreSnapshot_FailureKeepsOriginalBootDisk(t *testing.T) {
	for _, op := range []string{"InsertDisk", "StopInstance", "DetachDisk", "AttachDisk"} {
		t.Run(op, func(t *testing.T) {
			vm := newRestoreVM()
			vm.failing[op] = true

			err := newTestOrchestrator(t, vm.client()).RestoreSnapshot(context.Background(), "node-01", "backup-1")

			var apiErr *APIError
			if !errors.As(err, &apiErr) || apiErr.Op != op {
				t.Fatalf("err = %v, want an APIError of %s", err, op)
			}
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
		})
	}
}

// The original boot disk goes back even when the caller has given up.
func TestRestoreSnapshot_CancelledCallerKeepsOriginalBootDisk(t *testing.T) {
	vm := newRestoreVM()
	ctx, cancel := context.WithCancel(context.Background())
	client := vm.client()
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
