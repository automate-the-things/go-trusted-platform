//go:build awscompute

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

package aws

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"

	"github.com/jeremyhahn/go-trusted-platform/pkg/compute"
)

func TestCreateSnapshot_Happy(t *testing.T) {
	inst := runningInstance("i-1")
	var snappedVolume string
	client := &fakeEC2{
		describeInstances: func(context.Context, *ec2.DescribeInstancesInput) (*ec2.DescribeInstancesOutput, error) {
			return describeOutput(inst), nil
		},
		createSnapshot: func(_ context.Context, in *ec2.CreateSnapshotInput) (*ec2.CreateSnapshotOutput, error) {
			snappedVolume = awssdk.ToString(in.VolumeId)
			return &ec2.CreateSnapshotOutput{
				SnapshotId: awssdk.String("snap-1"),
				StartTime:  awssdk.Time(time.Unix(1700000000, 0).UTC()),
				VolumeSize: awssdk.Int32(20),
			}, nil
		},
	}
	o := newTestOrchestrator(t, client)

	snap, err := o.CreateSnapshot(context.Background(), "i-1", "backup-1")
	if err != nil {
		t.Fatalf("CreateSnapshot: %v", err)
	}
	if snappedVolume != "vol-root" {
		t.Errorf("snapped volume = %q, want vol-root", snappedVolume)
	}
	if snap.Name != "backup-1" || snap.VMID != "i-1" {
		t.Errorf("snap = %+v", snap)
	}
	if snap.SizeBytes != 20*gibiBytes {
		t.Errorf("size = %d, want %d", snap.SizeBytes, 20*gibiBytes)
	}
}

func TestCreateSnapshot_NoRootVolume(t *testing.T) {
	inst := runningInstance("i-1")
	inst.BlockDeviceMappings = nil
	client := &fakeEC2{describeInstances: func(context.Context, *ec2.DescribeInstancesInput) (*ec2.DescribeInstancesOutput, error) {
		return describeOutput(inst), nil
	}}
	o := newTestOrchestrator(t, client)
	_, err := o.CreateSnapshot(context.Background(), "i-1", "backup-1")
	if err == nil {
		t.Fatal("expected error for instance without root volume")
	}
}

func TestCreateSnapshot_InvalidName(t *testing.T) {
	o := newTestOrchestrator(t, &fakeEC2{})
	_, err := o.CreateSnapshot(context.Background(), "i-1", "")
	if !errors.Is(err, compute.ErrInvalidSnapshotName) {
		t.Fatalf("err = %v, want ErrInvalidSnapshotName", err)
	}
}

func TestDeleteSnapshot_Happy(t *testing.T) {
	var deleted string
	client := &fakeEC2{
		describeSnapshots: func(context.Context, *ec2.DescribeSnapshotsInput) (*ec2.DescribeSnapshotsOutput, error) {
			return &ec2.DescribeSnapshotsOutput{Snapshots: []ec2types.Snapshot{{
				SnapshotId: awssdk.String("snap-9"),
				Tags: []ec2types.Tag{
					{Key: awssdk.String(snapshotNameTagKey), Value: awssdk.String("backup-1")},
				},
			}}}, nil
		},
		deleteSnapshot: func(_ context.Context, in *ec2.DeleteSnapshotInput) (*ec2.DeleteSnapshotOutput, error) {
			deleted = awssdk.ToString(in.SnapshotId)
			return &ec2.DeleteSnapshotOutput{}, nil
		},
	}
	o := newTestOrchestrator(t, client)
	if err := o.DeleteSnapshot(context.Background(), "i-1", "backup-1"); err != nil {
		t.Fatalf("DeleteSnapshot: %v", err)
	}
	if deleted != "snap-9" {
		t.Errorf("deleted = %q, want snap-9", deleted)
	}
}

func TestDeleteSnapshot_NotFound(t *testing.T) {
	client := &fakeEC2{describeSnapshots: func(context.Context, *ec2.DescribeSnapshotsInput) (*ec2.DescribeSnapshotsOutput, error) {
		return &ec2.DescribeSnapshotsOutput{}, nil
	}}
	o := newTestOrchestrator(t, client)
	err := o.DeleteSnapshot(context.Background(), "i-1", "missing")
	if !errors.Is(err, compute.ErrSnapshotNotFound) {
		t.Fatalf("err = %v, want ErrSnapshotNotFound", err)
	}
}

func TestListSnapshots_Happy(t *testing.T) {
	client := &fakeEC2{describeSnapshots: func(context.Context, *ec2.DescribeSnapshotsInput) (*ec2.DescribeSnapshotsOutput, error) {
		return &ec2.DescribeSnapshotsOutput{Snapshots: []ec2types.Snapshot{
			{SnapshotId: awssdk.String("snap-1"), VolumeSize: awssdk.Int32(10), StartTime: awssdk.Time(time.Now()), Tags: []ec2types.Tag{{Key: awssdk.String(snapshotNameTagKey), Value: awssdk.String("a")}}},
			{SnapshotId: awssdk.String("snap-2"), VolumeSize: awssdk.Int32(30), StartTime: awssdk.Time(time.Now()), Tags: []ec2types.Tag{{Key: awssdk.String(snapshotNameTagKey), Value: awssdk.String("b")}}},
		}}, nil
	}}
	o := newTestOrchestrator(t, client)
	snaps, err := o.ListSnapshots(context.Background(), "i-1")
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
	o := newTestOrchestrator(t, &fakeEC2{})
	_, err := o.ListSnapshots(context.Background(), "")
	if !errors.Is(err, compute.ErrInvalidInstanceID) {
		t.Fatalf("err = %v, want ErrInvalidInstanceID", err)
	}
}

func TestRestoreSnapshot_FullSequence(t *testing.T) {
	// Instance is already stopped so the stop wait resolves immediately.
	inst := runningInstance("i-1")
	inst.State = &ec2types.InstanceState{Name: ec2types.InstanceStateNameStopped}

	var (
		detached, created, attached, started bool
	)
	client := &fakeEC2{
		describeSnapshots: func(context.Context, *ec2.DescribeSnapshotsInput) (*ec2.DescribeSnapshotsOutput, error) {
			return &ec2.DescribeSnapshotsOutput{Snapshots: []ec2types.Snapshot{{
				SnapshotId: awssdk.String("snap-1"),
				Tags:       []ec2types.Tag{{Key: awssdk.String(snapshotNameTagKey), Value: awssdk.String("backup-1")}},
			}}}, nil
		},
		describeInstances: func(context.Context, *ec2.DescribeInstancesInput) (*ec2.DescribeInstancesOutput, error) {
			return describeOutput(inst), nil
		},
		detachVolume: func(context.Context, *ec2.DetachVolumeInput) (*ec2.DetachVolumeOutput, error) {
			detached = true
			return &ec2.DetachVolumeOutput{}, nil
		},
		describeVolumes: func(context.Context, *ec2.DescribeVolumesInput) (*ec2.DescribeVolumesOutput, error) {
			return &ec2.DescribeVolumesOutput{Volumes: []ec2types.Volume{{State: ec2types.VolumeStateAvailable}}}, nil
		},
		createVolume: func(context.Context, *ec2.CreateVolumeInput) (*ec2.CreateVolumeOutput, error) {
			created = true
			return &ec2.CreateVolumeOutput{VolumeId: awssdk.String("vol-new")}, nil
		},
		attachVolume: func(_ context.Context, in *ec2.AttachVolumeInput) (*ec2.AttachVolumeOutput, error) {
			attached = true
			if awssdk.ToString(in.VolumeId) != "vol-new" {
				t.Errorf("attach volume = %q", awssdk.ToString(in.VolumeId))
			}
			return &ec2.AttachVolumeOutput{}, nil
		},
		startInstances: func(context.Context, *ec2.StartInstancesInput) (*ec2.StartInstancesOutput, error) {
			started = true
			return &ec2.StartInstancesOutput{}, nil
		},
	}
	o := newTestOrchestrator(t, client)

	if err := o.RestoreSnapshot(context.Background(), "i-1", "backup-1"); err != nil {
		t.Fatalf("RestoreSnapshot: %v", err)
	}
	if !detached || !created || !attached || !started {
		t.Fatalf("sequence incomplete: detached=%v created=%v attached=%v started=%v", detached, created, attached, started)
	}
}

func TestRestoreSnapshot_SnapshotNotFound(t *testing.T) {
	client := &fakeEC2{describeSnapshots: func(context.Context, *ec2.DescribeSnapshotsInput) (*ec2.DescribeSnapshotsOutput, error) {
		return &ec2.DescribeSnapshotsOutput{}, nil
	}}
	o := newTestOrchestrator(t, client)
	err := o.RestoreSnapshot(context.Background(), "i-1", "missing")
	if !errors.Is(err, compute.ErrSnapshotNotFound) {
		t.Fatalf("err = %v, want ErrSnapshotNotFound", err)
	}
}

func TestCreateSnapshot_Failures(t *testing.T) {
	ctx := context.Background()
	if _, err := newTestOrchestrator(t, &fakeEC2{}).CreateSnapshot(ctx, "", "s"); !errors.Is(err, compute.ErrInvalidInstanceID) {
		t.Fatalf("err = %v, want ErrInvalidInstanceID", err)
	}
	_, err := newTestOrchestrator(t, describeFails(errFakeAPI{})).CreateSnapshot(ctx, "i-1", "s")
	assertAPIError(t, err, "DescribeInstances")

	fake := &fakeEC2{
		describeInstances: func(context.Context, *ec2.DescribeInstancesInput) (*ec2.DescribeInstancesOutput, error) {
			return describeOutput(runningInstance("i-1")), nil
		},
		createSnapshot: func(context.Context, *ec2.CreateSnapshotInput) (*ec2.CreateSnapshotOutput, error) {
			return nil, errFakeAPI{}
		},
	}
	_, err = newTestOrchestrator(t, fake).CreateSnapshot(ctx, "i-1", "s")
	assertAPIError(t, err, "CreateSnapshot")
}

func TestCreateSnapshot_ZeroStartTimeDefaultsToNow(t *testing.T) {
	before := time.Now().UTC()
	fake := &fakeEC2{
		describeInstances: func(context.Context, *ec2.DescribeInstancesInput) (*ec2.DescribeInstancesOutput, error) {
			return describeOutput(runningInstance("i-1")), nil
		},
		createSnapshot: func(context.Context, *ec2.CreateSnapshotInput) (*ec2.CreateSnapshotOutput, error) {
			return &ec2.CreateSnapshotOutput{SnapshotId: awssdk.String("snap-1"), VolumeSize: awssdk.Int32(2)}, nil
		},
	}
	snap, err := newTestOrchestrator(t, fake).CreateSnapshot(context.Background(), "i-1", "s")
	if err != nil {
		t.Fatalf("CreateSnapshot: %v", err)
	}
	if snap.CreatedAt.Before(before) {
		t.Fatalf("CreatedAt = %v, want now or later than %v", snap.CreatedAt, before)
	}
	if snap.SizeBytes != 2*gibiBytes {
		t.Fatalf("SizeBytes = %d, want 2 GiB", snap.SizeBytes)
	}
}

func TestDeleteListSnapshot_Failures(t *testing.T) {
	ctx := context.Background()
	o := newTestOrchestrator(t, &fakeEC2{})
	if err := o.DeleteSnapshot(ctx, "", "s"); !errors.Is(err, compute.ErrInvalidInstanceID) {
		t.Fatalf("err = %v, want ErrInvalidInstanceID", err)
	}
	if err := o.DeleteSnapshot(ctx, "i-1", ""); !errors.Is(err, compute.ErrInvalidSnapshotName) {
		t.Fatalf("err = %v, want ErrInvalidSnapshotName", err)
	}

	describeErr := newTestOrchestrator(t, &fakeEC2{describeSnapshots: func(context.Context, *ec2.DescribeSnapshotsInput) (*ec2.DescribeSnapshotsOutput, error) {
		return nil, errFakeAPI{}
	}})
	assertAPIError(t, describeErr.DeleteSnapshot(ctx, "i-1", "s"), "DescribeSnapshots")
	_, err := describeErr.ListSnapshots(ctx, "i-1")
	assertAPIError(t, err, "DescribeSnapshots")

	deleteErr := newTestOrchestrator(t, &fakeEC2{
		describeSnapshots: func(context.Context, *ec2.DescribeSnapshotsInput) (*ec2.DescribeSnapshotsOutput, error) {
			return &ec2.DescribeSnapshotsOutput{Snapshots: []ec2types.Snapshot{{SnapshotId: awssdk.String("snap-1")}}}, nil
		},
		deleteSnapshot: func(context.Context, *ec2.DeleteSnapshotInput) (*ec2.DeleteSnapshotOutput, error) {
			return nil, errFakeAPI{}
		},
	})
	assertAPIError(t, deleteErr.DeleteSnapshot(ctx, "i-1", "s"), "DeleteSnapshot")
}

// restoreFake returns a fake on which every RestoreSnapshot step succeeds:
// the snapshot resolves, the instance reports stopped and every volume
// reports available.
func restoreFake() *fakeEC2 {
	stopped := runningInstance("i-1")
	stopped.State = &ec2types.InstanceState{Name: ec2types.InstanceStateNameStopped}
	return &fakeEC2{
		describeSnapshots: func(context.Context, *ec2.DescribeSnapshotsInput) (*ec2.DescribeSnapshotsOutput, error) {
			return &ec2.DescribeSnapshotsOutput{Snapshots: []ec2types.Snapshot{{SnapshotId: awssdk.String("snap-1")}}}, nil
		},
		describeInstances: func(context.Context, *ec2.DescribeInstancesInput) (*ec2.DescribeInstancesOutput, error) {
			return describeOutput(stopped), nil
		},
		describeVolumes: func(context.Context, *ec2.DescribeVolumesInput) (*ec2.DescribeVolumesOutput, error) {
			return &ec2.DescribeVolumesOutput{Volumes: []ec2types.Volume{{State: ec2types.VolumeStateAvailable}}}, nil
		},
		createVolume: func(context.Context, *ec2.CreateVolumeInput) (*ec2.CreateVolumeOutput, error) {
			return &ec2.CreateVolumeOutput{VolumeId: awssdk.String("vol-new")}, nil
		},
	}
}

func TestRestoreSnapshot_StepFailures(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(f *fakeEC2)
		op     string
	}{
		{"DescribeSnapshots", func(f *fakeEC2) {
			f.describeSnapshots = func(context.Context, *ec2.DescribeSnapshotsInput) (*ec2.DescribeSnapshotsOutput, error) {
				return nil, errFakeAPI{}
			}
		}, "DescribeSnapshots"},
		{"DescribeInstances", func(f *fakeEC2) {
			f.describeInstances = func(context.Context, *ec2.DescribeInstancesInput) (*ec2.DescribeInstancesOutput, error) {
				return nil, errFakeAPI{}
			}
		}, "DescribeInstances"},
		{"StopInstances", func(f *fakeEC2) {
			f.stopInstances = func(context.Context, *ec2.StopInstancesInput) (*ec2.StopInstancesOutput, error) {
				return nil, errFakeAPI{}
			}
		}, "StopInstances"},
		{"DetachVolume", func(f *fakeEC2) {
			f.detachVolume = func(context.Context, *ec2.DetachVolumeInput) (*ec2.DetachVolumeOutput, error) {
				return nil, errFakeAPI{}
			}
		}, "DetachVolume"},
		{"DescribeVolumes", func(f *fakeEC2) {
			f.describeVolumes = func(context.Context, *ec2.DescribeVolumesInput) (*ec2.DescribeVolumesOutput, error) {
				return nil, errFakeAPI{}
			}
		}, "DescribeVolumes"},
		{"CreateVolume", func(f *fakeEC2) {
			f.createVolume = func(context.Context, *ec2.CreateVolumeInput) (*ec2.CreateVolumeOutput, error) {
				return nil, errFakeAPI{}
			}
		}, "CreateVolume"},
		{"AttachVolume", func(f *fakeEC2) {
			f.attachVolume = func(context.Context, *ec2.AttachVolumeInput) (*ec2.AttachVolumeOutput, error) {
				return nil, errFakeAPI{}
			}
		}, "AttachVolume"},
		{"StartInstances", func(f *fakeEC2) {
			f.startInstances = func(context.Context, *ec2.StartInstancesInput) (*ec2.StartInstancesOutput, error) {
				return nil, errFakeAPI{}
			}
		}, "StartInstances"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := restoreFake()
			tc.mutate(fake)
			err := newTestOrchestrator(t, fake).RestoreSnapshot(context.Background(), "i-1", "s")
			assertAPIError(t, err, tc.op)
		})
	}
}

// restoreVM is an EC2 instance whose power state and root volume follow the
// calls a restore makes, so a test can see what a failed restore leaves behind.
type restoreVM struct {
	state   ec2types.InstanceStateName
	root    string
	volumes map[string]ec2types.VolumeState
	failing map[string]bool
}

func newRestoreVM() *restoreVM {
	return &restoreVM{
		state:   ec2types.InstanceStateNameRunning,
		root:    "vol-root",
		volumes: map[string]ec2types.VolumeState{"vol-root": ec2types.VolumeStateInUse},
		failing: map[string]bool{},
	}
}

func (vm *restoreVM) step(op string) error {
	if vm.failing[op] {
		return errFakeAPI{}
	}
	return nil
}

func (vm *restoreVM) client() *fakeEC2 {
	f := restoreFake()
	f.describeInstances = func(context.Context, *ec2.DescribeInstancesInput) (*ec2.DescribeInstancesOutput, error) {
		inst := runningInstance("i-1")
		inst.State = &ec2types.InstanceState{Name: vm.state}
		if vm.root == "" {
			inst.BlockDeviceMappings = nil
		} else {
			inst.BlockDeviceMappings[0].Ebs.VolumeId = awssdk.String(vm.root)
		}
		return describeOutput(inst), nil
	}
	f.stopInstances = func(context.Context, *ec2.StopInstancesInput) (*ec2.StopInstancesOutput, error) {
		if err := vm.step("StopInstances"); err != nil {
			return nil, err
		}
		vm.state = ec2types.InstanceStateNameStopped
		return &ec2.StopInstancesOutput{}, nil
	}
	f.startInstances = func(context.Context, *ec2.StartInstancesInput) (*ec2.StartInstancesOutput, error) {
		if err := vm.step("StartInstances"); err != nil {
			return nil, err
		}
		vm.state = ec2types.InstanceStateNameRunning
		return &ec2.StartInstancesOutput{}, nil
	}
	f.createVolume = func(context.Context, *ec2.CreateVolumeInput) (*ec2.CreateVolumeOutput, error) {
		if err := vm.step("CreateVolume"); err != nil {
			return nil, err
		}
		vm.volumes["vol-new"] = ec2types.VolumeStateAvailable
		return &ec2.CreateVolumeOutput{VolumeId: awssdk.String("vol-new")}, nil
	}
	f.deleteVolume = func(_ context.Context, in *ec2.DeleteVolumeInput) (*ec2.DeleteVolumeOutput, error) {
		if err := vm.step("DeleteVolume"); err != nil {
			return nil, err
		}
		delete(vm.volumes, awssdk.ToString(in.VolumeId))
		return &ec2.DeleteVolumeOutput{}, nil
	}
	f.describeVolumes = func(_ context.Context, in *ec2.DescribeVolumesInput) (*ec2.DescribeVolumesOutput, error) {
		if in.VolumeIds[0] == "vol-new" {
			if err := vm.step("DescribeVolumes"); err != nil {
				return nil, err
			}
		}
		return &ec2.DescribeVolumesOutput{Volumes: []ec2types.Volume{{State: vm.volumes[in.VolumeIds[0]]}}}, nil
	}
	f.detachVolume = func(_ context.Context, in *ec2.DetachVolumeInput) (*ec2.DetachVolumeOutput, error) {
		if err := vm.step("DetachVolume"); err != nil {
			return nil, err
		}
		vm.volumes[awssdk.ToString(in.VolumeId)] = ec2types.VolumeStateAvailable
		vm.root = ""
		return &ec2.DetachVolumeOutput{}, nil
	}
	f.attachVolume = func(ctx context.Context, in *ec2.AttachVolumeInput) (*ec2.AttachVolumeOutput, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		id, op := awssdk.ToString(in.VolumeId), "AttachVolume"
		if id == "vol-root" {
			op = "ReattachVolume"
		}
		if err := vm.step(op); err != nil {
			return nil, err
		}
		if awssdk.ToString(in.Device) != "/dev/xvda" {
			return nil, errors.New("volume attached beside the root device")
		}
		vm.volumes[id] = ec2types.VolumeStateInUse
		vm.root = id
		return &ec2.AttachVolumeOutput{}, nil
	}
	return f
}

// A restore that fails before the restored volume is in place leaves the
// instance as it was: its own root volume attached, running, no volume left
// over.
func TestRestoreSnapshot_FailureReattachesTheRootVolume(t *testing.T) {
	for _, op := range []string{"CreateVolume", "DescribeVolumes", "StopInstances", "DetachVolume", "AttachVolume"} {
		t.Run(op, func(t *testing.T) {
			vm := newRestoreVM()
			vm.failing[op] = true

			err := newTestOrchestrator(t, vm.client()).RestoreSnapshot(context.Background(), "i-1", "s")

			assertAPIError(t, err, op)
			if vm.root != "vol-root" {
				t.Fatalf("root volume = %q, want the original vol-root", vm.root)
			}
			if vm.state != ec2types.InstanceStateNameRunning {
				t.Errorf("state = %s, want running", vm.state)
			}
			if len(vm.volumes) != 1 {
				t.Errorf("volumes = %v, want only the original", vm.volumes)
			}
		})
	}
}

// The original root volume goes back even when the caller has given up.
func TestRestoreSnapshot_CancelledCallerKeepsTheRootVolume(t *testing.T) {
	vm := newRestoreVM()
	ctx, cancel := context.WithCancel(context.Background())
	client := vm.client()
	detach := client.detachVolume
	client.detachVolume = func(ctx context.Context, in *ec2.DetachVolumeInput) (*ec2.DetachVolumeOutput, error) {
		defer cancel()
		return detach(ctx, in)
	}

	err := newTestOrchestrator(t, client).RestoreSnapshot(ctx, "i-1", "s")

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if vm.root != "vol-root" {
		t.Fatalf("root volume = %q, want the original vol-root", vm.root)
	}
}

// A stopped instance stays stopped when its restore fails.
func TestRestoreSnapshot_FailureKeepsAStoppedInstanceStopped(t *testing.T) {
	vm := newRestoreVM()
	vm.state = ec2types.InstanceStateNameStopped
	vm.failing["AttachVolume"] = true

	assertAPIError(t, newTestOrchestrator(t, vm.client()).RestoreSnapshot(context.Background(), "i-1", "s"), "AttachVolume")
	if vm.state != ec2types.InstanceStateNameStopped {
		t.Errorf("state = %s, want stopped", vm.state)
	}
}

// When the original volume cannot go back either, the error names both
// failures.
func TestRestoreSnapshot_ReportsAFailedReattach(t *testing.T) {
	vm := newRestoreVM()
	ops := []string{"AttachVolume", "ReattachVolume", "DeleteVolume"}
	for _, op := range ops {
		vm.failing[op] = true
	}

	err := newTestOrchestrator(t, vm.client()).RestoreSnapshot(context.Background(), "i-1", "s")

	assertAPIError(t, err, "AttachVolume")
	for _, op := range ops {
		if !strings.Contains(err.Error(), op) {
			t.Errorf("err = %v, want it to name %s", err, op)
		}
	}
	if vm.state != ec2types.InstanceStateNameStopped {
		t.Errorf("state = %s: an instance without a root volume was started", vm.state)
	}
}

func TestRestoreSnapshot_PreconditionFailures(t *testing.T) {
	ctx := context.Background()
	o := newTestOrchestrator(t, restoreFake())
	if err := o.RestoreSnapshot(ctx, "", "s"); !errors.Is(err, compute.ErrInvalidInstanceID) {
		t.Fatalf("err = %v, want ErrInvalidInstanceID", err)
	}
	if err := o.RestoreSnapshot(ctx, "i-1", ""); !errors.Is(err, compute.ErrInvalidSnapshotName) {
		t.Fatalf("err = %v, want ErrInvalidSnapshotName", err)
	}

	instanceWith := func(inst ec2types.Instance) *fakeEC2 {
		f := restoreFake()
		f.describeInstances = func(context.Context, *ec2.DescribeInstancesInput) (*ec2.DescribeInstancesOutput, error) {
			return describeOutput(inst), nil
		}
		return f
	}
	noRoot := runningInstance("i-1")
	noRoot.BlockDeviceMappings = nil
	noAZ := runningInstance("i-1")
	noAZ.Placement = nil
	for name, inst := range map[string]ec2types.Instance{"no root volume": noRoot, "no availability zone": noAZ} {
		t.Run(name, func(t *testing.T) {
			err := newTestOrchestrator(t, instanceWith(inst)).RestoreSnapshot(ctx, "i-1", "s")
			if !errors.Is(err, ErrCapabilityNotSupported) {
				t.Fatalf("err = %v, want ErrCapabilityNotSupported", err)
			}
		})
	}

	t.Run("instance never stops", func(t *testing.T) {
		o := newTestOrchestrator(t, instanceWith(runningInstance("i-1")))
		o.pollTimeout = 5 * time.Millisecond
		if err := o.RestoreSnapshot(ctx, "i-1", "s"); !errors.Is(err, ErrWaitTimeout) {
			t.Fatalf("err = %v, want ErrWaitTimeout", err)
		}
	})
}

func TestPollVolumeUntil(t *testing.T) {
	inUse := &fakeEC2{describeVolumes: func(context.Context, *ec2.DescribeVolumesInput) (*ec2.DescribeVolumesOutput, error) {
		return &ec2.DescribeVolumesOutput{Volumes: []ec2types.Volume{{State: ec2types.VolumeStateInUse}}}, nil
	}}

	t.Run("timeout", func(t *testing.T) {
		o := newTestOrchestrator(t, inUse)
		o.pollTimeout = 5 * time.Millisecond
		if err := o.pollVolumeUntil(context.Background(), "vol-1", ec2types.VolumeStateAvailable); !errors.Is(err, ErrWaitTimeout) {
			t.Fatalf("err = %v, want ErrWaitTimeout", err)
		}
	})

	t.Run("context cancelled", func(t *testing.T) {
		o := newTestOrchestrator(t, inUse)
		o.pollInterval = time.Hour
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := o.pollVolumeUntil(ctx, "vol-1", ec2types.VolumeStateAvailable); !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
	})

	t.Run("reaches state on a later tick", func(t *testing.T) {
		calls := 0
		o := newTestOrchestrator(t, &fakeEC2{describeVolumes: func(context.Context, *ec2.DescribeVolumesInput) (*ec2.DescribeVolumesOutput, error) {
			calls++
			state := ec2types.VolumeStateInUse
			if calls > 1 {
				state = ec2types.VolumeStateAvailable
			}
			return &ec2.DescribeVolumesOutput{Volumes: []ec2types.Volume{{State: state}}}, nil
		}})
		if err := o.pollVolumeUntil(context.Background(), "vol-1", ec2types.VolumeStateAvailable); err != nil {
			t.Fatalf("pollVolumeUntil: %v", err)
		}
		if calls < 2 {
			t.Fatalf("DescribeVolumes calls = %d, want at least 2", calls)
		}
	})
}
