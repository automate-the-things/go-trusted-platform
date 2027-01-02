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
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"

	"github.com/jeremyhahn/go-trusted-platform/pkg/compute"
)

// snapshotNameTagKey correlates an EBS snapshot with its platform snapshot
// name for delete/restore lookup.
const snapshotNameTagKey = "trusted-platform:snapshot-name"

// gibiBytes is the number of bytes in one GiB (EBS reports volume/snapshot
// size in GiB).
const gibiBytes int64 = 1024 * 1024 * 1024

// CreateSnapshot captures an EBS snapshot of the instance's root volume. AWS
// EBS snapshots are crash-consistent disk snapshots; unlike QEMU internal
// snapshots they do not capture live guest memory. See
// docs/compute/cloud-providers.md for the parity notes.
func (o *AWSOrchestrator) CreateSnapshot(ctx context.Context, instanceID, snapshotName string) (*compute.VMSnapshot, error) {
	if instanceID == "" {
		return nil, compute.ErrInvalidInstanceID
	}
	if snapshotName == "" {
		return nil, compute.ErrInvalidSnapshotName
	}

	ec2Inst, err := o.describeInstance(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	volumeID, _, err := rootVolume(ec2Inst)
	if err != nil {
		return nil, err
	}

	out, err := o.client.CreateSnapshot(ctx, &ec2.CreateSnapshotInput{
		VolumeId:    awssdk.String(volumeID),
		Description: awssdk.String("trusted-platform snapshot " + snapshotName + " of " + instanceID),
		TagSpecifications: []ec2types.TagSpecification{{
			ResourceType: ec2types.ResourceTypeSnapshot,
			Tags: append(o.resourceTags(snapshotName, instanceID),
				ec2types.Tag{Key: awssdk.String(snapshotNameTagKey), Value: awssdk.String(snapshotName)}),
		}},
	})
	if err != nil {
		return nil, &APIError{Op: "CreateSnapshot", Err: err}
	}

	snap := &compute.VMSnapshot{
		Name:        snapshotName,
		VMID:        instanceID,
		CreatedAt:   awssdk.ToTime(out.StartTime),
		SizeBytes:   int64(awssdk.ToInt32(out.VolumeSize)) * gibiBytes,
		Description: "ebs snapshot " + awssdk.ToString(out.SnapshotId),
	}
	if snap.CreatedAt.IsZero() {
		snap.CreatedAt = time.Now().UTC()
	}
	o.logger.Infof("Created EBS snapshot %s (%s) of instance %s", awssdk.ToString(out.SnapshotId), snapshotName, instanceID)
	return snap, nil
}

// DeleteSnapshot removes the EBS snapshot correlated with the given name.
func (o *AWSOrchestrator) DeleteSnapshot(ctx context.Context, instanceID, snapshotName string) error {
	if instanceID == "" {
		return compute.ErrInvalidInstanceID
	}
	if snapshotName == "" {
		return compute.ErrInvalidSnapshotName
	}

	snapshotID, err := o.resolveSnapshotID(ctx, instanceID, snapshotName)
	if err != nil {
		return err
	}
	_, err = o.client.DeleteSnapshot(ctx, &ec2.DeleteSnapshotInput{
		SnapshotId: awssdk.String(snapshotID),
	})
	if err != nil {
		return &APIError{Op: "DeleteSnapshot", Err: err}
	}
	o.logger.Infof("Deleted EBS snapshot %s (%s)", snapshotID, snapshotName)
	return nil
}

// ListSnapshots lists all EBS snapshots taken of the instance's volumes.
func (o *AWSOrchestrator) ListSnapshots(ctx context.Context, instanceID string) ([]*compute.VMSnapshot, error) {
	if instanceID == "" {
		return nil, compute.ErrInvalidInstanceID
	}
	out, err := o.client.DescribeSnapshots(ctx, &ec2.DescribeSnapshotsInput{
		Filters: []ec2types.Filter{{
			Name:   awssdk.String("tag:" + vmIDTagKey),
			Values: []string{instanceID},
		}},
	})
	if err != nil {
		return nil, &APIError{Op: "DescribeSnapshots", Err: err}
	}

	snapshots := make([]*compute.VMSnapshot, 0, len(out.Snapshots))
	for i := range out.Snapshots {
		s := out.Snapshots[i]
		snapshots = append(snapshots, &compute.VMSnapshot{
			Name:        tagValue(s.Tags, snapshotNameTagKey),
			VMID:        instanceID,
			CreatedAt:   awssdk.ToTime(s.StartTime),
			SizeBytes:   int64(awssdk.ToInt32(s.VolumeSize)) * gibiBytes,
			Description: "ebs snapshot " + awssdk.ToString(s.SnapshotId),
		})
	}
	return snapshots, nil
}

// RestoreSnapshot restores the instance's root volume from an EBS snapshot.
// EBS restore is not a live operation, so the honest full-parity sequence is:
// create a fresh volume from the snapshot in the instance's availability zone,
// stop the instance, detach the current root volume, attach the fresh one at
// the original root device, and start the instance again. Guest memory is not
// restored (EBS snapshots are disk-only). When a step fails, the start
// included, the instance gets its original root volume and power state back.
func (o *AWSOrchestrator) RestoreSnapshot(ctx context.Context, instanceID, snapshotName string) error {
	if instanceID == "" {
		return compute.ErrInvalidInstanceID
	}
	if snapshotName == "" {
		return compute.ErrInvalidSnapshotName
	}

	snapshotID, err := o.resolveSnapshotID(ctx, instanceID, snapshotName)
	if err != nil {
		return err
	}

	ec2Inst, err := o.describeInstance(ctx, instanceID)
	if err != nil {
		return err
	}
	oldVolumeID, deviceName, err := rootVolume(ec2Inst)
	if err != nil {
		return err
	}
	az := ""
	if ec2Inst.Placement != nil {
		az = awssdk.ToString(ec2Inst.Placement.AvailabilityZone)
	}
	if az == "" {
		return &SentinelCauseError{Sentinel: ErrCapabilityNotSupported, Cause: &compute.MessageError{Msg: "instance has no availability zone; cannot create restore volume"}}
	}

	created, err := o.client.CreateVolume(ctx, &ec2.CreateVolumeInput{
		SnapshotId:       awssdk.String(snapshotID),
		AvailabilityZone: awssdk.String(az),
		TagSpecifications: []ec2types.TagSpecification{{
			ResourceType: ec2types.ResourceTypeVolume,
			Tags:         o.resourceTags(snapshotName+"-restore", instanceID),
		}},
	})
	if err != nil {
		return &APIError{Op: "CreateVolume", Err: err}
	}
	swap := rootVolumeSwap{
		instanceID:  instanceID,
		device:      deviceName,
		oldVolumeID: oldVolumeID,
		newVolumeID: awssdk.ToString(created.VolumeId),
	}
	if err := o.pollVolumeUntil(ctx, swap.newVolumeID, ec2types.VolumeStateAvailable); err != nil {
		return errors.Join(err, o.deleteVolume(context.WithoutCancel(ctx), swap.newVolumeID))
	}
	err = o.swapRootVolume(ctx, &swap)
	if err == nil {
		err = o.startRestored(ctx, instanceID)
	}
	if err != nil {
		wasRunning := ec2Inst.State != nil && ec2Inst.State.Name == ec2types.InstanceStateNameRunning
		return errors.Join(err, o.undoRestore(ctx, swap, wasRunning))
	}

	o.logger.Infof("Restored instance %s root from snapshot %s (new volume %s)", instanceID, snapshotID, swap.newVolumeID)
	return nil
}

// rootVolumeSwap is the replacement of an instance's root volume by a restored
// one, and how far it came.
type rootVolumeSwap struct {
	instanceID  string
	device      string
	oldVolumeID string
	newVolumeID string
	// detachAsked and attachAsked are set before EC2 is asked to detach the
	// old volume and to attach the new one. EC2 may have done either although
	// the call failed.
	detachAsked bool
	attachAsked bool
}

// swapRootVolume stops the instance and replaces its root volume.
func (o *AWSOrchestrator) swapRootVolume(ctx context.Context, swap *rootVolumeSwap) error {
	if _, err := o.client.StopInstances(ctx, &ec2.StopInstancesInput{InstanceIds: []string{swap.instanceID}}); err != nil {
		return &APIError{Op: "StopInstances", Err: err}
	}
	if err := o.pollInstanceUntil(ctx, swap.instanceID, func(n ec2types.InstanceStateName) bool {
		return n == ec2types.InstanceStateNameStopped
	}); err != nil {
		return err
	}
	swap.detachAsked = true
	if err := o.detachVolume(ctx, swap.oldVolumeID); err != nil {
		return err
	}
	swap.attachAsked = true
	return o.attachRootVolume(ctx, "AttachVolume", swap, swap.newVolumeID)
}

// attachRootVolume attaches a volume at the root device; op names the step in
// its error.
func (o *AWSOrchestrator) attachRootVolume(ctx context.Context, op string, swap *rootVolumeSwap, volumeID string) error {
	if _, err := o.client.AttachVolume(ctx, &ec2.AttachVolumeInput{
		VolumeId:   awssdk.String(volumeID),
		InstanceId: awssdk.String(swap.instanceID),
		Device:     awssdk.String(swap.device),
	}); err != nil {
		return &APIError{Op: op, Err: err}
	}
	return nil
}

// detachVolume detaches a volume and waits until it is free.
func (o *AWSOrchestrator) detachVolume(ctx context.Context, volumeID string) error {
	if _, err := o.client.DetachVolume(ctx, &ec2.DetachVolumeInput{VolumeId: awssdk.String(volumeID)}); err != nil {
		return &APIError{Op: "DetachVolume", Err: err}
	}
	return o.pollVolumeUntil(ctx, volumeID, ec2types.VolumeStateAvailable)
}

func (o *AWSOrchestrator) deleteVolume(ctx context.Context, volumeID string) error {
	if _, err := o.client.DeleteVolume(ctx, &ec2.DeleteVolumeInput{VolumeId: awssdk.String(volumeID)}); err != nil {
		return &APIError{Op: "DeleteVolume", Err: err}
	}
	return nil
}

// startRestored starts the instance on its restored volume and waits until it
// runs. The instance's own state decides, not the answer to the call: EC2 may
// start it although the call failed, and may stop it again after it accepted
// the call. A caller that leaves does not end the wait.
func (o *AWSOrchestrator) startRestored(ctx context.Context, instanceID string) error {
	_, startErr := o.client.StartInstances(ctx, &ec2.StartInstancesInput{InstanceIds: []string{instanceID}})
	var state ec2types.InstanceStateName
	starting := false
	err := o.pollInstanceUntil(context.WithoutCancel(ctx), instanceID, func(n ec2types.InstanceStateName) bool {
		state = n
		if n == ec2types.InstanceStateNamePending {
			starting = true
			return false
		}
		return n == ec2types.InstanceStateNameRunning || starting || startErr != nil
	})
	if err == nil && state == ec2types.InstanceStateNameRunning {
		return nil
	}
	if startErr == nil && err == nil {
		startErr = &compute.MessageError{Msg: "the instance stopped while it was starting"}
	}
	if startErr != nil {
		startErr = &APIError{Op: "StartInstances", Err: startErr}
	}
	return errors.Join(startErr, err)
}

// undoRestore gives the instance its original root volume back, removes the
// volume the failed restore made, and starts the instance when start is set.
// It runs to its end when the caller's context is already done, because that
// may be what failed the restore. An instance whose original volume is not
// known to be back is not started.
func (o *AWSOrchestrator) undoRestore(ctx context.Context, swap rootVolumeSwap, start bool) error {
	ctx = context.WithoutCancel(ctx)
	var errs []error
	if err := o.putBackRootVolume(ctx, swap); err != nil {
		errs = append(errs, err)
		start = false
	}
	if err := o.deleteVolume(ctx, swap.newVolumeID); err != nil {
		errs = append(errs, err)
	}
	if start {
		if err := o.startAgain(ctx, swap.instanceID); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// putBackRootVolume makes the original volume the instance's root again. What
// it does follows the attachments EC2 reports once no transition is pending.
func (o *AWSOrchestrator) putBackRootVolume(ctx context.Context, swap rootVolumeSwap) error {
	if !swap.detachAsked {
		return nil
	}
	if err := o.stopSettled(ctx, swap.instanceID); err != nil {
		return err
	}
	if swap.attachAsked {
		attached, err := o.settledAttachment(ctx, swap.newVolumeID, swap.instanceID)
		if err != nil {
			return err
		}
		if attached {
			if err := o.detachVolume(ctx, swap.newVolumeID); err != nil {
				return err
			}
		}
	}
	attached, err := o.settledAttachment(ctx, swap.oldVolumeID, swap.instanceID)
	if err != nil || attached {
		return err
	}
	if err := o.attachRootVolume(ctx, "ReattachVolume", &swap, swap.oldVolumeID); err != nil {
		return err
	}
	return o.pollVolume(ctx, swap.oldVolumeID, func(v ec2types.Volume) bool {
		return attachmentState(v, swap.instanceID) == ec2types.VolumeAttachmentStateAttached
	})
}

// settledPower waits until the instance either runs or is stopped.
func (o *AWSOrchestrator) settledPower(ctx context.Context, instanceID string) (ec2types.InstanceStateName, error) {
	var state ec2types.InstanceStateName
	err := o.pollInstanceUntil(ctx, instanceID, func(n ec2types.InstanceStateName) bool {
		state = n
		return n == ec2types.InstanceStateNameRunning || n == ec2types.InstanceStateNameStopped
	})
	return state, err
}

// stopSettled stops the instance if it runs: a failed start may have started it.
func (o *AWSOrchestrator) stopSettled(ctx context.Context, instanceID string) error {
	state, err := o.settledPower(ctx, instanceID)
	if err != nil || state == ec2types.InstanceStateNameStopped {
		return err
	}
	if _, err := o.client.StopInstances(ctx, &ec2.StopInstancesInput{InstanceIds: []string{instanceID}}); err != nil {
		return &APIError{Op: "StopInstances", Err: err}
	}
	return o.pollInstanceUntil(ctx, instanceID, func(n ec2types.InstanceStateName) bool {
		return n == ec2types.InstanceStateNameStopped
	})
}

// startAgain starts an instance that ran before the restore. EC2 refuses to
// start one that is still stopping, and starting a running one changes nothing.
func (o *AWSOrchestrator) startAgain(ctx context.Context, instanceID string) error {
	if _, err := o.settledPower(ctx, instanceID); err != nil {
		return err
	}
	if _, err := o.client.StartInstances(ctx, &ec2.StartInstancesInput{InstanceIds: []string{instanceID}}); err != nil {
		return &APIError{Op: "StartInstances", Err: err}
	}
	return nil
}

// settledAttachment waits until the volume is neither attaching nor detaching
// and reports whether it is attached to the instance.
func (o *AWSOrchestrator) settledAttachment(ctx context.Context, volumeID, instanceID string) (bool, error) {
	attached := false
	err := o.pollVolume(ctx, volumeID, func(v ec2types.Volume) bool {
		state := attachmentState(v, instanceID)
		attached = state == ec2types.VolumeAttachmentStateAttached
		return attached || state == ec2types.VolumeAttachmentStateDetached
	})
	return attached, err
}

// attachmentState is the state of the volume's attachment to the instance,
// detached when it has none.
func attachmentState(v ec2types.Volume, instanceID string) ec2types.VolumeAttachmentState {
	for _, a := range v.Attachments {
		if awssdk.ToString(a.InstanceId) == instanceID {
			return a.State
		}
	}
	return ec2types.VolumeAttachmentStateDetached
}

// resolveSnapshotID resolves a platform snapshot name to its EBS snapshot ID
// via the correlation tags.
func (o *AWSOrchestrator) resolveSnapshotID(ctx context.Context, instanceID, snapshotName string) (string, error) {
	out, err := o.client.DescribeSnapshots(ctx, &ec2.DescribeSnapshotsInput{
		Filters: []ec2types.Filter{
			{Name: awssdk.String("tag:" + vmIDTagKey), Values: []string{instanceID}},
			{Name: awssdk.String("tag:" + snapshotNameTagKey), Values: []string{snapshotName}},
		},
	})
	if err != nil {
		return "", &APIError{Op: "DescribeSnapshots", Err: err}
	}
	if len(out.Snapshots) == 0 {
		return "", compute.ErrSnapshotNotFound
	}
	return awssdk.ToString(out.Snapshots[0].SnapshotId), nil
}

// pollVolumeUntil polls a volume until its state is want.
func (o *AWSOrchestrator) pollVolumeUntil(ctx context.Context, volumeID string, want ec2types.VolumeState) error {
	return o.pollVolume(ctx, volumeID, func(v ec2types.Volume) bool { return v.State == want })
}

// pollVolume polls a volume on a ticker until done accepts it, ctx is
// cancelled, or the poll timeout elapses.
func (o *AWSOrchestrator) pollVolume(ctx context.Context, volumeID string, done func(ec2types.Volume) bool) error {
	deadline := time.NewTimer(o.pollTimeout)
	defer deadline.Stop()
	ticker := time.NewTicker(o.pollInterval)
	defer ticker.Stop()

	check := func() (bool, error) {
		out, err := o.client.DescribeVolumes(ctx, &ec2.DescribeVolumesInput{VolumeIds: []string{volumeID}})
		if err != nil {
			return false, &APIError{Op: "DescribeVolumes", Err: err}
		}
		if len(out.Volumes) > 0 && done(out.Volumes[0]) {
			return true, nil
		}
		return false, nil
	}

	if done, err := check(); err != nil || done {
		return err
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return ErrWaitTimeout
		case <-ticker.C:
			if done, err := check(); err != nil || done {
				return err
			}
		}
	}
}

// rootVolume returns the volume ID and device name of the instance's root
// EBS volume.
func rootVolume(ec2Inst *ec2types.Instance) (volumeID, deviceName string, err error) {
	root := awssdk.ToString(ec2Inst.RootDeviceName)
	for _, m := range ec2Inst.BlockDeviceMappings {
		if awssdk.ToString(m.DeviceName) == root && m.Ebs != nil {
			return awssdk.ToString(m.Ebs.VolumeId), root, nil
		}
	}
	return "", "", &SentinelCauseError{Sentinel: ErrCapabilityNotSupported, Cause: &compute.MessageError{Msg: "instance has no EBS root volume to snapshot"}}
}
