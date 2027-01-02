//go:build azurecompute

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

package azure

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	armcompute "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6"

	"github.com/jeremyhahn/go-trusted-platform/pkg/compute"
)

// gibiBytes is the number of bytes in one GiB (Azure reports disk/snapshot size
// in GiB).
const gibiBytes int64 = 1024 * 1024 * 1024

const (
	// restoreTagKey tags the disk of a restore with the attempt that made it.
	restoreTagKey = "trusted-platform-restore-id"

	// maxDiskNameLength is the longest name Azure allows a managed disk.
	maxDiskNameLength = 80
)

// CreateSnapshot captures a managed-disk snapshot of the VM's OS disk. Azure
// snapshots are crash-consistent disk snapshots; unlike QEMU internal snapshots
// they do not capture live guest memory. See docs/compute/cloud-providers.md
// for the parity notes.
func (o *AzureOrchestrator) CreateSnapshot(ctx context.Context, instanceID, snapshotName string) (*compute.VMSnapshot, error) {
	if instanceID == "" {
		return nil, compute.ErrInvalidInstanceID
	}
	if snapshotName == "" {
		return nil, compute.ErrInvalidSnapshotName
	}

	azVM, err := o.describeVM(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	diskID, err := osDiskID(azVM)
	if err != nil {
		return nil, err
	}

	azSnapName := azureSnapshotName(instanceID, snapshotName)
	params := armcompute.Snapshot{
		Location: to.Ptr(o.azure.Location),
		Tags:     o.snapshotTags(snapshotName, instanceID),
		Properties: &armcompute.SnapshotProperties{
			CreationData: &armcompute.CreationData{
				CreateOption:     to.Ptr(armcompute.DiskCreateOptionCopy),
				SourceResourceID: to.Ptr(diskID),
			},
		},
	}
	created, err := o.client.CreateSnapshot(ctx, azSnapName, params)
	if err != nil {
		return nil, &APIError{Op: "CreateSnapshot", Err: err}
	}

	snap := &compute.VMSnapshot{
		Name:        snapshotName,
		VMID:        instanceID,
		CreatedAt:   snapshotTime(created),
		SizeBytes:   snapshotSizeBytes(created),
		Description: "azure snapshot " + derefStr(created.Name),
	}
	o.logger.Infof("Created Azure snapshot %s (%s) of VM %s", derefStr(created.Name), snapshotName, instanceID)
	return snap, nil
}

// DeleteSnapshot removes the snapshot correlated with the given name.
func (o *AzureOrchestrator) DeleteSnapshot(ctx context.Context, instanceID, snapshotName string) error {
	if instanceID == "" {
		return compute.ErrInvalidInstanceID
	}
	if snapshotName == "" {
		return compute.ErrInvalidSnapshotName
	}

	azSnapName, err := o.resolveSnapshotName(ctx, instanceID, snapshotName)
	if err != nil {
		return err
	}
	if err := o.client.DeleteSnapshot(ctx, azSnapName); err != nil {
		return &APIError{Op: "DeleteSnapshot", Err: err}
	}
	o.logger.Infof("Deleted Azure snapshot %s (%s)", azSnapName, snapshotName)
	return nil
}

// ListSnapshots lists all snapshots taken of the VM's disks.
func (o *AzureOrchestrator) ListSnapshots(ctx context.Context, instanceID string) ([]*compute.VMSnapshot, error) {
	if instanceID == "" {
		return nil, compute.ErrInvalidInstanceID
	}
	azSnaps, err := o.client.ListSnapshots(ctx)
	if err != nil {
		return nil, &APIError{Op: "ListSnapshots", Err: err}
	}
	snapshots := make([]*compute.VMSnapshot, 0)
	for _, s := range azSnaps {
		if tagValue(s.Tags, vmIDTagKey) != instanceID {
			continue
		}
		name := tagValue(s.Tags, snapNameTagKey)
		if name == "" {
			name = derefStr(s.Name)
		}
		snapshots = append(snapshots, &compute.VMSnapshot{
			Name:        name,
			VMID:        instanceID,
			CreatedAt:   snapshotTime(s),
			SizeBytes:   snapshotSizeBytes(s),
			Description: "azure snapshot " + derefStr(s.Name),
		})
	}
	return snapshots, nil
}

// RestoreSnapshot restores the VM's OS disk from a snapshot. Azure restore is
// not a live operation, so the honest full-parity sequence is: deallocate the
// VM, create a fresh managed disk from the snapshot, swap the VM's OS disk to
// the new disk via an update, and start the VM again. Guest memory is not
// restored (disk snapshots are disk-only).
//
// The new disk has a name and a tag of its own for each call, so calls that
// overlap do not touch each other's disks.
//
// When a step fails, the VM gets its earlier OS disk back, the new disk is
// deleted and a VM that ran is started again, also when ctx has ended. The error
// holds the failure and each clean-up step that failed.
func (o *AzureOrchestrator) RestoreSnapshot(ctx context.Context, instanceID, snapshotName string) error {
	if instanceID == "" {
		return compute.ErrInvalidInstanceID
	}
	if snapshotName == "" {
		return compute.ErrInvalidSnapshotName
	}

	azSnapName, err := o.resolveSnapshotName(ctx, instanceID, snapshotName)
	if err != nil {
		return err
	}
	snap, err := o.snapshotByName(ctx, instanceID, snapshotName)
	if err != nil {
		return err
	}
	snapshotID := derefStr(snap.ID)
	undo, err := o.planRestoreUndo(ctx, instanceID, azSnapName)
	if err != nil {
		return err
	}

	// 1. Deallocate the VM and wait for it to reach the deallocated state.
	if err := o.deallocateAndWait(ctx, instanceID); err != nil {
		return undo.run(ctx, err)
	}

	// 2. Create a fresh managed disk from the snapshot in the VM's location.
	tags := o.resourceTags(undo.diskName, instanceID)
	tags[restoreTagKey] = to.Ptr(undo.attempt)
	diskParams := armcompute.Disk{
		Location: to.Ptr(o.azure.Location),
		Tags:     tags,
		Properties: &armcompute.DiskProperties{
			CreationData: &armcompute.CreationData{
				CreateOption:     to.Ptr(armcompute.DiskCreateOptionCopy),
				SourceResourceID: to.Ptr(snapshotID),
			},
		},
	}
	undo.deleteDisk = true
	newDisk, err := o.client.CreateDisk(ctx, undo.diskName, diskParams)
	if err != nil {
		return undo.run(ctx, &APIError{Op: "CreateDisk", Err: err})
	}

	// 3. Swap the VM's OS disk to the restored disk and start it.
	undo.newDiskID = derefStr(newDisk.ID)
	if err := o.attachOSDisk(ctx, instanceID, undo.newDiskID); err != nil {
		return undo.run(ctx, err)
	}
	if err := o.client.StartVM(ctx, instanceID); err != nil {
		return undo.run(ctx, &APIError{Op: "StartVM", Err: err})
	}

	o.logger.Infof("Restored VM %s OS disk from snapshot %s (new disk %s)", instanceID, azSnapName, derefStr(newDisk.Name))
	return nil
}

// deallocateAndWait deallocates the VM and waits until its disks can be swapped.
func (o *AzureOrchestrator) deallocateAndWait(ctx context.Context, instanceID string) error {
	if err := o.client.DeallocateVM(ctx, instanceID); err != nil {
		return &APIError{Op: "DeallocateVM", Err: err}
	}
	return o.pollPowerUntil(ctx, instanceID, func(state string) bool {
		return state == powerStateDeallocated || state == powerStateStopped
	})
}

// attachOSDisk makes the managed disk with the ID the VM's OS disk.
func (o *AzureOrchestrator) attachOSDisk(ctx context.Context, instanceID, diskID string) error {
	update := armcompute.VirtualMachineUpdate{
		Properties: &armcompute.VirtualMachineProperties{
			StorageProfile: &armcompute.StorageProfile{
				OSDisk: &armcompute.OSDisk{
					CreateOption: to.Ptr(armcompute.DiskCreateOptionTypesAttach),
					ManagedDisk:  &armcompute.ManagedDiskParameters{ID: to.Ptr(diskID)},
				},
			},
		},
	}
	if _, err := o.client.UpdateVM(ctx, instanceID, update); err != nil {
		return &APIError{Op: "UpdateVM", Err: err}
	}
	return nil
}

// restoreDiskAPI is what a restore needs of a client to clean up after itself.
type restoreDiskAPI interface {
	// GetDisk returns the managed disk with the name.
	GetDisk(ctx context.Context, name string) (*armcompute.Disk, error)

	// DeleteDisk deletes the managed disk with the name and waits for it.
	DeleteDisk(ctx context.Context, name string) error
}

var _ restoreDiskAPI = (*armClients)(nil)

// GetDisk implements restoreDiskAPI.
func (c *armClients) GetDisk(ctx context.Context, name string) (*armcompute.Disk, error) {
	resp, err := c.disks.Get(ctx, c.resourceGroup, name, nil)
	if err != nil {
		return nil, err
	}
	return &resp.Disk, nil
}

// DeleteDisk implements restoreDiskAPI.
func (c *armClients) DeleteDisk(ctx context.Context, name string) error {
	poller, err := c.disks.BeginDelete(ctx, c.resourceGroup, name, nil)
	if err != nil {
		return err
	}
	_, err = poller.PollUntilDone(ctx, nil)
	return err
}

// restoreUndo puts a VM back after a restore that failed.
type restoreUndo struct {
	o          *AzureOrchestrator
	disks      restoreDiskAPI
	instanceID string

	// attempt identifies this call. The new disk has it in its name and in its
	// restoreTagKey tag.
	attempt  string
	diskName string

	// originalDiskID is the OS disk the VM had before the restore.
	originalDiskID string

	// deleteDisk is set once the restore may have made the disk.
	deleteDisk bool

	// newDiskID is the ID of the new disk, set once the VM may have it.
	newDiskID string

	// startVM is set when the VM ran before the restore.
	startVM bool
}

// planRestoreUndo finds out what a failed restore has to put back. It changes
// nothing. A VM whose power state Azure does not give is refused, because a
// failed restore could not tell whether to start it again.
func (o *AzureOrchestrator) planRestoreUndo(ctx context.Context, instanceID, azSnapName string) (*restoreUndo, error) {
	disks, ok := o.client.(restoreDiskAPI)
	if !ok {
		return nil, &SentinelCauseError{Sentinel: ErrCapabilityNotSupported, Cause: &compute.MessageError{Msg: "the client cannot delete the disk of a failed restore"}}
	}
	azVM, err := o.describeVM(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	originalDiskID, err := osDiskID(azVM)
	if err != nil {
		return nil, err
	}
	state, err := o.powerState(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	startVM := false
	switch state {
	case powerStateRunning, powerStateStarting:
		startVM = true
	case powerStateStopping, powerStateStopped, powerStateDeallocating, powerStateDeallocated:
	default:
		return nil, &SentinelCauseError{Sentinel: compute.ErrInvalidState, Cause: &compute.MessageError{Msg: "Azure does not give the power state of VM " + instanceID}}
	}
	attempt := strings.ToLower(rand.Text())
	return &restoreUndo{
		o:              o,
		disks:          disks,
		instanceID:     instanceID,
		attempt:        attempt,
		diskName:       restoreDiskName(azSnapName, attempt),
		originalDiskID: originalDiskID,
		startVM:        startVM,
	}, nil
}

// restoreDiskName names the disk of one restore. A long snapshot name is cut,
// never the attempt.
func restoreDiskName(azSnapName, attempt string) string {
	suffix := "-restore-" + attempt
	return azSnapName[:min(len(azSnapName), maxDiskNameLength-len(suffix))] + suffix
}

// run waits for the operation that was interrupted, gives the VM its original OS
// disk, deletes the new disk and starts a VM that ran. It returns cause joined
// with the steps that failed. Each step has its own deadline and goes on when
// ctx has ended. When the VM does not settle nothing is changed, because a step
// could then race the operation that is still in progress.
func (u *restoreUndo) run(ctx context.Context, cause error) error {
	errs := []error{cause}
	step := func(op string, do func(context.Context) error) bool {
		stepCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), u.o.pollTimeout)
		defer cancel()
		err := do(stepCtx)
		if err != nil {
			errs = append(errs, &APIError{Op: op, Err: err})
		}
		return err == nil
	}
	if !step("wait for the VM to settle", u.settleVM) {
		if u.deleteDisk {
			errs = append(errs, &compute.MessageError{Msg: "the VM was not put back and disk " + u.diskName + " was not deleted"})
		}
		return errors.Join(errs...)
	}
	detached := u.newDiskID == "" || step("put the OS disk back", u.putDiskBack)
	if u.deleteDisk && detached {
		step("DeleteDisk", u.deleteNewDisk)
	}
	if u.startVM {
		step("StartVM", func(ctx context.Context) error { return u.o.client.StartVM(ctx, u.instanceID) })
	}
	return errors.Join(errs...)
}

// settleVM waits until no operation on the VM is in progress. A wait that ended
// with its caller leaves the operation running in Azure. A read that fails is
// tried again until ctx ends.
func (u *restoreUndo) settleVM(ctx context.Context) error {
	return u.poll(ctx, func() (bool, error) {
		view, err := u.o.client.InstanceView(ctx, u.instanceID)
		return err == nil && vmIsSettled(view), err
	})
}

// vmIsSettled reports whether the view has a lasting power state and no
// operation in progress.
func vmIsSettled(view *armcompute.VirtualMachineInstanceView) bool {
	if view == nil {
		return false
	}
	settled := false
	for _, status := range view.Statuses {
		switch code := strings.ToLower(derefStr(status.Code)); code {
		case "provisioningstate/creating", "provisioningstate/updating", "provisioningstate/deleting", "provisioningstate/migrating":
			return false
		case strings.ToLower(powerStatePrefix) + powerStateRunning,
			strings.ToLower(powerStatePrefix) + powerStateStopped,
			strings.ToLower(powerStatePrefix) + powerStateDeallocated:
			settled = true
		}
	}
	return settled
}

// putDiskBack gives the VM its original OS disk when it has the new one. A disk
// that another operation attached stays.
func (u *restoreUndo) putDiskBack(ctx context.Context) error {
	azVM, err := u.o.describeVM(ctx, u.instanceID)
	if err != nil {
		return err
	}
	current, err := osDiskID(azVM)
	if err != nil {
		return err
	}
	if !strings.EqualFold(current, u.newDiskID) {
		return nil
	}
	// The start that failed can have left the VM running.
	if err := u.o.deallocateAndWait(ctx, u.instanceID); err != nil {
		return err
	}
	return u.o.attachOSDisk(ctx, u.instanceID, u.originalDiskID)
}

// deleteNewDisk waits for the creation of the new disk to end and deletes the
// disk if this restore made it.
func (u *restoreUndo) deleteNewDisk(ctx context.Context) error {
	var disk *armcompute.Disk
	if err := u.poll(ctx, func() (bool, error) {
		var err error
		if disk, err = u.disks.GetDisk(ctx, u.diskName); err != nil {
			return diskIsMissing(err), err
		}
		return disk.Properties == nil || !strings.EqualFold(derefStr(disk.Properties.ProvisioningState), "creating") &&
			!strings.EqualFold(derefStr(disk.Properties.ProvisioningState), "updating"), nil
	}); err != nil {
		return err
	}
	if disk == nil {
		return nil
	}
	if tagValue(disk.Tags, restoreTagKey) != u.attempt {
		return &compute.MessageError{Msg: "disk " + u.diskName + " was made by another operation and is kept"}
	}
	if err := u.disks.DeleteDisk(ctx, u.diskName); !diskIsMissing(err) {
		return err
	}
	return nil
}

// poll calls done until it reports true or ctx ends. The error then holds the
// last failure of done.
func (u *restoreUndo) poll(ctx context.Context, done func() (bool, error)) error {
	ticker := time.NewTicker(u.o.pollInterval)
	defer ticker.Stop()
	for {
		ok, err := done()
		if ok {
			return nil
		}
		select {
		case <-ctx.Done():
			if err == nil {
				err = ctx.Err()
			}
			return &SentinelCauseError{Sentinel: ErrWaitTimeout, Cause: err}
		case <-ticker.C:
		}
	}
}

// diskIsMissing reports whether Azure answered that there is no such disk. It
// goes by the status code alone: a text that holds "404" proves nothing, and a
// disk taken for a missing one could be deleted.
func diskIsMissing(err error) bool {
	var respErr *azcore.ResponseError
	return errors.As(err, &respErr) && respErr.StatusCode == http.StatusNotFound
}

// resolveSnapshotName resolves a platform snapshot name to its Azure snapshot
// name via the correlation tags.
func (o *AzureOrchestrator) resolveSnapshotName(ctx context.Context, instanceID, snapshotName string) (string, error) {
	snap, err := o.snapshotByName(ctx, instanceID, snapshotName)
	if err != nil {
		return "", err
	}
	return derefStr(snap.Name), nil
}

// snapshotByName returns the Azure snapshot resource whose correlation tags
// match the instance and platform snapshot name.
func (o *AzureOrchestrator) snapshotByName(ctx context.Context, instanceID, snapshotName string) (*armcompute.Snapshot, error) {
	azSnaps, err := o.client.ListSnapshots(ctx)
	if err != nil {
		return nil, &APIError{Op: "ListSnapshots", Err: err}
	}
	for _, s := range azSnaps {
		if tagValue(s.Tags, vmIDTagKey) == instanceID && tagValue(s.Tags, snapNameTagKey) == snapshotName {
			return s, nil
		}
	}
	return nil, compute.ErrSnapshotNotFound
}

// snapshotTags returns the tag set applied to a snapshot for correlation.
func (o *AzureOrchestrator) snapshotTags(snapshotName, instanceID string) map[string]*string {
	tags := o.resourceTags(snapshotName, instanceID)
	tags[snapNameTagKey] = to.Ptr(snapshotName)
	return tags
}

// osDiskID returns the resource ID of the VM's OS managed disk.
func osDiskID(azVM *armcompute.VirtualMachine) (string, error) {
	if azVM.Properties != nil &&
		azVM.Properties.StorageProfile != nil &&
		azVM.Properties.StorageProfile.OSDisk != nil &&
		azVM.Properties.StorageProfile.OSDisk.ManagedDisk != nil {
		if id := derefStr(azVM.Properties.StorageProfile.OSDisk.ManagedDisk.ID); id != "" {
			return id, nil
		}
	}
	return "", &SentinelCauseError{Sentinel: ErrCapabilityNotSupported, Cause: &compute.MessageError{Msg: "VM has no managed OS disk to snapshot"}}
}

// azureSnapshotName derives a deterministic, Azure-valid snapshot resource name
// from the instance ID and platform snapshot name.
func azureSnapshotName(instanceID, snapshotName string) string {
	return instanceID + "-" + snapshotName
}

// snapshotTime returns the snapshot creation time, defaulting to now.
func snapshotTime(s *armcompute.Snapshot) time.Time {
	if s != nil && s.Properties != nil && s.Properties.TimeCreated != nil {
		return s.Properties.TimeCreated.UTC()
	}
	return time.Now().UTC()
}

// snapshotSizeBytes returns the snapshot disk size in bytes, or 0 when unknown.
func snapshotSizeBytes(s *armcompute.Snapshot) int64 {
	if s != nil && s.Properties != nil && s.Properties.DiskSizeGB != nil {
		return int64(*s.Properties.DiskSizeGB) * gibiBytes
	}
	return 0
}
