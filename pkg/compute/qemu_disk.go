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
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/internal/computequota"
	"github.com/jeremyhahn/go-trusted-platform/pkg/qemu"
)

// bytesPerGiB is the multiplier used to translate gibibyte disk sizes into the
// byte counts QMP block_resize expects.
const bytesPerGiB int64 = 1 << 30

// imageInfoTimeout bounds one look at a disk image.
const imageInfoTimeout = 10 * time.Second

// monitorAskTimeout bounds the wait for a QEMU that may have stopped answering.
const monitorAskTimeout = 5 * time.Second

// diskMonitorOps abstracts the QMP disk-management surface the orchestrator
// uses so tests can inject a fake QMP seam.
type diskMonitorOps interface {
	BlockdevAddQcow2(ctx context.Context, nodeName, filename string) error
	RootPortsInUse(ctx context.Context) ([]string, error)
	AddVirtioBlkDevice(ctx context.Context, deviceID, nodeName, rootPort string) error
	DeviceDel(ctx context.Context, deviceID string) error
	BlockdevDel(ctx context.Context, nodeName string) error
	BlockResize(ctx context.Context, nodeName, device string, sizeBytes int64) error
}

// Compile-time proof that the real monitor satisfies the disk seam.
var _ diskMonitorOps = (*qemu.Monitor)(nil)

// Seams for disk management. They are package-level function variables so unit
// tests can substitute host primitives without a real VM.
var (
	// vmDiskMonitorFor returns the QMP disk operations for an instance.
	vmDiskMonitorFor = defaultVMDiskMonitorFor

	// execQemuImg runs a qemu-img subcommand (image create / offline resize).
	execQemuImg = defaultExecQemuImg

	// qemuImgInfo returns the JSON description of an image.
	qemuImgInfo = defaultQemuImgInfo

	// qemuProcessRuns reports whether a QEMU process runs from a VM's work
	// directory.
	qemuProcessRuns = defaultQEMUProcessRuns
)

// bootDiskAliases are the disk IDs that address a VM's primary boot disk, which
// is tracked implicitly through InstanceConfig.DiskPath rather than the Disks
// list. The boot drive is attached with the legacy id "hd0".
var bootDiskAliases = map[string]bool{"": true, "hd0": true, "root": true, "boot": true, "disk0": true}

// generateDiskID returns a random hex disk identifier.
func generateDiskID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// nextVirtioSlot returns the next free bus slot ordinal. Slot 0 is reserved for
// the boot disk, so hot-plugged disks start at 1.
func nextVirtioSlot(disks []DiskInfo) int {
	next := 1
	for i := range disks {
		if disks[i].Index >= next {
			next = disks[i].Index + 1
		}
	}
	return next
}

// AttachDisk hot-plugs a virtio-blk disk onto a running VM. It performs the QMP
// two-step (blockdev-add then device_add on a free root port), creating the
// backing qcow2 image first when it does not yet exist, and records the disk
// on the instance. A machine with no free root port is refused with
// ErrInvalidState and qemu.ErrNoRootPort.
func (o *QEMUOrchestrator) AttachDisk(ctx context.Context, instanceID string, req DiskAttachRequest) (*DiskInfo, error) {
	if instanceID == "" {
		return nil, ErrInvalidInstanceID
	}
	if req.Path == "" {
		return nil, &SentinelCauseError{Sentinel: ErrInvalidDiskRequest, Cause: &MessageError{Msg: "disk path is required"}}
	}
	bus := req.Bus
	if bus == "" {
		bus = "virtio"
	}
	if bus != "virtio" {
		return nil, &SentinelCauseError{Sentinel: ErrInvalidDiskRequest, Cause: &MessageError{Msg: "only the virtio bus supports hotplug"}}
	}
	if err := qemu.CheckDiskPath(req.Path); err != nil {
		return nil, err
	}

	o.mu.RLock()
	inst, exists := o.instances[instanceID]
	o.mu.RUnlock()
	if !exists {
		return nil, ErrInstanceNotFound
	}

	// Hotplug requires a running VM with an active QMP monitor.
	state, err := o.lifecycle.GetState(instanceID)
	if err != nil {
		return nil, err
	}
	if state != StateRunning {
		return nil, &SentinelCauseError{Sentinel: ErrInstanceNotRunning, Cause: &MessageError{Msg: "disk hotplug requires a running VM"}}
	}

	inst.mu.Lock()
	defer inst.mu.Unlock()

	diskID := req.ID
	if diskID == "" {
		diskID = generateDiskID()
	}
	for i := range inst.instance.Disks {
		if inst.instance.Disks[i].ID == diskID {
			return nil, &SentinelCauseError{Sentinel: ErrDiskAlreadyAttached, Cause: &MessageError{Msg: diskID}}
		}
	}

	mon, err := vmDiskMonitorFor(ctx, o, inst)
	if err != nil {
		return nil, err
	}

	// Pick the root port first: a full machine must not leave a new image or
	// a block node behind. QEMU is asked, not the disk list, because a
	// detached disk keeps its port until the guest lets go.
	used, err := mon.RootPortsInUse(ctx)
	if err != nil {
		return nil, &WrappedError{Msg: "reading the root ports failed", Err: err}
	}
	rootPort, err := qemu.FreeRootPort(used)
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrInvalidState, Cause: err}
	}

	// Create the backing image on demand.
	if _, statErr := os.Stat(req.Path); statErr != nil {
		if !os.IsNotExist(statErr) {
			return nil, &WrappedError{Msg: "failed to stat disk image", Err: statErr}
		}
		if req.SizeGB == 0 {
			return nil, &SentinelCauseError{Sentinel: ErrInvalidDiskRequest, Cause: &MessageError{Msg: "size is required to create a new disk image"}}
		}
		// A new image comes from the quota of the VM's own tenant.
		settle, err := o.reserveDisk(ctx, inst, req.Path, req.SizeGB)
		if err != nil {
			return nil, err
		}
		createErr := execQemuImg(ctx, "create", "-f", "qcow2", req.Path, fmt.Sprintf("%dG", req.SizeGB))
		if err := settle(o.imageOutcome(ctx, inst, req.Path, req.SizeGB, createErr)); err != nil {
			o.logger.Errorf("Quota of the new disk %s of VM %s is not settled: %v", diskID, instanceID, err)
		}
		if createErr != nil {
			return nil, &WrappedError{Msg: "failed to create disk image", Err: createErr}
		}
	}

	nodeName := "node-" + diskID
	deviceID := "disk-" + diskID

	if err := mon.BlockdevAddQcow2(ctx, nodeName, req.Path); err != nil {
		return nil, &WrappedError{Msg: "blockdev-add failed", Err: err}
	}
	if err := mon.AddVirtioBlkDevice(ctx, deviceID, nodeName, rootPort); err != nil {
		// Roll back the orphaned block node so a retry can succeed.
		if delErr := mon.BlockdevDel(ctx, nodeName); delErr != nil {
			o.logger.Warnf("disk attach rollback: blockdev-del %s failed: %v", nodeName, delErr)
		}
		return nil, &WrappedError{Msg: "device_add failed", Err: err}
	}

	info := DiskInfo{
		ID:         diskID,
		Path:       req.Path,
		Bus:        "virtio",
		Index:      nextVirtioSlot(inst.instance.Disks),
		SizeGB:     req.SizeGB,
		NodeName:   nodeName,
		DeviceID:   deviceID,
		Readonly:   req.Readonly,
		Hotplugged: true,
	}
	inst.instance.Disks = append(inst.instance.Disks, info)
	inst.instance.UpdatedAt = time.Now()

	o.logger.Infof("Attached disk %s (%s) to VM %s", diskID, req.Path, instanceID)
	return &info, nil
}

// DetachDisk unplugs a previously attached disk from a running VM via QMP
// device_del + blockdev-del. QEMU processes device_del asynchronously (the
// guest must release the device), so blockdev-del is best-effort and logged on
// failure; the disk is untracked once device_del is accepted.
func (o *QEMUOrchestrator) DetachDisk(ctx context.Context, instanceID, diskID string) error {
	if instanceID == "" {
		return ErrInvalidInstanceID
	}
	if diskID == "" {
		return &SentinelCauseError{Sentinel: ErrInvalidDiskRequest, Cause: &MessageError{Msg: "disk ID is required"}}
	}

	o.mu.RLock()
	inst, exists := o.instances[instanceID]
	o.mu.RUnlock()
	if !exists {
		return ErrInstanceNotFound
	}

	state, err := o.lifecycle.GetState(instanceID)
	if err != nil {
		return err
	}
	if state != StateRunning {
		return &SentinelCauseError{Sentinel: ErrInstanceNotRunning, Cause: &MessageError{Msg: "disk unplug requires a running VM"}}
	}

	inst.mu.Lock()
	defer inst.mu.Unlock()

	idx := -1
	for i := range inst.instance.Disks {
		if inst.instance.Disks[i].ID == diskID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return &SentinelCauseError{Sentinel: ErrDiskNotFound, Cause: &MessageError{Msg: diskID}}
	}
	disk := inst.instance.Disks[idx]

	mon, err := vmDiskMonitorFor(ctx, o, inst)
	if err != nil {
		return err
	}

	if err := mon.DeviceDel(ctx, disk.DeviceID); err != nil {
		return &WrappedError{Msg: "device_del failed", Err: err}
	}
	if err := mon.BlockdevDel(ctx, disk.NodeName); err != nil {
		// The guest may not have released the device yet; the node lingers
		// until QEMU reaps it. Log and proceed with untracking.
		o.logger.Warnf("disk detach: blockdev-del %s pending guest release: %v", disk.NodeName, err)
	}

	inst.instance.Disks = append(inst.instance.Disks[:idx], inst.instance.Disks[idx+1:]...)
	inst.instance.UpdatedAt = time.Now()

	o.logger.Infof("Detached disk %s from VM %s", diskID, instanceID)
	return nil
}

// openGrowth is a disk growth the quota did not settle: its outcome is not
// known, or the store did not take it.
type openGrowth struct {
	growth  *computequota.Growth
	outcome computequota.Outcome
	sizeGB  int
}

// reserveDisk reserves what the image at path takes beyond what it was already
// charged with, for the VM's tenant. The size a request gave for an existing
// image is not a charge: the image is charged from nothing when it grows. An
// image keeps its charge when it shrinks or is detached, until the VM is
// deleted. The caller holds inst.mu and ends the reservation with settle.
func (o *QEMUOrchestrator) reserveDisk(ctx context.Context, inst *qemuInstance, path string, sizeGB uint64) (settle func(outcome computequota.Outcome) error, err error) {
	if inst.hold == nil {
		return func(computequota.Outcome) error { return nil }, nil
	}
	if sizeGB > math.MaxInt32 {
		return nil, &SentinelCauseError{Sentinel: ErrInvalidDiskRequest, Cause: &MessageError{Msg: "disk size is too large"}}
	}
	if err := o.settleGrowth(ctx, inst, path); err != nil {
		return nil, err
	}
	none := func(computequota.Outcome) error { return nil }
	// Afterwards the image tells whether it has grown only when it was smaller
	// before: one that already has the size takes nothing.
	before, err := imageSizeGB(ctx, path)
	if err != nil {
		return nil, err
	}
	if uint64(before) >= sizeGB {
		return none, nil
	}
	charged, known := inst.chargedGB[path]
	if cfg := inst.instance.Config; !known && cfg != nil && path == cfg.DiskPath {
		if charged, err = diskSizeGB(cfg.DiskSize); err != nil {
			return nil, err
		}
	}
	// The charge stands before Config.DiskSize follows a disk that shrinks.
	inst.charge(path, charged)
	growth, err := inst.hold.Grow(ctx, path, int(sizeGB), int(sizeGB)-charged)
	if err != nil {
		return nil, err
	}
	if growth == nil {
		return none, nil
	}
	return func(outcome computequota.Outcome) error {
		if inst.growths == nil {
			inst.growths = map[string]openGrowth{}
		}
		inst.growths[path] = openGrowth{growth: growth, outcome: outcome, sizeGB: int(sizeGB)}
		o.growing.Store(path, inst)
		return o.settleGrowth(ctx, inst, path)
	}, nil
}

// charge records what the hold takes for the image at path.
func (inst *qemuInstance) charge(path string, sizeGB int) {
	if inst.chargedGB == nil {
		inst.chargedGB = map[string]int{}
	}
	inst.chargedGB[path] = sizeGB
}

// settleGrowth settles the open growth of the image at path. While it is not
// known whether the image has grown, or the store does not answer, the growth
// stays taken and the image cannot be changed. The caller holds inst.mu.
func (o *QEMUOrchestrator) settleGrowth(ctx context.Context, inst *qemuInstance, path string) error {
	open, ok := inst.growths[path]
	if !ok {
		return nil
	}
	if open.outcome == computequota.Unknown && o.requestsOver(ctx, inst) {
		open.outcome = o.imageOutcome(ctx, inst, path, uint64(open.sizeGB), computequota.ErrGrowthOpen{Path: path})
	}
	outcome, err := open.growth.Settle(ctx, open.outcome)
	open.outcome = outcome
	inst.growths[path] = open
	if err != nil {
		return err
	}
	if outcome == computequota.Unknown {
		return computequota.ErrGrowthOpen{Path: path}
	}
	delete(inst.growths, path)
	o.growing.Delete(path)
	if outcome == computequota.Grown {
		inst.charge(path, open.sizeGB)
	}
	return nil
}

// requestsOver reports whether QEMU can no longer be at an earlier request:
// its process has ended, or it answers a new one, because it carries them out
// in order. The caller holds inst.mu.
func (o *QEMUOrchestrator) requestsOver(ctx context.Context, inst *qemuInstance) bool {
	state, err := o.lifecycle.GetState(inst.instance.ID)
	if err == nil && (state == StateStopped || state == StateError) && !inst.vm.IsRunning() {
		return true
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), monitorAskTimeout)
	defer cancel()
	mon, err := vmDiskMonitorFor(ctx, o, inst)
	if err != nil {
		return false
	}
	_, err = mon.RootPortsInUse(ctx)
	return err == nil
}

// diskAtRest tells the quota guard whether the image at path of the VM with the
// work directory dir can no longer change. It waits for no lock: the VM's may
// be held by the request that asks.
func (o *QEMUOrchestrator) diskAtRest(ctx context.Context, dir, path string) bool {
	growing, ok := o.growing.Load(path)
	if !ok {
		// An earlier process left the growth. The QEMU it started may have
		// outlived it.
		runs, err := qemuProcessRuns(ctx, filepath.Join(o.config.WorkDir, filepath.Base(dir)))
		if err != nil {
			o.logger.Errorf("It is not known whether VM %s still runs: %v", dir, err)
		}
		return err == nil && !runs
	}
	inst, ok := growing.(*qemuInstance)
	if !ok || !inst.mu.TryLock() {
		return false
	}
	defer inst.mu.Unlock()
	open, ok := inst.growths[path]
	return ok && (open.outcome != computequota.Unknown || o.requestsOver(ctx, inst))
}

// defaultQEMUProcessRuns reports whether a QEMU process runs from workDir.
func defaultQEMUProcessRuns(ctx context.Context, workDir string) (bool, error) {
	err := exec.CommandContext(ctx, "pgrep", "-f", "qemu.*"+regexp.QuoteMeta(workDir+"/")).Run()
	if exit := (*exec.ExitError)(nil); errors.As(err, &exit) && exit.ExitCode() == 1 {
		return false, nil // no such process
	}
	return err == nil, err
}

// imageOutcome is what a finished qemu-img or QEMU command, which returned err,
// did to the image that was to have sizeGB.
func (o *QEMUOrchestrator) imageOutcome(ctx context.Context, inst *qemuInstance, path string, sizeGB uint64, err error) computequota.Outcome {
	if err == nil {
		return computequota.Grown
	}
	if inst.hold == nil {
		return computequota.NotGrown
	}
	size, err := imageSizeGB(context.WithoutCancel(ctx), path)
	switch {
	case err != nil:
		o.logger.Errorf("The size of disk image %s is not known: %v", path, err)
		return computequota.Unknown
	case uint64(size) >= sizeGB:
		return computequota.Grown
	}
	return computequota.NotGrown
}

// imageSizeGB is the virtual size of the image at path in whole gigabytes, so
// one that lacks a byte of a size does not have it. An image that does not exist has none.
func imageSizeGB(ctx context.Context, path string) (int, error) {
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	ctx, cancel := context.WithTimeout(ctx, imageInfoTimeout)
	defer cancel()
	output, err := qemuImgInfo(ctx, path)
	if err != nil {
		return 0, err
	}
	var info struct {
		VirtualSize *int64 `json:"virtual-size"`
	}
	if err := json.Unmarshal(output, &info); err != nil {
		return 0, &WrappedError{Msg: "read the size of disk image " + path, Err: err}
	}
	if info.VirtualSize == nil {
		return 0, &MessageError{Msg: "qemu-img names no size for disk image " + path}
	}
	return int(*info.VirtualSize / bytesPerGiB), nil
}

// ResizeDisk changes a disk's virtual size. On a running VM the resize is
// online via QMP block_resize; on a stopped VM it is offline via qemu-img
// resize. The boot disk (tracked through InstanceConfig.DiskPath) is addressed
// by any of its aliases; additional disks are addressed by their attach ID.
func (o *QEMUOrchestrator) ResizeDisk(ctx context.Context, instanceID, diskID string, newSizeGB uint64) error {
	if instanceID == "" {
		return ErrInvalidInstanceID
	}
	if newSizeGB == 0 {
		return &SentinelCauseError{Sentinel: ErrInvalidDiskRequest, Cause: &MessageError{Msg: "new size must be greater than zero"}}
	}

	o.mu.RLock()
	inst, exists := o.instances[instanceID]
	o.mu.RUnlock()
	if !exists {
		return ErrInstanceNotFound
	}

	state, err := o.lifecycle.GetState(instanceID)
	if err != nil {
		return err
	}

	inst.mu.Lock()
	defer inst.mu.Unlock()

	// Resolve the target disk: an additional (tracked) disk, otherwise the
	// boot disk when the ID is one of its aliases.
	var (
		path     string
		nodeName string
		device   string
		trackIdx = -1
	)
	for i := range inst.instance.Disks {
		if inst.instance.Disks[i].ID == diskID {
			path = inst.instance.Disks[i].Path
			nodeName = inst.instance.Disks[i].NodeName
			trackIdx = i
			break
		}
	}
	if trackIdx < 0 {
		if !bootDiskAliases[diskID] || inst.instance.Config == nil || inst.instance.Config.DiskPath == "" {
			return &SentinelCauseError{Sentinel: ErrDiskNotFound, Cause: &MessageError{Msg: diskID}}
		}
		path = inst.instance.Config.DiskPath
		device = "hd0"
	}

	// What the disk grows by comes from the quota of the VM's own tenant,
	// before it is there, and goes back when the disk did not grow.
	settle, err := o.reserveDisk(ctx, inst, path, newSizeGB)
	if err != nil {
		return err
	}
	outcome := computequota.NotGrown
	defer func() {
		if err := settle(outcome); err != nil {
			o.logger.Errorf("Quota of the resized disk %s of VM %s is not settled: %v", diskID, instanceID, err)
		}
	}()

	if state == StateRunning {
		mon, monErr := vmDiskMonitorFor(ctx, o, inst)
		if monErr != nil {
			return monErr
		}
		if err := mon.BlockResize(ctx, nodeName, device, int64(newSizeGB)*bytesPerGiB); err != nil {
			// The reply can be lost after the disk has grown, or before.
			outcome = computequota.Unknown
			return &WrappedError{Msg: "online block_resize failed", Err: err}
		}
	} else {
		if err := execQemuImg(ctx, "resize", path, fmt.Sprintf("%dG", newSizeGB)); err != nil {
			outcome = o.imageOutcome(ctx, inst, path, newSizeGB, err)
			return &WrappedError{Msg: "offline qemu-img resize failed", Err: err}
		}
	}
	outcome = computequota.Grown

	if trackIdx >= 0 {
		inst.instance.Disks[trackIdx].SizeGB = newSizeGB
	} else {
		// The boot disk: Config.DiskSize is the size the API reports for it.
		inst.instance.Config.DiskSize = fmt.Sprintf("%dG", newSizeGB)
	}
	inst.instance.UpdatedAt = time.Now()

	o.logger.Infof("Resized disk %s on VM %s to %dG (online=%t)", diskID, instanceID, newSizeGB, state == StateRunning)
	return nil
}

// defaultVMDiskMonitorFor connects the instance's QMP monitor (reusing an
// existing connection) and returns the disk operations bound to it.
func defaultVMDiskMonitorFor(ctx context.Context, o *QEMUOrchestrator, inst *qemuInstance) (diskMonitorOps, error) {
	mon, err := instanceMonitor(ctx, inst)
	if err != nil {
		return nil, err
	}
	return mon, nil
}

// defaultQemuImgInfo describes an image, also one a running VM has open.
func defaultQemuImgInfo(ctx context.Context, path string) ([]byte, error) {
	output, err := exec.CommandContext(ctx, "qemu-img", "info", "-U", "--output=json", path).Output()
	if err != nil {
		return nil, &WrappedError{Msg: "qemu-img info", Err: err}
	}
	return output, nil
}

// defaultExecQemuImg runs a qemu-img subcommand.
func defaultExecQemuImg(ctx context.Context, args ...string) error {
	cmd := exec.CommandContext(ctx, "qemu-img", args...)
	if output, err := cmd.CombinedOutput(); err != nil {
		return &WrappedError{Msg: "qemu-img " + args[0] + ": " + string(output), Err: err}
	}
	return nil
}
