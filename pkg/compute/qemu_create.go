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
	"io/fs"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/jeremyhahn/go-trusted-platform/pkg/internal/computequota"
	"github.com/jeremyhahn/go-trusted-platform/pkg/qemu"
)

// archDiskBus is the bus each architecture attaches the boot disk on: AHCI
// SATA on x86_64, virtio-blk on aarch64.
var archDiskBus = map[qemu.Arch]string{
	qemu.ArchX86_64:  DiskBusSATA,
	qemu.ArchAArch64: DiskBusVirtio,
}

// bridgeName is the bridge every VM's primary NIC attaches to. The network
// attachment and port-auth paths are wired to it, so a VM cannot pick
// another one.
func (c *OrchestratorConfig) bridgeName() string {
	if c.NetworkBridge != "" {
		return c.NetworkBridge
	}
	return qemu.DefaultBridgeName
}

// checkVMSpec refuses what this orchestrator cannot honour: secure boot
// without a secure-boot firmware image (QEMU would boot the plain image
// instead), a disk bus the architecture does not use, and a bridge other
// than the orchestrator's.
func (o *QEMUOrchestrator) checkVMSpec(spec VMSpec) error {
	if err := spec.Validate(); err != nil {
		return err
	}
	if spec.SecureBoot && o.config.OVMFCodeSecure == "" {
		return invalidVMSpec("secure boot needs a secure-boot firmware image, and ovmf_code_secure is not configured")
	}
	arch := o.config.Arch.OrDefault()
	if bus := archDiskBus[arch]; spec.DiskBus != "" && spec.DiskBus != bus {
		return invalidVMSpec("disk bus " + spec.DiskBus + " is not available on " + string(arch) + ", which uses " + bus)
	}
	if bridge := o.config.bridgeName(); spec.Bridge != "" && spec.Bridge != bridge {
		return invalidVMSpec("bridge " + spec.Bridge + " is not available; VMs attach to " + bridge)
	}
	return nil
}

// instanceConfig is the orchestrator's default VM with spec applied.
func (o *QEMUOrchestrator) instanceConfig(instanceID string, spec VMSpec) *InstanceConfig {
	cfg := &InstanceConfig{
		Memory:      o.config.DefaultMemory,
		CPUs:        o.config.DefaultCPUs,
		DiskSize:    o.config.DefaultDiskSize,
		WorkDir:     filepath.Join(o.config.WorkDir, instanceID),
		SecureBoot:  spec.SecureBoot,
		EnableKVM:   o.config.EnableKVM,
		TPMEnabled:  !spec.DisableTPM,
		NetworkMode: "bridge",
		MACAddress:  spec.MACAddress,
		BootMode:    BootModeDisk,
		Description: spec.Description,
		Labels:      maps.Clone(spec.Labels),
		Metadata:    maps.Clone(spec.Metadata),
		GPUs:        slices.Clone(spec.GPUs),
	}
	if spec.MemoryMB > 0 {
		cfg.Memory = spec.MemoryMB
	}
	if spec.CPUs > 0 {
		cfg.CPUs = spec.CPUs
	}
	if spec.DiskSizeGB > 0 {
		cfg.DiskSize = strconv.Itoa(spec.DiskSizeGB) + "G"
	}
	if spec.BootMode != "" {
		cfg.BootMode = spec.BootMode
	}
	cfg.DiskPath = filepath.Join(cfg.WorkDir, "disk.qcow2")
	return cfg
}

// bindQuota makes every create reserve through guard.
func (o *QEMUOrchestrator) bindQuota(guard *computequota.Guard) {
	guard.Bind(computequota.Resources{
		Scope: func(context.Context) (string, error) {
			hostname, err := os.Hostname()
			if err != nil {
				return "", &WrappedError{Msg: "read the host's name", Err: err}
			}
			return "qemu:" + hostname + ":" + filepath.Clean(o.config.WorkDir), nil
		},
		Local:   true,
		Exists:  o.vmDirExists,
		Discard: o.discardVMDir,
		DiskGB:  imageSizeGB,

		DiskAtRest: o.diskAtRest,
	})
	o.quotaGuard = guard
}

// vmDirExists reports whether the created VM with the work directory dir
// exists: a delete removes the directory last, so the disk in it counts as long
// as it is there, also after a restart that forgot the VM.
func (o *QEMUOrchestrator) vmDirExists(_ context.Context, dir, _ string) (bool, error) {
	_, err := os.Lstat(filepath.Join(o.config.WorkDir, filepath.Base(dir)))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// discardVMDir removes the work directory a create of an earlier process did
// not finish. No VM runs from it: a VM is only started once it was created. It
// takes no lock, because a create that holds it reconciles its tenant.
func (o *QEMUOrchestrator) discardVMDir(_ context.Context, dir, _ string) error {
	if dir == "." || dir == ".." || dir != filepath.Base(dir) || !filepath.IsLocal(dir) {
		return &MessageError{Msg: "not a VM's work directory: " + strconv.Quote(dir)}
	}
	return os.RemoveAll(filepath.Join(o.config.WorkDir, dir))
}

// endHold settles the hold of a VM after its work directory was removed, or was
// not when removeErr is set: the disk in it still takes its tenant's quota then.
func (o *QEMUOrchestrator) endHold(ctx context.Context, instanceID string, hold *computequota.Hold, removeErr error) {
	if removeErr != nil {
		o.logger.Warnf("Failed to remove work directory for instance %s: %v", instanceID, removeErr)
	}
	hold.End(ctx, removeErr == nil)
}

// reserveVM reserves what the VM of cfg takes.
func (o *QEMUOrchestrator) reserveVM(ctx context.Context, instanceID string, cfg *InstanceConfig) (*computequota.Hold, error) {
	if o.quotaGuard == nil {
		return nil, nil
	}
	diskGB, err := diskSizeGB(cfg.DiskSize)
	if err != nil {
		return nil, err
	}
	return o.quotaGuard.Reserve(ctx, computequota.KindVM, instanceID, cfg.CPUs, cfg.Memory, diskGB)
}

// diskSizeGB reads a qemu-img size ("20G", "512M", a number of bytes) in
// gigabytes, rounded up.
func diskSizeGB(size string) (int, error) {
	digits, shift := size, 0
	if n := len(size); n > 0 {
		if i := strings.IndexByte("KMGT", size[n-1]&^0x20); i >= 0 {
			digits, shift = size[:n-1], 10*(i+1)
		}
	}
	value, err := strconv.ParseInt(digits, 10, 64)
	if err != nil || value < 0 || value > math.MaxInt64>>shift {
		return 0, invalidVMSpec("invalid disk size " + strconv.Quote(size))
	}
	bytes := value << shift
	gb := bytes >> 30
	if bytes&(1<<30-1) != 0 {
		gb++
	}
	return int(gb), nil
}
