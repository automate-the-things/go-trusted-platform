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
	"maps"
	"math"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/qemu"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant/quota"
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

// Kinds of resource a compute reservation names in its quota.Purpose.
const (
	QuotaKindVM        = "vm"
	QuotaKindContainer = "container"
)

// quotaSettleTimeout bounds one commit or give-back, which also runs when the
// request that caused it is already cancelled.
const quotaSettleTimeout = 30 * time.Second

// QuotaReserver is the part of the quota enforcer a create and a delete use.
// *quota.Enforcer implements it.
type QuotaReserver interface {
	ReserveFor(ctx context.Context, tenantID string, resource quota.ResourceType, amount int64, purpose quota.Purpose) (*quota.Reservation, error)
	Commit(ctx context.Context, reservationID string) error
	Release(ctx context.Context, reservationID string) error
	ReleaseUsage(ctx context.Context, tenantID string, resource quota.ResourceType, amount int64) error
}

// QuotaGuard reserves what a create takes from the quota of the caller's
// tenant. A nil guard reserves nothing: an orchestrator that is used as a
// library, without tenants, has none.
type QuotaGuard struct {
	quotas   QuotaReserver
	tenantOf func(ctx context.Context) (string, error)
	logger   *logging.Logger

	// deletes holds the IDs that Delete is running for.
	deletes sync.Map
}

// NewQuotaGuard returns a guard over quotas. tenantOf names the tenant of the
// authenticated caller; its error refuses the create.
func NewQuotaGuard(quotas QuotaReserver, tenantOf func(ctx context.Context) (string, error), logger *logging.Logger) *QuotaGuard {
	return &QuotaGuard{quotas: quotas, tenantOf: tenantOf, logger: logger}
}

// QuotaGuarded is an orchestrator that reserves its creates through a guard.
// SetQuotaGuard is called once, before the orchestrator serves requests.
type QuotaGuarded interface {
	SetQuotaGuard(guard *QuotaGuard)
}

// QuotaHold is what one machine or container takes of its tenant's quota. The
// orchestrator keeps it with the instance and gives it back at the delete. A
// nil hold takes nothing.
type QuotaHold struct {
	guard *QuotaGuard
	mu    sync.Mutex
	parts []quotaPart
}

type quotaPart struct {
	reservation *quota.Reservation
	committed   bool
}

// Reserve takes one unit of the kind's count and the given vCPUs, memory (MB)
// and disk (GB) from the quota of the caller's tenant, for the resource kind
// and id name. Amounts of zero are not reserved. It takes all of them or none.
func (g *QuotaGuard) Reserve(ctx context.Context, kind, id string, cpus, memoryMB, diskGB int) (*QuotaHold, error) {
	if g == nil {
		return nil, nil
	}
	tenantID, err := g.tenantOf(ctx)
	if err != nil {
		return nil, err
	}
	count := quota.ResourceVMs
	if kind == QuotaKindContainer {
		count = quota.ResourceContainers
	}
	hold := &QuotaHold{guard: g}
	for _, want := range []struct {
		resource quota.ResourceType
		amount   int
	}{
		{count, 1},
		{quota.ResourceVCPUs, cpus},
		{quota.ResourceMemory, memoryMB},
		{quota.ResourceDisk, diskGB},
	} {
		if want.amount == 0 {
			continue
		}
		reservation, err := g.quotas.ReserveFor(ctx, tenantID, want.resource, int64(want.amount), quota.Purpose{Kind: kind, ID: id})
		if err != nil {
			hold.GiveBack(ctx)
			return nil, err
		}
		hold.parts = append(hold.parts, quotaPart{reservation: reservation})
	}
	return hold, nil
}

// Commit makes the reserved amounts use. After an error the caller removes
// what it created and calls GiveBack.
func (h *QuotaHold) Commit(ctx context.Context) error {
	if h == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), quotaSettleTimeout)
	defer cancel()
	h.mu.Lock()
	defer h.mu.Unlock()
	for i := range h.parts {
		part := &h.parts[i]
		if part.committed {
			continue
		}
		// A create that outlived its reservation finds the amount already
		// counted as use.
		err := h.guard.quotas.Commit(ctx, part.reservation.ID)
		if err != nil && !errors.As(err, new(quota.ErrReservationAlreadyCommitted)) {
			return err
		}
		part.committed = true
	}
	return nil
}

// GiveBack returns every amount the hold still has, reserved or in use. A
// repeated call returns nothing twice. An amount the store does not take back
// is logged and stays with the hold.
func (h *QuotaHold) GiveBack(ctx context.Context) {
	if h == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), quotaSettleTimeout)
	defer cancel()
	h.mu.Lock()
	defer h.mu.Unlock()
	var kept []quotaPart
	for _, part := range h.parts {
		if err := h.guard.giveBack(ctx, part); err != nil {
			h.guard.logger.Error(err, "quota amount not given back",
				"tenant_id", part.reservation.TenantID,
				"resource", string(part.reservation.Resource),
				"amount", part.reservation.Amount,
				"id", part.reservation.Purpose.ID)
			kept = append(kept, part)
		}
	}
	h.parts = kept
}

// quotaRecordTenant starts the last field of a quota record, the tenant ID.
const quotaRecordTenant = "tenant="

// Record is what the hold takes, as text to store with a resource whose record
// outlives this process, for example "vms=1 disk=20 tenant=<id>". It is empty
// for a hold that takes nothing. HoldOf reads it.
func (h *QuotaHold) Record() string {
	if h == nil {
		return ""
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.parts) == 0 {
		return ""
	}
	var record strings.Builder
	for _, part := range h.parts {
		record.WriteString(string(part.reservation.Resource) + "=" + strconv.FormatInt(part.reservation.Amount, 10) + " ")
	}
	record.WriteString(quotaRecordTenant + h.parts[0].reservation.TenantID)
	return record.String()
}

// HoldOf is the hold of an existing resource, from the Record stored with it.
// A resource without a record holds nothing.
func (g *QuotaGuard) HoldOf(kind, id, record string) (*QuotaHold, error) {
	if g == nil || record == "" {
		return nil, nil
	}
	amounts, tenantID, ok := strings.Cut(record, quotaRecordTenant)
	if !ok || tenantID == "" {
		return nil, &MessageError{Msg: "quota record " + strconv.Quote(record) + " names no tenant"}
	}
	hold := &QuotaHold{guard: g}
	for _, field := range strings.Fields(amounts) {
		resource, value, _ := strings.Cut(field, "=")
		amount, err := strconv.ParseInt(value, 10, 64)
		if err != nil || amount <= 0 || !quota.ResourceType(resource).IsValid() {
			return nil, &MessageError{Msg: "quota record " + strconv.Quote(record) + " has the invalid amount " + strconv.Quote(field)}
		}
		hold.parts = append(hold.parts, quotaPart{committed: true, reservation: &quota.Reservation{
			TenantID: tenantID,
			Resource: quota.ResourceType(resource),
			Amount:   amount,
			Purpose:  quota.Purpose{Kind: kind, ID: id},
		}})
	}
	return hold, nil
}

// Delete runs remove for the VM id and then gives back what the VM holds. The
// record of that is read before the VM is gone; a VM that does not exist
// (ErrInstanceNotFound) holds nothing. When a delete of the same VM is already
// running here, that one gives the amount back.
func (g *QuotaGuard) Delete(ctx context.Context, id string, record func() (string, error), remove func() error) error {
	if g == nil {
		return remove()
	}
	if _, running := g.deletes.LoadOrStore(id, struct{}{}); running {
		return remove()
	}
	defer g.deletes.Delete(id)
	stored, err := record()
	if err != nil && !errors.Is(err, ErrInstanceNotFound) {
		return err
	}
	if err := remove(); err != nil {
		return err
	}
	hold, err := g.HoldOf(QuotaKindVM, id, stored)
	if err != nil {
		g.logger.Error(err, "quota amount not given back", "id", id)
		return nil
	}
	hold.GiveBack(ctx)
	return nil
}

func (g *QuotaGuard) giveBack(ctx context.Context, part quotaPart) error {
	r := part.reservation
	if !part.committed {
		err := g.quotas.Release(ctx, r.ID)
		if !errors.As(err, new(quota.ErrReservationAlreadyCommitted)) {
			return err
		}
	}
	return g.quotas.ReleaseUsage(ctx, r.TenantID, r.Resource, r.Amount)
}

// SetQuotaGuard makes every create reserve through guard. Set it once, before
// the orchestrator handles requests.
func (o *QEMUOrchestrator) SetQuotaGuard(guard *QuotaGuard) {
	o.quotaGuard = guard
}

// reserveVM reserves what the VM of cfg takes.
func (o *QEMUOrchestrator) reserveVM(ctx context.Context, instanceID string, cfg *InstanceConfig) (*QuotaHold, error) {
	if o.quotaGuard == nil {
		return nil, nil
	}
	diskGB, err := diskSizeGB(cfg.DiskSize)
	if err != nil {
		return nil, err
	}
	return o.quotaGuard.Reserve(ctx, QuotaKindVM, instanceID, cfg.CPUs, cfg.Memory, diskGB)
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
