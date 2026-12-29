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
	"io"
	"log/slog"
	"math"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/qemu"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant/quota"
)

const quotaTestTenant = "tenant-a"

// quotaRecords is a quota.RecordStore in memory. failUpdate, when set, is the
// answer to the update with that number, counted from one.
type quotaRecords struct {
	mu         sync.Mutex
	record     quota.Record
	updates    int
	failUpdate map[int]error
}

func (r *quotaRecords) copyRecord() *quota.Record {
	c := r.record
	if c.Usage != nil {
		usage := *c.Usage
		c.Usage = &usage
	}
	c.Reservations = append([]*quota.Reservation(nil), c.Reservations...)
	return &c
}

func (r *quotaRecords) GetRecord(context.Context, string) (*quota.Record, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.copyRecord(), nil
}

func (r *quotaRecords) UpdateRecord(ctx context.Context, _ string, change func(*quota.Record) error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	r.updates++
	if err := r.failUpdate[r.updates]; err != nil {
		return err
	}
	next := r.copyRecord()
	if err := change(next); err != nil {
		return err
	}
	r.record = *next
	return nil
}

func (r *quotaRecords) GetQuota(context.Context, string) (*quota.TenantQuotas, error) {
	return r.record.Limits, nil
}

func (r *quotaRecords) GetUsage(context.Context, string) (*quota.TenantUsage, error) {
	return r.record.Usage, nil
}

func (r *quotaRecords) UpdateUsage(context.Context, string, *quota.TenantUsage) error {
	return errors.New("not used with records")
}

func (r *quotaRecords) UpdateQuota(context.Context, string, *quota.TenantQuotas) error {
	return errors.New("not used with records")
}

// taken is what the tenant's record holds of the resource, and how many
// reservations are open.
func (r *quotaRecords) taken(resource quota.ResourceType) (used int64, open int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.record.Usage != nil {
		used = r.record.Usage.GetUsage(resource)
	}
	return used, len(r.record.Reservations)
}

// newQuotaVMOrchestrator is a QEMU orchestrator on a fake host whose caller is
// of quotaTestTenant, which may have maxVMs machines.
func newQuotaVMOrchestrator(t *testing.T, maxVMs int64) (*QEMUOrchestrator, *quotaRecords) {
	t.Helper()
	limits := &quota.TenantQuotas{TenantID: quotaTestTenant}
	limits.SetLimit(quota.ResourceVMs, maxVMs)
	for _, resource := range []quota.ResourceType{quota.ResourceVCPUs, quota.ResourceMemory, quota.ResourceDisk} {
		limits.SetLimit(resource, math.MaxInt32)
	}
	records := &quotaRecords{record: quota.Record{TenantID: quotaTestTenant, Limits: limits}}
	enforcer, err := quota.NewEnforcer(records, slog.New(slog.NewTextHandler(io.Discard, nil)))
	require.NoError(t, err)

	config := DefaultOrchestratorConfig(ComputeTypeVM)
	config.WorkDir = t.TempDir()
	logger := logging.DefaultLogger()
	orch, _, err := newFakeHostOrchestratorWith(t, config, logger, &fakeHost{})
	require.NoError(t, err)
	orch.SetQuotaGuard(NewQuotaGuard(enforcer, func(context.Context) (string, error) { return quotaTestTenant, nil }, logger))
	return orch, records
}

var quotaVMResources = []quota.ResourceType{quota.ResourceVMs, quota.ResourceVCPUs, quota.ResourceMemory, quota.ResourceDisk}

// requireNothingTaken fails when the tenant's record holds anything.
func requireNothingTaken(t *testing.T, records *quotaRecords) {
	t.Helper()
	for _, resource := range quotaVMResources {
		used, open := records.taken(resource)
		require.Zero(t, used, "%s in use", resource)
		require.Zero(t, open, "open reservations")
	}
}

func createQuotaVM(ctx context.Context, orch *QEMUOrchestrator) (*Instance, error) {
	return orch.CreateWithSpec(ctx, &entities.DeviceProfile{Name: "vm"},
		VMSpec{DisableTPM: true, CPUs: 2, MemoryMB: 1024, DiskSizeGB: 20})
}

func TestCreateVM_AtTheLimitRefused(t *testing.T) {
	orch, records := newQuotaVMOrchestrator(t, 1)
	_, err := createQuotaVM(context.Background(), orch)
	require.NoError(t, err)
	for i, want := range []int64{1, 2, 1024, 20} {
		used, open := records.taken(quotaVMResources[i])
		assert.Equal(t, want, used, "%s in use", quotaVMResources[i])
		assert.Zero(t, open, "a created VM leaves no reservation")
	}

	disks := 0
	orch.createDisk = func(*qemu.VM) error { disks++; return nil }
	_, err = createQuotaVM(context.Background(), orch)
	var exceeded quota.ErrQuotaExceeded
	require.ErrorAs(t, err, &exceeded)
	assert.Equal(t, quota.ErrQuotaExceeded{TenantID: quotaTestTenant, Resource: quota.ResourceVMs, Requested: 1}, exceeded)
	assert.Zero(t, disks, "a refused VM gets no disk")
	assert.Len(t, orch.instances, 1)
}

func TestCreateVM_FailureGivesBack(t *testing.T) {
	refused := errors.New("refused")

	t.Run("a step of the create fails", func(t *testing.T) {
		orch, records := newQuotaVMOrchestrator(t, 1)
		orch.createDisk = func(*qemu.VM) error { return refused }
		_, err := createQuotaVM(context.Background(), orch)
		require.ErrorIs(t, err, refused)
		requireNothingTaken(t, records)
	})
	t.Run("the request is cancelled during the create", func(t *testing.T) {
		orch, records := newQuotaVMOrchestrator(t, 1)
		ctx, cancel := context.WithCancel(context.Background())
		orch.createDisk = func(*qemu.VM) error { cancel(); return ctx.Err() }
		_, err := createQuotaVM(ctx, orch)
		require.ErrorIs(t, err, context.Canceled)
		requireNothingTaken(t, records)
	})
	t.Run("the store fails at the second reservation", func(t *testing.T) {
		orch, records := newQuotaVMOrchestrator(t, 1)
		records.failUpdate = map[int]error{2: refused}
		_, err := createQuotaVM(context.Background(), orch)
		require.ErrorAs(t, err, new(quota.ErrStoreFailed))
		assert.Empty(t, orch.instances)
		requireNothingTaken(t, records)
	})
	t.Run("the store fails at the second commit", func(t *testing.T) {
		orch, records := newQuotaVMOrchestrator(t, 1)
		// Four reservations, then the first commit.
		records.failUpdate = map[int]error{6: refused}
		_, err := createQuotaVM(context.Background(), orch)
		require.ErrorAs(t, err, new(quota.ErrStoreFailed))
		assert.Empty(t, orch.instances)
		requireNothingTaken(t, records)
	})
	t.Run("the caller has no tenant", func(t *testing.T) {
		orch, records := newQuotaVMOrchestrator(t, 1)
		orch.quotaGuard.tenantOf = func(context.Context) (string, error) { return "", refused }
		_, err := createQuotaVM(context.Background(), orch)
		require.ErrorIs(t, err, refused)
		assert.Empty(t, orch.instances)
		requireNothingTaken(t, records)
	})
}

func TestDeleteVM_Frees(t *testing.T) {
	orch, records := newQuotaVMOrchestrator(t, 2)
	first, err := createQuotaVM(context.Background(), orch)
	require.NoError(t, err)
	second, err := createQuotaVM(context.Background(), orch)
	require.NoError(t, err)

	require.NoError(t, orch.Delete(context.Background(), first.ID))
	require.ErrorIs(t, orch.Delete(context.Background(), first.ID), ErrInstanceNotFound)
	used, _ := records.taken(quota.ResourceVMs)
	require.EqualValues(t, 1, used, "a repeated delete gives nothing back twice")

	_, err = createQuotaVM(context.Background(), orch)
	require.NoError(t, err, "the freed VM can be created again")

	// A VM in a state that cannot be deleted keeps its amounts.
	require.NoError(t, orch.lifecycle.DeleteInstance(second.ID))
	require.Error(t, orch.Delete(context.Background(), second.ID))
	used, _ = records.taken(quota.ResourceVMs)
	require.EqualValues(t, 2, used, "a failed delete gives nothing back")
}

func TestQuotaHold_Record(t *testing.T) {
	orch, records := newQuotaVMOrchestrator(t, 1)
	guard := orch.quotaGuard
	hold, err := guard.Reserve(context.Background(), QuotaKindVM, "vm-1", 2, 1024, 20)
	require.NoError(t, err)
	require.NoError(t, hold.Commit(context.Background()))
	record := hold.Record()
	require.Equal(t, "vms=1 vcpus=2 memory=1024 disk=20 tenant="+quotaTestTenant, record)

	read, err := guard.HoldOf(QuotaKindVM, "vm-1", record)
	require.NoError(t, err)
	require.Equal(t, record, read.Record())
	read.GiveBack(context.Background())
	requireNothingTaken(t, records)
	require.Empty(t, read.Record())

	none, err := guard.HoldOf(QuotaKindVM, "vm-1", "")
	require.NoError(t, err)
	require.Nil(t, none)
	require.Empty(t, none.Record())
	for _, bad := range []string{"vms=1", "vms=1 tenant=", "vms=0 tenant=a", "vms=-1 tenant=a", "vms tenant=a", "cars=1 tenant=a"} {
		_, err = guard.HoldOf(QuotaKindVM, "vm-1", bad)
		require.Error(t, err, bad)
	}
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
