// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package tenant

import (
	"context"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant/quota"
)

// memRecordStore is a quota.RecordStore that keeps the stored bytes, so what
// a test reads back went through the stored form.
type memRecordStore struct {
	records map[string][]byte
	err     error
}

func newMemRecordStore() *memRecordStore {
	return &memRecordStore{records: make(map[string][]byte)}
}

func (s *memRecordStore) GetRecord(_ context.Context, tenantID string) (*quota.Record, error) {
	if s.err != nil {
		return nil, s.err
	}
	data, ok := s.records[tenantID]
	if !ok {
		return nil, quota.ErrTenantNotFound{TenantID: tenantID}
	}
	return quota.UnmarshalRecord(tenantID, data)
}

func (s *memRecordStore) UpdateRecord(ctx context.Context, tenantID string, change func(*quota.Record) error) error {
	record, err := s.GetRecord(ctx, tenantID)
	if errors.Is(err, quota.ErrTenantNotFound{TenantID: tenantID}) {
		record, err = &quota.Record{TenantID: tenantID}, nil
	}
	if err != nil {
		return err
	}
	if err := change(record); err != nil {
		return err
	}
	record.Revision++
	data, err := record.Marshal()
	if err != nil {
		return err
	}
	s.records[tenantID] = data
	return nil
}

// managerOn builds a manager with an empty cache over the given stores, as
// a restarted daemon or a second node does.
func managerOn(t *testing.T, iamClient *mockIAMClient, store quota.RecordStore) *Manager {
	t.Helper()
	cfg := DefaultConfig()
	cfg.EnableDEKIsolation = false
	manager, err := NewManager(&ManagerConfig{
		IAMTenantClient: iamClient,
		IAMRoleClient:   iamClient,
		QuotaStore:      store,
		Config:          cfg,
		Logger:          newTestLogger(),
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	return manager
}

func customQuotas() TenantQuotas {
	return TenantQuotas{
		Compute: ComputeQuota{MaxVMs: 3, MaxContainers: 17, MaxVCPUs: 23, MaxMemoryMB: 4097, MaxDiskGB: 31},
		Network: NetworkQuota{MaxBridges: 2, MaxPorts: 29, MaxBandwidthMbps: 101},
		Storage: StorageQuota{MaxVolumesGB: 41, MaxSnapshots: 11},
	}
}

func defaultQuotas() TenantQuotas {
	cfg := DefaultConfig()
	return TenantQuotas{
		Compute: cfg.DefaultComputeQuota,
		Network: cfg.DefaultNetworkQuota,
		Storage: cfg.DefaultStorageQuota,
	}
}

func assertQuotas(t *testing.T, m *Manager, tenantID string, want TenantQuotas, when string) {
	t.Helper()
	got, err := m.GetQuotas(context.Background(), tenantID)
	if err != nil {
		t.Fatalf("GetQuotas %s: %v", when, err)
	}
	if *got != want {
		t.Errorf("quotas %s = %+v, want %+v", when, *got, want)
	}
}

func TestManager_UpdateQuotas_Stored(t *testing.T) {
	ctx := context.Background()
	iamClient, store := newMockIAMClient(), newMemRecordStore()
	first, second := managerOn(t, iamClient, store), managerOn(t, iamClient, store)
	entity, err := first.CreateTenant(ctx, &CreateTenantRequest{Name: "tenant-a"})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	// Both managers hold the tenant in memory before the limits change.
	assertQuotas(t, second, entity.ID, defaultQuotas(), "before the update")

	want := customQuotas()
	if err := first.UpdateQuotas(ctx, entity.ID, &want); err != nil {
		t.Fatalf("UpdateQuotas: %v", err)
	}
	assertQuotas(t, first, entity.ID, want, "on the manager that set them")
	assertQuotas(t, second, entity.ID, want, "on a second manager")
	assertQuotas(t, managerOn(t, iamClient, store), entity.ID, want, "after a restart")
}

func TestManager_NoRecordHasDefaults(t *testing.T) {
	ctx := context.Background()
	iamClient, store := newMockIAMClient(), newMemRecordStore()
	entity, err := managerOn(t, iamClient, store).CreateTenant(ctx, &CreateTenantRequest{Name: "tenant-a"})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	if len(store.records) != 0 {
		t.Errorf("a create without quotas stored %d records, want none", len(store.records))
	}
	restarted := managerOn(t, iamClient, store)
	assertQuotas(t, restarted, entity.ID, defaultQuotas(), "with no record")

	// A record that holds only amounts in use sets no limit.
	err = store.UpdateRecord(ctx, entity.ID, func(r *quota.Record) error {
		r.Usage = &quota.TenantUsage{TenantID: entity.ID, VMs: 1}
		return nil
	})
	if err != nil {
		t.Fatalf("UpdateRecord: %v", err)
	}
	assertQuotas(t, restarted, entity.ID, defaultQuotas(), "with a record of usage only")
}

func TestManager_CreateTenant_StoresRequestedQuotas(t *testing.T) {
	iamClient, store := newMockIAMClient(), newMemRecordStore()
	want := defaultQuotas()
	want.Compute = customQuotas().Compute
	entity, err := managerOn(t, iamClient, store).CreateTenant(context.Background(),
		&CreateTenantRequest{Name: "tenant-a", ComputeQuota: &want.Compute})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	assertQuotas(t, managerOn(t, iamClient, store), entity.ID, want, "after a restart")
}

func TestManager_UpdateQuotas_KeepsTheRestOfTheRecord(t *testing.T) {
	ctx := context.Background()
	iamClient, store := newMockIAMClient(), newMemRecordStore()
	manager := managerOn(t, iamClient, store)
	entity, err := manager.CreateTenant(ctx, &CreateTenantRequest{Name: "tenant-a"})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	err = store.UpdateRecord(ctx, entity.ID, func(r *quota.Record) error {
		r.Limits = &quota.TenantQuotas{Storage: quota.StorageQuota{MaxVolumes: 7}}
		r.Usage = &quota.TenantUsage{TenantID: entity.ID, VMs: 9}
		return nil
	})
	if err != nil {
		t.Fatalf("UpdateRecord: %v", err)
	}

	// The new limit of 3 VMs is below the 9 in use, and is accepted.
	want := customQuotas()
	if err := manager.UpdateQuotas(ctx, entity.ID, &want); err != nil {
		t.Fatalf("UpdateQuotas: %v", err)
	}
	record, err := store.GetRecord(ctx, entity.ID)
	if err != nil {
		t.Fatalf("GetRecord: %v", err)
	}
	if record.Usage == nil || record.Usage.VMs != 9 {
		t.Errorf("usage after the update = %+v, want 9 VMs", record.Usage)
	}
	if record.Limits.Storage.MaxVolumes != 7 {
		t.Errorf("MaxVolumes = %d, want the stored 7", record.Limits.Storage.MaxVolumes)
	}
}

// The use a tenant is shown is the use its record counts, on every node.
func TestManager_GetUsage_ReadsTheRecord(t *testing.T) {
	ctx := context.Background()
	iamClient, store := newMockIAMClient(), newMemRecordStore()
	entity, err := managerOn(t, iamClient, store).CreateTenant(ctx, &CreateTenantRequest{Name: "usage"})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	other := managerOn(t, iamClient, store)
	usage, err := other.GetUsage(ctx, entity.ID)
	if err != nil || usage.VMs != 0 {
		t.Fatalf("GetUsage before any create = %+v, %v; want no use", usage, err)
	}

	if err := store.UpdateRecord(ctx, entity.ID, func(r *quota.Record) error {
		r.Usage = &quota.TenantUsage{TenantID: entity.ID, VMs: 2, Containers: 3, VCPUs: 7}
		return nil
	}); err != nil {
		t.Fatalf("UpdateRecord: %v", err)
	}
	usage, err = other.GetUsage(ctx, entity.ID)
	if err != nil {
		t.Fatalf("GetUsage: %v", err)
	}
	if usage.TenantID != entity.ID || usage.VMs != 2 || usage.Containers != 3 || usage.VCPUs != 7 {
		t.Errorf("GetUsage = %+v, want the recorded 2 VMs, 3 containers, 7 vCPUs", usage)
	}

	store.err = errors.New("down")
	if _, err := other.GetUsage(ctx, entity.ID); !errors.Is(err, store.err) {
		t.Errorf("GetUsage with the store down = %v, want its error and not zero use", err)
	}
}

func TestManager_QuotaStoreFailure(t *testing.T) {
	ctx := context.Background()
	iamClient, store := newMockIAMClient(), newMemRecordStore()
	manager := managerOn(t, iamClient, store)
	entity, err := manager.CreateTenant(ctx, &CreateTenantRequest{Name: "tenant-a"})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}

	store.err = errors.New("sealed")
	want := customQuotas()
	var failed ErrStorageFailed
	if err := manager.UpdateQuotas(ctx, entity.ID, &want); !errors.As(err, &failed) || !errors.Is(err, store.err) {
		t.Errorf("UpdateQuotas error = %v, want ErrStorageFailed with its cause", err)
	}
	if _, err := manager.GetQuotas(ctx, entity.ID); !errors.As(err, &failed) {
		t.Errorf("GetQuotas error = %v, want ErrStorageFailed and not the defaults", err)
	}
	_, err = manager.CreateTenant(ctx, &CreateTenantRequest{Name: "tenant-b", ComputeQuota: &want.Compute})
	if !errors.As(err, &failed) {
		t.Errorf("CreateTenant error = %v, want ErrStorageFailed", err)
	}
	if len(iamClient.tenants) != 1 {
		t.Errorf("IAM holds %d tenants, want the failed create undone", len(iamClient.tenants))
	}

	// The refused update left nothing behind, in memory or in the store.
	store.err = nil
	assertQuotas(t, manager, entity.ID, defaultQuotas(), "after a failed update")
	cached, err := manager.GetTenant(ctx, entity.ID)
	if err != nil {
		t.Fatalf("GetTenant: %v", err)
	}
	if cached.ComputeQuota != defaultQuotas().Compute {
		t.Errorf("cached compute quota = %+v, want the defaults", cached.ComputeQuota)
	}
}
