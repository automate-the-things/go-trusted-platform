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

package commands

import (
	"context"
	"encoding/json"
	"log/slog"
	"sync"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/daemon"
	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/compute"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant/quota"
)

// platformTenantManager builds the platform tenant.Manager the daemon serves
// tenants through on every transport -- the gRPC and Unix TenantService, the
// QUIC tenant handler and /api/v1/tenants on REST all read
// daemon.Config.PlatformTenantManager. It returns nil, after logging why, when
// the QuicBaaS SDK IAM tenant client is not available.
//
// Both serve paths call it. Only the webservices path used to build the
// manager, so a daemon-only platformd registered TenantService and then
// answered every call with "tenant manager not initialized", served no
// /api/v1/tenants route and refused tenant requests on QUIC (#730).
//
// The manager is IAM-only: DEK isolation and the VLAN and bridge subsystems
// stay off until they are constructed at startup too (#721). The tenants'
// limits and the amounts they use are kept in the platform's store (#4112).
func platformTenantManager(logger *logging.Logger, a *app.App) *tenant.Manager {
	if a == nil {
		return nil
	}
	sdk := a.QuicBaaSSDKClient()
	if sdk == nil {
		logger.Warn("platform tenant manager not wired: QuicBaaS SDK client unavailable")
		return nil
	}
	iamClient := sdk.Identity().IAM()
	if iamClient == nil {
		logger.Warn("platform tenant manager not wired: QuicBaaS IAM client unavailable")
		return nil
	}
	// quotaStore stays an untyped nil without a store, which
	// newIAMOnlyTenantManager reads as quotas kept in memory.
	var quotaStore quota.RecordStore
	if store, err := quicbaas.NewQuotaStore(a.QuicBaaSService()); err != nil {
		logger.Warn("tenant quotas are not stored and are lost at a restart", "error", err)
	} else {
		quotaStore = store
	}
	mgr, err := newIAMOnlyTenantManager(iamClient.Tenant(), iamClient.Role(), quotaStore)
	if err != nil {
		logger.Warn("failed to construct platform tenant manager", "error", err)
		return nil
	}
	logger.Info("platform tenant manager wired (IAM-only)")
	return mgr
}

// platformTenantID returns the platform's operating tenant — the firstboot
// system tenant pkg/app adopts when it starts the QuicBaaS factory, and the
// tenant the REST tenant guards admit across tenants. The daemon hands it to
// the TenantService so gRPC, QUIC and MCP admit the same caller. Empty when
// there is no App.
func platformTenantID(a *app.App) string {
	if a == nil {
		return ""
	}
	return a.TenantID
}

// newIAMOnlyTenantManager constructs a tenant.Manager over the IAM tenant
// client and the quota store with the subsystems that are not yet constructed
// at startup turned off, so NewManager does not refuse it for a missing DEK,
// VLAN or bridge dependency. The manager and its quota enforcer share the
// store; a nil one keeps the limits and the use in memory.
func newIAMOnlyTenantManager(tc iam.TenantClient, rc tenant.RoleReconciler, qs quota.RecordStore) (*tenant.Manager, error) {
	cfg := tenant.DefaultConfig()
	cfg.EnableDEKIsolation = false
	if qs == nil {
		qs = newMemoryQuotas()
	}
	enforcer, err := newQuotaEnforcer(qs, cfg)
	if err != nil {
		return nil, err
	}
	return tenant.NewManager(&tenant.ManagerConfig{
		QuotaEnforcer:   enforcer,
		IAMTenantClient: tc,
		IAMRoleClient:   rc,
		QuotaStore:      qs,
		Config:          cfg,
		Logger:          slog.Default(),
	})
}

// newQuotaEnforcer returns an enforcer over the records. The limits of cfg
// apply to a tenant that has none of its own.
func newQuotaEnforcer(records quota.RecordStore, cfg *tenant.Config) (*quota.Enforcer, error) {
	limits := cfg.DefaultComputeQuota
	network := cfg.DefaultNetworkQuota
	defaults := quota.TenantQuotas{
		Compute: quota.ComputeQuota{
			MaxVMs:        limits.MaxVMs,
			MaxContainers: limits.MaxContainers,
			MaxVCPUs:      limits.MaxVCPUs,
			MaxMemoryMB:   limits.MaxMemoryMB,
		},
		Network: quota.NetworkQuota{
			MaxBridges:       network.MaxBridges,
			MaxPorts:         network.MaxPorts,
			MaxBandwidthMbps: network.MaxBandwidthMbps,
		},
		Storage: quota.StorageQuota{
			MaxDiskGB:    limits.MaxDiskGB,
			MaxSnapshots: cfg.DefaultStorageQuota.MaxSnapshots,
		},
	}
	return quota.NewEnforcer(enforcerRecords{RecordStore: records}, slog.Default(),
		quota.WithDefaultLimits(func() quota.TenantQuotas { return defaults }))
}

// enforcerRecords is a record store as quota.NewEnforcer takes it. An enforcer
// with a record store uses no method of the embedded QuotaStore, which is nil.
type enforcerRecords struct {
	quota.QuotaStore
	quota.RecordStore
}

// memoryQuotas keeps the quota records of a daemon without a store, until it
// stops.
type memoryQuotas struct {
	mu sync.Mutex
	// records are encoded, so no caller shares memory with a kept record.
	records map[string][]byte
}

func newMemoryQuotas() *memoryQuotas {
	return &memoryQuotas{records: map[string][]byte{}}
}

// GetRecord implements quota.RecordStore.
func (m *memoryQuotas) GetRecord(_ context.Context, tenantID string) (*quota.Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	kept, ok := m.records[tenantID]
	if !ok {
		return nil, quota.ErrTenantNotFound{TenantID: tenantID}
	}
	record := &quota.Record{}
	return record, json.Unmarshal(kept, record)
}

// UpdateRecord implements quota.RecordStore.
func (m *memoryQuotas) UpdateRecord(_ context.Context, tenantID string, change func(*quota.Record) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	record := &quota.Record{TenantID: tenantID}
	if kept, ok := m.records[tenantID]; ok {
		if err := json.Unmarshal(kept, record); err != nil {
			return err
		}
	}
	if err := change(record); err != nil {
		return err
	}
	record.Revision++
	next, err := json.Marshal(record)
	if err != nil {
		return err
	}
	m.records[tenantID] = next
	return nil
}

// unnamedPlatformTenant counts what the operator of a daemon without a
// platform tenant creates.
const unnamedPlatformTenant = "platform"

// guardCompute makes every create of the daemon's compute orchestrator reserve
// from the quota of its caller's tenant. Both serve paths call it once the
// orchestrator and the tenant manager are set. It uses the tenant manager's
// enforcer, so there is one count; a daemon without a tenant manager checks the
// default limits in memory.
// ErrComputeWithoutQuota is returned when the compute orchestrator cannot
// reserve its creates from a quota.
type ErrComputeWithoutQuota struct{}

func (ErrComputeWithoutQuota) Error() string {
	return "the compute orchestrator does not reserve creates from tenant quotas"
}

func guardCompute(logger *logging.Logger, cfg *daemon.Config) error {
	guarded, ok := cfg.ComputeOrchestrator.(compute.QuotaGuarded)
	if !ok {
		if cfg.ComputeOrchestrator == nil {
			return nil
		}
		return ErrServeStartup{Phase: "compute quota wiring", Cause: ErrComputeWithoutQuota{}}
	}
	var enforcer *quota.Enforcer
	if cfg.PlatformTenantManager != nil {
		enforcer = cfg.PlatformTenantManager.QuotaEnforcer()
	}
	if enforcer == nil {
		var err error
		if enforcer, err = newQuotaEnforcer(newMemoryQuotas(), tenant.DefaultConfig()); err != nil {
			return ErrServeStartup{Phase: "compute quota wiring", Cause: err}
		}
	}
	platformTenant := cfg.PlatformTenantID
	if platformTenant == "" {
		platformTenant = unnamedPlatformTenant
	}
	guarded.SetQuotaGuard(compute.NewQuotaGuard(enforcer, func(ctx context.Context) (string, error) {
		return daemon.ComputeTenant(ctx, platformTenant)
	}, logger))
	return nil
}
