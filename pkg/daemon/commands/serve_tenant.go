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
	"github.com/jeremyhahn/go-trusted-platform/pkg/internal/computequota"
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
// stay off until they are constructed at startup too (#721). quotas are the
// tenants' limits and the amounts they use, see platformQuotas.
func platformTenantManager(logger *logging.Logger, a *app.App, quotas computequota.Quotas) *tenant.Manager {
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
	mgr, err := newIAMOnlyTenantManager(iamClient.Tenant(), iamClient.Role(), quotas)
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

// platformQuotas are the tenants' quotas, which the tenant manager and the
// compute orchestrator share: the limits and the amounts in use, kept in the
// platform's store (#4112). Without a store they are kept in memory.
func platformQuotas(logger *logging.Logger, a *app.App) (computequota.Quotas, error) {
	var records quota.RecordStore = newMemoryQuotas()
	if a != nil {
		store, err := quicbaas.NewQuotaStore(a.QuicBaaSService())
		if err != nil {
			logger.Warn("tenant quotas are not stored and are lost at a restart", "error", err)
		} else {
			records = store
		}
	}
	return newQuotas(records)
}

// newQuotas returns the quotas over the records, with the default limits of a
// tenant that has none of its own.
func newQuotas(records quota.RecordStore) (computequota.Quotas, error) {
	enforcer, err := newQuotaEnforcer(records, tenant.DefaultConfig())
	if err != nil {
		return computequota.Quotas{}, ErrServeStartup{Phase: "tenant quota wiring", Cause: err}
	}
	return computequota.Quotas{Enforcer: enforcer, Records: records}, nil
}

// newIAMOnlyTenantManager constructs a tenant.Manager over the IAM tenant
// client and the quotas with the subsystems that are not yet constructed at
// startup turned off, so NewManager does not refuse it for a missing DEK, VLAN
// or bridge dependency.
func newIAMOnlyTenantManager(tc iam.TenantClient, rc tenant.RoleReconciler, quotas computequota.Quotas) (*tenant.Manager, error) {
	cfg := tenant.DefaultConfig()
	cfg.EnableDEKIsolation = false
	return tenant.NewManager(&tenant.ManagerConfig{
		QuotaEnforcer:   quotas.Enforcer,
		IAMTenantClient: tc,
		IAMRoleClient:   rc,
		QuotaStore:      quotas.Records,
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

// errComputeWithoutQuota is returned when the compute orchestrator cannot
// reserve its creates from a quota.
type errComputeWithoutQuota struct{}

func (errComputeWithoutQuota) Error() string {
	return "the compute orchestrator does not reserve creates from tenant quotas"
}

// guardCompute makes every create of the daemon's compute orchestrator reserve
// from the quota of its caller's tenant. Both serve paths call it once the
// orchestrator is set, with the quotas the tenant manager uses, so there is one
// count.
func guardCompute(logger *logging.Logger, cfg *daemon.Config, quotas computequota.Quotas) error {
	guarded, ok := cfg.ComputeOrchestrator.(computequota.Guarded)
	if !ok {
		if cfg.ComputeOrchestrator == nil {
			return nil
		}
		return ErrServeStartup{Phase: "compute quota wiring", Cause: errComputeWithoutQuota{}}
	}
	platformTenant := cfg.PlatformTenantID
	if platformTenant == "" {
		platformTenant = unnamedPlatformTenant
	}
	guarded.SetQuotaGuard(computequota.New(quotas, computequota.CallerTenant(platformTenant), logger))
	return nil
}
