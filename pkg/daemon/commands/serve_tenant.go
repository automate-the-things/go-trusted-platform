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
	"errors"
	"log/slog"

	qbiam "github.com/jeremyhahn/go-quicbaas/pkg/iam"
	quicbaasservice "github.com/jeremyhahn/go-quicbaas/pkg/service"
	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/service"
	sdktransport "github.com/jeremyhahn/go-quicbaas/sdk/go/transport"

	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/netplan"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/vrf"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/zone"
	platformquicbaas "github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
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
// The manager attaches a VRF to each tenant it creates when the SDN
// configuration gives a network plan, and keeps the tenants' limits in the
// platform's store (#4112). DEK isolation and quota enforcement stay off until
// they are constructed at startup too (#3330).
func platformTenantManager(logger *logging.Logger, a *app.App) *tenant.Manager {
	if a == nil {
		return nil
	}
	return tenantManagerOverSDK(logger, a.QuicBaaSSDKClient(), a.QuicBaaSService(), embeddedVRFClaims(a.DAOFactory()), platformTenantID(a), a.SDNConfig)
}

// embeddedVRFClaims returns the conditional writes of the embedded QuicBaaS
// server behind factory, or a nil interface on any other backend.
func embeddedVRFClaims(factory datastore.Factory) vrfClaims {
	quicbaasFactory, ok := factory.(*platformquicbaas.Factory)
	if !ok || quicbaasFactory == nil {
		return nil
	}
	if claims := platformquicbaas.NewEntityClaims(quicbaasFactory.EmbeddedServer()); claims != nil {
		return claims
	}
	return nil
}

// tenantManagerOverSDK builds the manager of platformTenantManager over the
// platform's SDK client, embedded service, system tenant and SDN
// configuration. The tenants' limits are kept through svc; a nil svc keeps
// them in memory. The VRF numbers are claimed through claims; see vrfKVClient
// for a nil one.
func tenantManagerOverSDK(logger *logging.Logger, sdk quicbaassdk.Client, svc quicbaasservice.QuicBaaS, claims vrfClaims, systemTenant string, sdnConfig *sdn.Config) *tenant.Manager {
	if sdk == nil {
		logger.Warn("platform tenant manager not wired: QuicBaaS SDK client unavailable")
		return nil
	}
	iamClient := sdk.Identity().IAM()
	if iamClient == nil {
		logger.Warn("platform tenant manager not wired: QuicBaaS IAM client unavailable")
		return nil
	}
	network, err := tenantNetworkIdentity(sdk, claims, systemTenant, sdnConfig)
	if err != nil {
		// A tenant created without its VRF would not be isolated, so a
		// broken network configuration serves no tenants at all.
		logger.Warn("platform tenant manager not wired: tenant VRF allocator", "error", err)
		return nil
	}
	if network == nil {
		logger.Info("tenants get no VRF: the SDN configuration has no network plan")
	}
	// quotaStore stays an untyped nil without a store, which the manager
	// reads as limits kept in memory.
	var quotaStore quota.RecordStore
	if store, err := platformquicbaas.NewQuotaStore(svc); err != nil {
		logger.Warn("tenant quotas are not stored and are lost at a restart", "error", err)
	} else {
		quotaStore = store
	}
	mgr, err := newIAMOnlyTenantManager(iamClient.Tenant(), iamClient.Role(), network, quotaStore)
	if err != nil {
		logger.Warn("failed to construct platform tenant manager", "error", err)
		return nil
	}
	logger.Info("platform tenant manager wired", "vrf", network != nil)
	return mgr
}

// errPlatformTenantUnknown refuses a VRF allocator without the platform
// tenant that keeps its records.
var errPlatformTenantUnknown = errors.New("the platform tenant is not known, so VRF records cannot be kept")

// tenantNetworkIdentity returns the VRF allocator of the configured network
// plan, over records kept in the system tenant through sdk. With SDN off or
// no environment configured there is no plan to number VRFs from, and it
// returns a nil interface. With a plan and no systemTenant it returns
// errPlatformTenantUnknown: the records would have no tenant to be kept in.
func tenantNetworkIdentity(sdk quicbaassdk.Client, claims vrfClaims, systemTenant string, cfg *sdn.Config) (tenant.NetworkIdentity, error) {
	plan, err := tenantNetworkPlan(cfg)
	if err != nil || plan == nil {
		return nil, err
	}
	if systemTenant == "" {
		return nil, errPlatformTenantUnknown
	}
	store, err := vrf.NewStore(vrfKVClient{sdk: sdk, claims: claims, systemTenant: systemTenant})
	if err != nil {
		return nil, err
	}
	allocator, err := vrf.NewAllocator(plan, store)
	if err != nil {
		return nil, err
	}
	return vrfNetworkIdentity{allocator: allocator}, nil
}

// tenantNetworkPlan returns the plan the SDN configuration derived. An OVS
// failure can end the validation before the plan is made; it is then built
// here from the same environment and resolved zones, so tenants still get
// their VRFs.
func tenantNetworkPlan(cfg *sdn.Config) (*netplan.Plan, error) {
	if cfg == nil || !cfg.Enabled || cfg.Environment == nil {
		return nil, nil
	}
	if plan := cfg.Plan(); plan != nil {
		return plan, nil
	}
	zones, err := zone.Resolve(cfg.Zones)
	if err != nil {
		return nil, err
	}
	if err := zone.Validate(zones); err != nil {
		return nil, err
	}
	return netplan.New(*cfg.Environment, zones)
}

// vrfNetworkIdentity serves tenant.NetworkIdentity from the VRF allocator.
type vrfNetworkIdentity struct {
	allocator *vrf.Allocator
}

// Attach implements tenant.NetworkIdentity.
func (n vrfNetworkIdentity) Attach(ctx context.Context, tenantID string) (tenant.VRFInfo, error) {
	return vrfInfo(n.allocator.Attach(ctx, tenantID))
}

// Detach implements tenant.NetworkIdentity.
func (n vrfNetworkIdentity) Detach(ctx context.Context, tenantID string) error {
	return vrfError(n.allocator.Detach(ctx, tenantID))
}

// Get implements tenant.NetworkIdentity.
func (n vrfNetworkIdentity) Get(ctx context.Context, tenantID string) (tenant.VRFInfo, error) {
	return vrfInfo(n.allocator.Get(ctx, tenantID))
}

// vrfInfo converts an allocator answer to the tenant manager's types.
func vrfInfo(v vrf.VRF, err error) (tenant.VRFInfo, error) {
	if err != nil {
		return tenant.VRFInfo{}, vrfError(err)
	}
	return tenant.VRFInfo{Name: v.Name, L3VNI: v.L3VNI}, nil
}

// vrfError converts the allocator's not-found answer to the one the tenant
// manager knows; any other error is returned as it is.
func vrfError(err error) error {
	var none vrf.ErrVRFNotFound
	if errors.As(err, &none) {
		return tenant.ErrVRFNotAttached{TenantID: none.TenantID}
	}
	return err
}

// vrfClaims creates and removes the platform's own entities under a condition
// the store decides, so it holds between daemons.
type vrfClaims interface {
	Create(ctx context.Context, entityType string, id uint64, data []byte) (bool, error)
	CompareAndDelete(ctx context.Context, entityType string, id uint64, expected []byte) (bool, error)
}

// vrfKVClient serves vrf.Client from the platform's store. It reads through
// the SDK client, linearizable, and writes through claims, so two daemons
// over one store never take one number.
//
// claims is nil over a remote store, whose transports have no conditional
// write. The writes then go through the SDK client without a condition: the
// allocator's own lock covers one daemon, and its reads before and after a
// create only narrow the time in which two daemons can take one number.
type vrfKVClient struct {
	sdk          quicbaassdk.Client
	claims       vrfClaims
	systemTenant string
}

// scoped puts the system tenant in ctx, in place of a tenant the request
// carries, so every VRF record is in one place. The embedded service reads its
// own tenant key instead and keeps the platform's records under no tenant.
func (c vrfKVClient) scoped(ctx context.Context) context.Context {
	return sdktransport.ContextWithTenant(qbiam.ContextWithTenant(ctx, ""), c.systemTenant)
}

// Create implements vrf.Client.
func (c vrfKVClient) Create(ctx context.Context, entityType string, id uint64, data []byte) (bool, error) {
	if c.claims != nil {
		return c.claims.Create(c.scoped(ctx), entityType, id, data)
	}
	_, err := c.sdk.KV().Put(c.scoped(ctx), &service.PutRequest{
		EntityType:  entityType,
		ID:          id,
		Data:        data,
		Consistency: service.ConsistencyLevelLinearizable,
	})
	return err == nil, err
}

// CompareAndDelete implements vrf.Client.
func (c vrfKVClient) CompareAndDelete(ctx context.Context, entityType string, id uint64, expected []byte) (bool, error) {
	if c.claims != nil {
		return c.claims.CompareAndDelete(c.scoped(ctx), entityType, id, expected)
	}
	_, err := c.sdk.KV().Delete(c.scoped(ctx), &service.DeleteRequest{
		EntityType:  entityType,
		ID:          id,
		Consistency: service.ConsistencyLevelLinearizable,
	})
	return err == nil, err
}

// List implements vrf.Client.
func (c vrfKVClient) List(ctx context.Context, entityType string, pageSize uint64, pageToken string) ([]*service.Entity, string, error) {
	resp, err := c.sdk.KV().List(c.scoped(ctx), &service.ListRequest{
		EntityType:  entityType,
		Consistency: service.ConsistencyLevelLinearizable,
		PageSize:    pageSize,
		PageToken:   pageToken,
	})
	if err != nil {
		return nil, "", err
	}
	return resp.Entities, platformquicbaas.NextPageToken(pageSize, len(resp.Entities), resp.NextPageToken), nil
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
// client with the subsystems that are not yet constructed at startup turned
// off, so NewManager does not refuse it for a missing DEK dependency. A nil
// network attaches no VRFs, and a nil quota store keeps the limits in memory.
func newIAMOnlyTenantManager(tc iam.TenantClient, rc tenant.RoleReconciler, network tenant.NetworkIdentity, qs quota.RecordStore) (*tenant.Manager, error) {
	cfg := tenant.DefaultConfig()
	cfg.EnableDEKIsolation = false
	return tenant.NewManager(&tenant.ManagerConfig{
		IAMTenantClient: tc,
		IAMRoleClient:   rc,
		Network:         network,
		QuotaStore:      qs,
		Config:          cfg,
		Logger:          slog.Default(),
	})
}
