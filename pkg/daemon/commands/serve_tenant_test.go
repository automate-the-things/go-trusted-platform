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
	"bytes"
	"context"
	"fmt"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-quicbaas/pkg/tenantctx"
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
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant/quota"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenantbind"
)

// stubTenantClient satisfies iam.TenantClient. Construction never calls it;
// any method a test reaches panics on the nil embedded interface, which is
// the failure we want if construction starts doing I/O.
type stubTenantClient struct{ iam.TenantClient }

// stubRoleClient satisfies tenant.RoleReconciler the same way.
type stubRoleClient struct{ iam.RoleClient }

func TestNewIAMOnlyTenantManager_BuildsWithoutOptionalSubsystems(t *testing.T) {
	mgr, err := newIAMOnlyTenantManager(stubTenantClient{}, stubRoleClient{}, nil, nil)
	require.NoError(t, err)
	assert.NotNil(t, mgr)
}

func TestNewIAMOnlyTenantManager_RefusesMissingIAMClient(t *testing.T) {
	mgr, err := newIAMOnlyTenantManager(nil, stubRoleClient{}, nil, nil)
	require.Error(t, err)
	assert.Nil(t, mgr)
}

func TestNewIAMOnlyTenantManager_RefusesMissingRoleClient(t *testing.T) {
	// Without a role client a new tenant would be created with no roles,
	// and every user mirrored into it would fail (#641).
	mgr, err := newIAMOnlyTenantManager(stubTenantClient{}, nil, nil, nil)
	require.Error(t, err)
	assert.Nil(t, mgr)
}

// knownTenantClient answers a read for any tenant.
type knownTenantClient struct{ iam.TenantClient }

func (knownTenantClient) Get(_ context.Context, id string) (*iam.Tenant, error) {
	return &iam.Tenant{ID: id, Name: id}, nil
}

// oneRecordStore holds the stored limits of every tenant asked for.
type oneRecordStore struct{ quota.RecordStore }

func (oneRecordStore) GetRecord(_ context.Context, tenantID string) (*quota.Record, error) {
	return &quota.Record{
		TenantID: tenantID,
		Limits:   &quota.TenantQuotas{Compute: quota.ComputeQuota{MaxVMs: 3}},
	}, nil
}

func TestNewIAMOnlyTenantManager_ReadsStoredQuotas(t *testing.T) {
	mgr, err := newIAMOnlyTenantManager(knownTenantClient{}, stubRoleClient{}, nil, oneRecordStore{})
	require.NoError(t, err)
	quotas, err := mgr.GetQuotas(context.Background(), "tenant-a")
	require.NoError(t, err)
	assert.Equal(t, int64(3), quotas.Compute.MaxVMs)
}

func TestPlatformTenantManager_NilAppWiresNothing(t *testing.T) {
	assert.Nil(t, platformTenantManager(logging.NewLogger(0, nil), nil))
}

func TestPlatformTenantManager_NoSDKClientWiresNothing(t *testing.T) {
	// An App whose QuicBaaS SDK client was never started has no IAM tenant
	// client to build on; the daemon then runs without tenant transports
	// rather than with a manager that fails every call.
	assert.Nil(t, platformTenantManager(logging.NewLogger(0, nil), &app.App{}))
}

func TestPlatformTenantID_NamesTheAppTenant(t *testing.T) {
	// The TenantService admits this tenant across tenants, as the REST
	// tenant guards do; it must be the tenant the App runs as.
	assert.Equal(t, "system-tenant", platformTenantID(&app.App{TenantID: "system-tenant"}))
}

func TestPlatformTenantID_NilAppNamesNone(t *testing.T) {
	// No App means no system tenant, so no tenant-bound caller may act
	// across tenants.
	assert.Empty(t, platformTenantID(nil))
}

// vrfTestSDK is an SDK client with the IAM tenant and role calls and the KV
// calls that tenant creation and deletion make.
type vrfTestSDK struct {
	quicbaassdk.Client
	iam *vrfTestIAM
	kv  *vrfTestKV
}

func newVRFTestSDK() *vrfTestSDK {
	return &vrfTestSDK{
		iam: &vrfTestIAM{tenants: vrfTestTenants{byID: map[string]*iam.Tenant{}}},
		kv:  &vrfTestKV{byTenant: map[string]map[uint64][]byte{}},
	}
}

func (s *vrfTestSDK) Identity() quicbaassdk.IdentityService { return s }
func (s *vrfTestSDK) IAM() quicbaassdk.IAMClient            { return s.iam }
func (s *vrfTestSDK) KV() quicbaassdk.KVClient              { return s.kv }

type vrfTestIAM struct {
	iam.Client
	tenants vrfTestTenants
}

func (c *vrfTestIAM) Tenant() iam.TenantClient { return &c.tenants }
func (c *vrfTestIAM) Role() iam.RoleClient     { return vrfTestRoles{} }

type vrfTestRoles struct{ iam.RoleClient }

func (vrfTestRoles) Reconcile(_ context.Context, tenantID string) (*iam.ReconcileRolesResponse, error) {
	return &iam.ReconcileRolesResponse{TenantID: tenantID}, nil
}

type vrfTestTenants struct {
	iam.TenantClient
	byID map[string]*iam.Tenant
}

func (c *vrfTestTenants) Create(_ context.Context, req *iam.CreateTenantRequest) (*iam.Tenant, error) {
	id := req.ID
	if id == "" {
		id = req.Name + "-id"
	}
	c.byID[id] = &iam.Tenant{ID: id, Name: req.Name}
	return c.byID[id], nil
}

func (c *vrfTestTenants) Get(_ context.Context, id string) (*iam.Tenant, error) {
	if found, ok := c.byID[id]; ok {
		return found, nil
	}
	return nil, tenant.ErrTenantNotFound{ID: id}
}

func (c *vrfTestTenants) List(context.Context, *iam.ListTenantsRequest) (*iam.ListTenantsResponse, error) {
	resp := &iam.ListTenantsResponse{}
	for _, found := range c.byID {
		resp.Tenants = append(resp.Tenants, *found)
	}
	return resp, nil
}

func (c *vrfTestTenants) Delete(_ context.Context, id string) error {
	delete(c.byID, id)
	return nil
}

// vrfTestKV keeps records by the tenant the call's context names, as the
// embedded transport scopes them, and lists one record a page.
type vrfTestKV struct {
	quicbaassdk.KVClient
	byTenant map[string]map[uint64][]byte
	weak     int // calls that did not ask for linearizable consistency
}

func (k *vrfTestKV) records(ctx context.Context, level service.ConsistencyLevel) map[uint64][]byte {
	if level != service.ConsistencyLevelLinearizable {
		k.weak++
	}
	id := sdktransport.TenantFromContext(ctx)
	if k.byTenant[id] == nil {
		k.byTenant[id] = map[uint64][]byte{}
	}
	return k.byTenant[id]
}

func (k *vrfTestKV) Put(ctx context.Context, req *service.PutRequest) (*service.PutResponse, error) {
	k.records(ctx, req.Consistency)[req.ID] = req.Data
	return &service.PutResponse{ID: req.ID}, nil
}

func (k *vrfTestKV) Delete(ctx context.Context, req *service.DeleteRequest) (*service.DeleteResponse, error) {
	delete(k.records(ctx, req.Consistency), req.ID)
	return &service.DeleteResponse{}, nil
}

func (k *vrfTestKV) List(ctx context.Context, req *service.ListRequest) (*service.ListResponse, error) {
	var after uint64
	if req.PageToken != "" {
		v, err := strconv.ParseUint(req.PageToken, 10, 64)
		if err != nil {
			return nil, err
		}
		after = v
	}
	var next uint64
	records := k.records(ctx, req.Consistency)
	for id := range records {
		if id > after && (next == 0 || id < next) {
			next = id
		}
	}
	if next == 0 {
		return &service.ListResponse{}, nil
	}
	return &service.ListResponse{
		Entities:      []*service.Entity{{ID: next, EntityType: req.EntityType, Data: records[next]}},
		NextPageToken: strconv.FormatUint(next, 10),
	}, nil
}

// maxVRFListCalls ends a test whose caller keeps asking for pages.
const maxVRFListCalls = 10

// vrfPagingKV lists records 1 to total. With joined set it ignores the page
// token and answers every record with the first page's token, as the
// in-process transport does over a server that sends all pages; otherwise it
// answers one page at a time.
type vrfPagingKV struct {
	quicbaassdk.KVClient
	total  int
	joined bool
	calls  int
}

func (k *vrfPagingKV) List(_ context.Context, req *service.ListRequest) (*service.ListResponse, error) {
	k.calls++
	if k.calls > maxVRFListCalls {
		return nil, fmt.Errorf("list called more than %d times", maxVRFListCalls)
	}
	start := 0
	if req.PageToken != "" && !k.joined {
		n, err := strconv.Atoi(req.PageToken)
		if err != nil {
			return nil, err
		}
		start = n
	}
	end := min(start+int(req.PageSize), k.total)
	resp := &service.ListResponse{}
	if end < k.total {
		resp.NextPageToken = strconv.Itoa(end)
	}
	if k.joined {
		end = k.total
	}
	for id := start + 1; id <= end; id++ {
		resp.Entities = append(resp.Entities, &service.Entity{ID: uint64(id), EntityType: req.EntityType})
	}
	return resp, nil
}

type vrfPagingSDK struct {
	quicbaassdk.Client
	kv *vrfPagingKV
}

func (s vrfPagingSDK) KV() quicbaassdk.KVClient { return s.kv }

// A caller that follows the page token until it is empty gets every record
// once from both kinds of server.
func TestVRFKVClient_List_FollowsTokenToTheEnd(t *testing.T) {
	tests := []struct {
		name  string
		kv    vrfPagingKV
		calls int
	}{
		{"joined pages, 101 records", vrfPagingKV{total: 101, joined: true}, 1},
		{"joined pages, 250 records", vrfPagingKV{total: 250, joined: true}, 1},
		{"real pages, 250 records", vrfPagingKV{total: 250}, 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			kv := tt.kv
			c := vrfKVClient{sdk: vrfPagingSDK{kv: &kv}, systemTenant: "system"}
			seen := map[uint64]int{}
			token := ""
			for {
				entities, next, err := c.List(context.Background(), "sdn_tenant_vrf", 100, token)
				require.NoError(t, err)
				for _, e := range entities {
					seen[e.ID]++
				}
				if next == "" {
					break
				}
				token = next
			}
			assert.Len(t, seen, kv.total)
			for id, n := range seen {
				assert.Equal(t, 1, n, "record %d", id)
			}
			assert.Equal(t, tt.calls, kv.calls)
		})
	}
}

func TestPlatformTenantManager_WiresVRFAllocator(t *testing.T) {
	validated := &sdn.Config{Enabled: true, Environment: &netplan.Environment{ID: 4}}
	require.NoError(t, validated.Validate())
	require.NotNil(t, validated.Plan())
	plan, err := netplan.New(netplan.Environment{ID: 4}, zone.Defaults())
	require.NoError(t, err)

	for name, cfg := range map[string]*sdn.Config{
		"validated plan": validated,
		// An OVS failure ends the validation before the plan is made.
		"plan not derived": {Enabled: true, Environment: &netplan.Environment{ID: 4}},
	} {
		t.Run(name, func(t *testing.T) {
			sdk := newVRFTestSDK()
			mgr := tenantManagerOverSDK(logging.NewLogger(0, nil), sdk, nil, nil, "system-tenant", cfg)
			require.NotNil(t, mgr)

			// The caller's tenant does not decide where the record is kept.
			ctx := sdktransport.ContextWithTenant(context.Background(), "caller-tenant")
			for i, tenantName := range []string{"acme", "globex"} {
				created, err := mgr.CreateTenant(ctx, &tenant.CreateTenantRequest{Name: tenantName})
				require.NoError(t, err)
				want, err := plan.TenantL3VNI(uint32(i + 1))
				require.NoError(t, err)
				require.NotNil(t, created.VRF)
				assert.Equal(t, want, created.VRF.L3VNI)

				mgr.InvalidateCache("")
				got, err := mgr.GetTenant(ctx, created.ID)
				require.NoError(t, err)
				assert.Equal(t, created.VRF, got.VRF)
			}
			assert.Len(t, sdk.kv.byTenant["system-tenant"], 2)
			assert.Len(t, sdk.kv.byTenant, 1, "records are only in the system tenant")
			assert.Zero(t, sdk.kv.weak, "every call is linearizable")

			list, _, err := mgr.ListTenants(ctx, 10, 0)
			require.NoError(t, err)
			require.Len(t, list, 2)
			require.NoError(t, mgr.DeleteTenant(ctx, list[0].ID))
			assert.Len(t, sdk.kv.byTenant["system-tenant"], 1)

			// A tenant without a record reads as one without a VRF.
			sdk.kv.byTenant["system-tenant"] = nil
			got, err := mgr.GetTenant(ctx, list[1].ID)
			require.NoError(t, err)
			assert.Nil(t, got.VRF)
		})
	}
}

// vrfTestClaims decides its writes over the records of a vrfTestKV, as the
// embedded node does.
type vrfTestClaims struct{ kv *vrfTestKV }

func (c vrfTestClaims) Create(ctx context.Context, _ string, id uint64, data []byte) (bool, error) {
	tenantID := sdktransport.TenantFromContext(ctx)
	records := c.kv.byTenant[tenantID]
	if records == nil {
		records = map[uint64][]byte{}
		c.kv.byTenant[tenantID] = records
	}
	if _, taken := records[id]; taken {
		return false, nil
	}
	records[id] = data
	return true, nil
}

func (c vrfTestClaims) CompareAndDelete(ctx context.Context, _ string, id uint64, expected []byte) (bool, error) {
	tenantID := sdktransport.TenantFromContext(ctx)
	stored, ok := c.kv.byTenant[tenantID][id]
	if !ok || !bytes.Equal(stored, expected) {
		return false, nil
	}
	delete(c.kv.byTenant[tenantID], id)
	return true, nil
}

// With the embedded store's conditional writes, a VRF record another daemon
// wrote is neither replaced nor removed.
func TestVRFKVClient_ClaimsDecideTheWrites(t *testing.T) {
	ctx := sdktransport.ContextWithTenant(context.Background(), "caller-tenant")
	sdk := newVRFTestSDK()
	c := vrfKVClient{sdk: sdk, claims: vrfTestClaims{kv: sdk.kv}, systemTenant: "system-tenant"}
	embedded, bound := tenantctx.Lookup(c.scoped(tenantbind.Tenant(ctx, "caller-tenant")))
	assert.True(t, bound && tenantctx.IsSystem(embedded),
		"the embedded service keeps the records in the platform's keyspace")

	created, err := c.Create(ctx, "vrf", 1, []byte("theirs"))
	require.NoError(t, err)
	assert.True(t, created)
	created, err = c.Create(ctx, "vrf", 1, []byte("ours"))
	require.NoError(t, err)
	assert.False(t, created)
	deleted, err := c.CompareAndDelete(ctx, "vrf", 1, []byte("ours"))
	require.NoError(t, err)
	assert.False(t, deleted)
	assert.Equal(t, map[string]map[uint64][]byte{"system-tenant": {1: []byte("theirs")}}, sdk.kv.byTenant)
	deleted, err = c.CompareAndDelete(ctx, "vrf", 1, []byte("theirs"))
	require.NoError(t, err)
	assert.True(t, deleted)
}

// The allocator the daemon builds uses the claims it is given: with a store
// that refuses every create, no tenant gets a VRF.
func TestTenantNetworkIdentity_AttachesThroughTheClaims(t *testing.T) {
	cfg := &sdn.Config{Enabled: true, Environment: &netplan.Environment{ID: 4}}
	sdk := newVRFTestSDK()
	network, err := tenantNetworkIdentity(sdk, refusingVRFClaims{}, "system-tenant", cfg)
	require.NoError(t, err)
	_, err = network.Attach(context.Background(), "tenant-a")
	var contended vrf.ErrContended
	require.ErrorAs(t, err, &contended)
	assert.Empty(t, sdk.kv.byTenant["system-tenant"])
}

type refusingVRFClaims struct{ vrfClaims }

func (refusingVRFClaims) Create(context.Context, string, uint64, []byte) (bool, error) {
	return false, nil
}

func TestEmbeddedVRFClaims_NilWithoutAnEmbeddedServer(t *testing.T) {
	assert.True(t, embeddedVRFClaims(nil) == nil, "a nil interface, not a typed nil")
	assert.True(t, embeddedVRFClaims(&platformquicbaas.Factory{}) == nil, "a nil interface, not a typed nil")
}

func TestPlatformTenantManager_NoNetworkPlanAttachesNoVRF(t *testing.T) {
	for name, cfg := range map[string]*sdn.Config{
		"no sdn section": nil,
		"sdn off":        {Environment: &netplan.Environment{ID: 4}},
		"no environment": {Enabled: true},
	} {
		t.Run(name, func(t *testing.T) {
			sdk := newVRFTestSDK()
			network, err := tenantNetworkIdentity(sdk, nil, "system-tenant", cfg)
			require.NoError(t, err)
			require.True(t, network == nil, "a nil interface, not a typed nil")

			mgr := tenantManagerOverSDK(logging.NewLogger(0, nil), sdk, nil, nil, "system-tenant", cfg)
			require.NotNil(t, mgr)
			created, err := mgr.CreateTenant(context.Background(), &tenant.CreateTenantRequest{Name: "acme"})
			require.NoError(t, err)
			assert.Nil(t, created.VRF)
			assert.Empty(t, sdk.kv.byTenant)
		})
	}
}

func TestPlatformTenantManager_BadNetworkPlanServesNoTenants(t *testing.T) {
	cfg := &sdn.Config{Enabled: true, Environment: &netplan.Environment{ID: 4, Overrides: []netplan.Override{{Zone: "no-such-zone", VLAN: 50}}}}
	assert.Nil(t, tenantManagerOverSDK(logging.NewLogger(0, nil), newVRFTestSDK(), nil, nil, "system-tenant", cfg))
}

func TestPlatformTenantManager_NoPlatformTenant(t *testing.T) {
	// A record kept under no tenant would not be found again, so a network
	// plan without a platform tenant serves no tenants.
	planned := &sdn.Config{Enabled: true, Environment: &netplan.Environment{ID: 4}}
	sdk := newVRFTestSDK()
	network, err := tenantNetworkIdentity(sdk, nil, "", planned)
	require.ErrorIs(t, err, errPlatformTenantUnknown)
	assert.Nil(t, network)
	assert.Nil(t, tenantManagerOverSDK(logging.NewLogger(0, nil), sdk, nil, nil, "", planned))

	// Without a plan there are no records to keep.
	network, err = tenantNetworkIdentity(sdk, nil, "", nil)
	require.NoError(t, err)
	assert.Nil(t, network)
	assert.NotNil(t, tenantManagerOverSDK(logging.NewLogger(0, nil), sdk, nil, nil, "", nil))
}

func TestTenantNetworkPlan_RefusesZonesThatDoNotValidate(t *testing.T) {
	// The zones resolve, and only their validation finds the zone that
	// nothing declares.
	zones := []zone.ZoneConfig{{Name: zone.ZoneStorage, IsolateFrom: []zone.Zone{"no-such-zone"}}}
	resolved, err := zone.Resolve(zones)
	require.NoError(t, err)
	_, err = netplan.New(netplan.Environment{ID: 4}, resolved)
	require.NoError(t, err)

	plan, err := tenantNetworkPlan(&sdn.Config{Enabled: true, Environment: &netplan.Environment{ID: 4}, Zones: zones})
	var unknown zone.ErrUnknownZoneRef
	require.ErrorAs(t, err, &unknown)
	assert.Equal(t, zone.Zone("no-such-zone"), unknown.Target)
	assert.Nil(t, plan)
}
