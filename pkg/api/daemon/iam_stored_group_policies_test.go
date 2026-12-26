//go:build iam

package daemon

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	qbiam "github.com/jeremyhahn/go-quicbaas/pkg/iam"
	"github.com/jeremyhahn/go-quicbaas/pkg/tenantctx"
	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"

	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

// memoryPolicies is a stored policy provider over IAM's in-memory storage.
type memoryPolicies struct {
	storage   *qbiam.MemoryStorage
	tenantErr error
	listErr   error
	noEngine  bool
	policyErr map[string]error
	flagged   map[string]*qbiam.StoredPolicyDecodeError
}

// memoryTenants lists the tenants of the storage; nothing else is called.
type memoryTenants struct {
	qbiam.TenantManager
	storage *qbiam.MemoryStorage
	listErr error
}

func (m memoryTenants) ListTenants(ctx context.Context, opts qbiam.ListOptions) ([]*qbiam.Tenant, error) {
	if m.listErr != nil {
		return nil, m.listErr
	}
	return m.storage.ListTenants(ctx, opts)
}

// memoryPolicyStorage is the storage with one tenant's list made unreadable
// or answered with a flagged record.
type memoryPolicyStorage struct {
	*qbiam.MemoryStorage
	policyErr map[string]error
	flagged   map[string]*qbiam.StoredPolicyDecodeError
}

func (m memoryPolicyStorage) ListPolicies(ctx context.Context, tenantID string, opts qbiam.ListOptions) ([]*qbiam.Policy, error) {
	if err := m.policyErr[tenantID]; err != nil {
		return nil, err
	}
	if loadErr := m.flagged[tenantID]; loadErr != nil {
		return []*qbiam.Policy{{Metadata: qbiam.PolicyMetadata{Name: loadErr.Name, Tenant: tenantID}, LoadError: loadErr}}, nil
	}
	return m.MemoryStorage.ListPolicies(ctx, tenantID, opts)
}

func (m memoryPolicies) GetTenantManager(context.Context) (qbiam.TenantManager, error) {
	if m.tenantErr != nil {
		return nil, m.tenantErr
	}
	return memoryTenants{storage: m.storage, listErr: m.listErr}, nil
}

func (m memoryPolicies) GetPolicyEngine(context.Context) (*qbiam.PolicyEngine, error) {
	if m.noEngine {
		return nil, nil
	}
	return qbiam.NewPolicyEngine(qbiam.PolicyEngineOptions{
		Storage: memoryPolicyStorage{MemoryStorage: m.storage, policyErr: m.policyErr, flagged: m.flagged},
	}), nil
}

// policyByRole is a policy document that names no group.
const policyByRole = "subjects: {roles: [ops]}\n" + policyRuleYAML + "}\n"

// policyStore is an in-memory store with the tenants acme and globex and
// the given policy documents by tenant and name.
func policyStore(t *testing.T, documents map[string]map[string]string) *qbiam.MemoryStorage {
	t.Helper()
	ctx := context.Background()
	storage := qbiam.NewMemoryStorage()
	for _, id := range []string{"acme", "globex"} {
		require.NoError(t, storage.CreateTenant(ctx, &qbiam.Tenant{ID: id, Name: id}))
		for name, spec := range documents[id] {
			policy, err := qbiam.ParsePolicyYAML([]byte(spec), qbiam.PolicyMetadata{Name: name, Tenant: id})
			require.NoError(t, err)
			require.NoError(t, storage.CreatePolicy(ctx, id, policy))
		}
	}
	return storage
}

// TestWarnStoredGroupPolicies: the stored policies that name a group are all
// named in one error with their tenant, sorted, and no other policy is.
func TestWarnStoredGroupPolicies(t *testing.T) {
	allowByGroup := "subjects: {groups: [ops]}\nrules:\n- {name: r, effect: allow, actions: ['*'], resources: ['*']}\n"
	for name, tc := range map[string]struct {
		documents map[string]map[string]string
		want      []StoredPolicyRef
	}{
		"none": {documents: map[string]map[string]string{"acme": {"by-role": policyByRole}}},
		"deny by group": {
			documents: map[string]map[string]string{"acme": {"by-group": groupPolicyDocuments["subjects"], "by-role": policyByRole}},
			want:      []StoredPolicyRef{{"acme", "by-group"}},
		},
		"allow by group": {
			documents: map[string]map[string]string{"acme": {"allow": allowByGroup}},
			want:      []StoredPolicyRef{{"acme", "allow"}},
		},
		"condition": {
			documents: map[string]map[string]string{"globex": {"by-condition": groupPolicyDocuments["when"]}},
			want:      []StoredPolicyRef{{"globex", "by-condition"}},
		},
		"two tenants": {
			documents: map[string]map[string]string{
				"globex": {"b": groupPolicyDocuments["when"], "a": groupPolicyDocuments["unless"]},
				"acme":   {"z": groupPolicyDocuments["subjects"], "by-role": policyByRole},
			},
			want: []StoredPolicyRef{{"acme", "z"}, {"globex", "a"}, {"globex", "b"}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			err := checkStoredGroupPolicies(context.Background(), memoryPolicies{storage: policyStore(t, tc.documents)})
			if len(tc.want) == 0 {
				require.NoError(t, err)
				return
			}
			var named ErrStoredPoliciesNameGroups
			require.ErrorAs(t, err, &named)
			require.Equal(t, tc.want, named.Policies)
			require.True(t, isStoredPolicyRefusal(err))
			for _, ref := range tc.want {
				require.ErrorContains(t, err, `tenant "`+ref.TenantID+`" policy "`+ref.Name+`"`)
			}
			require.ErrorContains(t, err, "remove or rewrite these policies with the release that ran before, then update")
		})
	}
}

// TestWarnStoredGroupPoliciesUnreadable: a store that cannot be read is an
// error that names the part, and the tenant of a policy list.
func TestWarnStoredGroupPoliciesUnreadable(t *testing.T) {
	boom := errors.New("boom")
	storage := policyStore(t, nil)
	flagged := &qbiam.StoredPolicyDecodeError{TenantID: "globex", Name: "old", Reason: "unknown key"}
	for name, tc := range map[string]struct {
		provider storedPolicyProvider
		want     ErrStoredPoliciesUnreadable
	}{
		"no embedded store": {nil, ErrStoredPoliciesUnreadable{Part: "policy engine", Cause: errStoredPolicyServiceMissing}},
		"tenant manager":    {memoryPolicies{tenantErr: boom}, ErrStoredPoliciesUnreadable{Part: "tenant manager", Cause: boom}},
		"policy engine": {memoryPolicies{storage: storage, noEngine: true},
			ErrStoredPoliciesUnreadable{Part: "policy engine", Cause: errStoredPolicyServiceMissing}},
		"tenant list": {memoryPolicies{storage: storage, listErr: boom}, ErrStoredPoliciesUnreadable{Part: "tenant list", Cause: boom}},
		"policy list": {memoryPolicies{storage: storage, policyErr: map[string]error{"globex": boom}},
			ErrStoredPoliciesUnreadable{Part: "policy list", TenantID: "globex", Cause: boom}},
		"policy record": {memoryPolicies{storage: storage, flagged: map[string]*qbiam.StoredPolicyDecodeError{"globex": flagged}},
			ErrStoredPoliciesUnreadable{Part: "policy document", TenantID: "globex", Policy: "old", Cause: flagged}},
	} {
		t.Run(name, func(t *testing.T) {
			err := checkStoredGroupPolicies(context.Background(), tc.provider)
			var unreadable ErrStoredPoliciesUnreadable
			require.ErrorAs(t, err, &unreadable)
			require.ErrorIs(t, err, tc.want.Cause)
			require.Equal(t, tc.want.Part, unreadable.Part)
			require.Equal(t, tc.want.TenantID, unreadable.TenantID)
			require.Equal(t, tc.want.Policy, unreadable.Policy)
			require.ErrorContains(t, err, tc.want.Part)
			require.ErrorContains(t, err, tc.want.TenantID)
			require.True(t, isStoredPolicyRefusal(err))
		})
	}
}

// TestEmbeddedServiceProvidesStoredPolicies: the running embedded service is
// the provider the check at start asks, so the check is not skipped there. A
// policy stored through the SDK for a tenant is found by the check.
func TestEmbeddedServiceProvidesStoredPolicies(t *testing.T) {
	a := &app.App{
		Logger: logging.DefaultLogger(), Hostname: "harness", Domain: "example.internal",
		PlatformDir: t.TempDir(), QuicBaaSConfig: quicbaas.MemoryTestConfig(t),
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		require.NoError(t, a.Close(stopCtx))
	})
	_, err := a.ServiceRegistry()
	require.NoError(t, err)
	svc, err := NewIAMService(a, iamServiceTestLogger())
	require.NoError(t, err)
	require.True(t, svc.EmbeddedBackend())

	require.NotNil(t, embeddedPolicies(a))
	require.NoError(t, svc.checkStoredPolicies(context.Background()))

	_, err = svc.Tenant().Create(context.Background(), &sdkiam.CreateTenantRequest{ID: "acme", Name: "acme"})
	require.NoError(t, err)
	_, err = svc.Policy().Create(tenantctx.WithTenant(context.Background(), "acme"), "acme",
		&sdkiam.CreatePolicyRequest{Name: "by-group", SpecYAML: []byte(groupPolicyDocuments["subjects"])})
	require.NoError(t, err)

	var named ErrStoredPoliciesNameGroups
	require.ErrorAs(t, svc.Start(context.Background()), &named)
	require.Equal(t, []StoredPolicyRef{{"acme", "by-group"}}, named.Policies)
	require.False(t, svc.IsRunning())
}

// remotePolicies is a remote IAM service that answers one tenant and one
// policy per page.
type remotePolicies struct {
	quicbaassdk.IAMClient
	documents map[string]string // by "tenant/name", in the order of names
	names     map[string][]string
	tenants   []string
	err       error
}

type remoteTenantClient struct {
	quicbaassdk.IAMTenantClient
	remote *remotePolicies
}

type remotePolicyClient struct {
	quicbaassdk.IAMPolicyClient
	remote *remotePolicies
}

func (r *remotePolicies) Tenant() quicbaassdk.IAMTenantClient { return remoteTenantClient{remote: r} }
func (r *remotePolicies) Policy() quicbaassdk.IAMPolicyClient { return remotePolicyClient{remote: r} }
func (r *remotePolicies) Close() error                        { return nil }

// onePage is the entry after cursor and the cursor of the entry after it.
func onePage(all []string, cursor string) (entry []string, next string) {
	i := 0
	for cursor != "" && i < len(all) && all[i] != cursor {
		i++
	}
	if i >= len(all) {
		return nil, ""
	}
	if i+1 < len(all) {
		next = all[i+1]
	}
	return all[i : i+1], next
}

func (c remoteTenantClient) List(_ context.Context, req *sdkiam.ListTenantsRequest) (*sdkiam.ListTenantsResponse, error) {
	if c.remote.err != nil {
		return nil, c.remote.err
	}
	resp := &sdkiam.ListTenantsResponse{}
	ids, next := onePage(c.remote.tenants, req.PageToken)
	for _, id := range ids {
		resp.Tenants = append(resp.Tenants, sdkiam.Tenant{ID: id})
	}
	resp.Pagination.NextPageToken = next
	return resp, nil
}

func (c remotePolicyClient) List(ctx context.Context, tenantID string, req *sdkiam.ListPoliciesRequest) (*sdkiam.ListPoliciesResponse, error) {
	if bound, _ := tenantctx.Lookup(ctx); bound != tenantID {
		return nil, errors.New("the call is not bound to the tenant")
	}
	resp := &sdkiam.ListPoliciesResponse{}
	names, next := onePage(c.remote.names[tenantID], req.Cursor)
	for _, name := range names {
		resp.Policies = append(resp.Policies, sdkiam.Policy{Name: name, TenantID: tenantID})
	}
	resp.NextCursor, resp.HasMore = next, next != ""
	return resp, nil
}

func (c remotePolicyClient) Get(_ context.Context, tenantID, name string) (*sdkiam.Policy, error) {
	return &sdkiam.Policy{Name: name, TenantID: tenantID, SpecYAML: []byte(c.remote.documents[tenantID+"/"+name])}, nil
}

// remoteWith is a remote service with two tenants whose last policy is spec.
func remoteWith(spec string) *remotePolicies {
	return &remotePolicies{
		tenants:   []string{"acme", "globex"},
		names:     map[string][]string{"acme": {"by-role"}, "globex": {"by-role", "last"}},
		documents: map[string]string{"acme/by-role": policyByRole, "globex/by-role": policyByRole, "globex/last": spec},
	}
}

// TestRemoteStoredPolicies: a remote service's policies are checked page by
// page, and one that cannot be decided is an error.
func TestRemoteStoredPolicies(t *testing.T) {
	start := func(remote *remotePolicies) (*IAMService, error) {
		svc := &IAMService{iamClient: remote, logger: iamServiceTestLogger()}
		return svc, svc.Start(context.Background())
	}

	svc, err := start(remoteWith(policyByRole))
	require.NoError(t, err)
	require.True(t, svc.IsRunning())

	for _, document := range []string{"subjects", "when"} {
		svc, err = start(remoteWith(groupPolicyDocuments[document]))
		var named ErrStoredPoliciesNameGroups
		require.ErrorAs(t, err, &named)
		require.Equal(t, []StoredPolicyRef{{"globex", "last"}}, named.Policies)
		require.False(t, svc.IsRunning())
	}

	unreachable := errors.New("connection refused")
	svc, err = start(&remotePolicies{err: unreachable})
	var unreadable ErrStoredPoliciesUnreadable
	require.ErrorAs(t, err, &unreadable)
	require.Equal(t, "tenant list", unreadable.Part)
	require.ErrorIs(t, err, unreachable)
	require.False(t, svc.IsRunning())

	for name, document := range map[string]string{"no document": "", "not a document": "rules: ["} {
		_, err = start(remoteWith(document))
		require.ErrorAs(t, err, &unreadable, name)
		require.Equal(t, "policy document", unreadable.Part, name)
		require.Equal(t, "globex", unreadable.TenantID, name)
		require.Equal(t, "last", unreadable.Policy, name)
	}
}

// TestDaemonStartRefusesStoredPolicies: Start returns the check's error with
// no transport listening, and starts when the policies are readable and name
// no group.
func TestDaemonStartRefusesStoredPolicies(t *testing.T) {
	for name, tc := range map[string]struct {
		remote  *remotePolicies
		refused bool
	}{
		"names a group": {remoteWith(groupPolicyDocuments["subjects"]), true},
		"unreachable":   {&remotePolicies{err: errors.New("connection refused")}, true},
		"readable":      {remoteWith(policyByRole), false},
	} {
		t.Run(name, func(t *testing.T) {
			socket := filepath.Join(t.TempDir(), "daemon.sock")
			d, err := New(testConfig(socket))
			require.NoError(t, err)
			d.iamService = &IAMService{iamClient: tc.remote, logger: iamServiceTestLogger()}
			err = d.Start(context.Background())
			if !tc.refused {
				require.NoError(t, err)
				require.FileExists(t, socket)
				require.NoError(t, d.Stop(context.Background()))
				return
			}
			require.True(t, isStoredPolicyRefusal(err), "%v", err)
			require.NoFileExists(t, socket)
			require.Nil(t, d.grpcUDSListener)
			require.Nil(t, d.grpcListener)
			require.False(t, d.running.Load())
			require.False(t, d.iamService.IsRunning())
		})
	}
}
