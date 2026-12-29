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

package tenant

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"

	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant/quota"
)

var errVRFStore = errors.New("vrf store unavailable")

// fakeNetwork is a NetworkIdentity over a map.
type fakeNetwork struct {
	vrfs map[string]VRFInfo
	next uint32

	attachErr, detachErr, getErr error
}

func newFakeNetwork() *fakeNetwork {
	return &fakeNetwork{vrfs: make(map[string]VRFInfo), next: 10400001}
}

func (f *fakeNetwork) Attach(ctx context.Context, tenantID string) (VRFInfo, error) {
	if err := ctx.Err(); err != nil {
		return VRFInfo{}, err
	}
	if f.attachErr != nil {
		return VRFInfo{}, f.attachErr
	}
	v := VRFInfo{Name: "vrf-test", L3VNI: f.next}
	f.next++
	f.vrfs[tenantID] = v
	return v, nil
}

func (f *fakeNetwork) Detach(_ context.Context, tenantID string) error {
	if f.detachErr != nil {
		return f.detachErr
	}
	if _, ok := f.vrfs[tenantID]; !ok {
		return ErrVRFNotAttached{TenantID: tenantID}
	}
	delete(f.vrfs, tenantID)
	return nil
}

func (f *fakeNetwork) Get(_ context.Context, tenantID string) (VRFInfo, error) {
	if f.getErr != nil {
		return VRFInfo{}, f.getErr
	}
	v, ok := f.vrfs[tenantID]
	if !ok {
		return VRFInfo{}, ErrVRFNotAttached{TenantID: tenantID}
	}
	return v, nil
}

// newVRFManager returns a manager with DEK isolation on and net as its
// network identity.
func newVRFManager(t *testing.T, net NetworkIdentity) (*Manager, *mockIAMClient, *mockDEKClient) {
	t.Helper()
	iamClient, dekClient := newMockIAMClient(), newMockDEKClient()
	cfg := DefaultConfig()
	cfg.EnableDEKIsolation = true
	m, err := NewManager(&ManagerConfig{
		IAMTenantClient: iamClient,
		IAMRoleClient:   iamClient,
		DEKClient:       dekClient,
		Network:         net,
		Config:          cfg,
		Logger:          newTestLogger(),
	})
	require.NoError(t, err)
	return m, iamClient, dekClient
}

func createVRFTenant(t *testing.T, m *Manager, name string) *TenantEntity {
	t.Helper()
	created, err := m.CreateTenant(context.Background(), &CreateTenantRequest{Name: name})
	require.NoError(t, err)
	return created
}

func TestManager_CreateTenant_AttachesVRF(t *testing.T) {
	net := newFakeNetwork()
	m, _, _ := newVRFManager(t, net)

	created := createVRFTenant(t, m, "acme")
	require.NotNil(t, created.VRF)
	assert.Equal(t, net.vrfs[created.ID], *created.VRF)

	other := createVRFTenant(t, m, "globex")
	require.NotNil(t, other.VRF)
	assert.NotEqual(t, created.VRF.L3VNI, other.VRF.L3VNI)
}

func TestManager_CreateTenant_VRFFailureRollsBack(t *testing.T) {
	net := newFakeNetwork()
	net.attachErr = errVRFStore
	m, iamClient, dekClient := newVRFManager(t, net)

	created, err := m.CreateTenant(context.Background(), &CreateTenantRequest{Name: "acme"})
	require.ErrorIs(t, err, errVRFStore)
	var failed ErrVRFOperationFailed
	require.ErrorAs(t, err, &failed)
	assert.Equal(t, "attach", failed.Operation)
	assert.Nil(t, created)
	assert.Empty(t, iamClient.tenants, "no IAM record is left")
	assert.Empty(t, dekClient.deks, "no DEK is left")
	assert.Zero(t, m.GetCacheSize())
}

// panickingQuotaStore ends tenant creation in the step after the VRF with a
// panic, which the create's undo has to survive.
type panickingQuotaStore struct{ quota.RecordStore }

func (panickingQuotaStore) UpdateRecord(context.Context, string, func(*quota.Record) error) error {
	panic("store quotas")
}

func TestManager_CreateTenant_LaterFailureDetachesVRF(t *testing.T) {
	net := newFakeNetwork()
	m, iamClient, dekClient := newVRFManager(t, net)
	m.quotaStore = panickingQuotaStore{}
	compute := customQuotas().Compute

	assert.PanicsWithValue(t, "store quotas", func() {
		_, _ = m.CreateTenant(context.Background(), &CreateTenantRequest{Name: "acme", ComputeQuota: &compute})
	})
	assert.Equal(t, uint32(10400002), net.next, "the VRF was attached first")
	assert.Empty(t, net.vrfs, "the VRF is detached")
	assert.Empty(t, iamClient.tenants)
	assert.Empty(t, dekClient.deks)
}

// A VRF read failure must not hide that the name is taken.
func TestManager_CreateTenant_DuplicateNameWhenVRFUnreadable(t *testing.T) {
	net := newFakeNetwork()
	m, iamClient, _ := newVRFManager(t, net)
	createVRFTenant(t, m, "acme")

	net.getErr = errVRFStore
	_, err := m.CreateTenant(context.Background(), &CreateTenantRequest{Name: "acme"})
	assert.Equal(t, ErrTenantExists{Name: "acme"}, err)
	assert.Len(t, iamClient.tenants, 1)
}

func TestManager_DeleteTenant_DetachesVRF(t *testing.T) {
	ctx := context.Background()
	net := newFakeNetwork()
	m, iamClient, dekClient := newVRFManager(t, net)
	created := createVRFTenant(t, m, "acme")

	// A failed detach stops the delete with the tenant still there.
	net.detachErr = errVRFStore
	require.ErrorIs(t, m.DeleteTenant(ctx, created.ID), errVRFStore)
	assert.Len(t, iamClient.tenants, 1)
	assert.Len(t, dekClient.deks, 1)
	net.detachErr = nil

	// The detach passes and the IAM delete fails: the tenant is still there,
	// so it holds a VRF again, and the delete can be run again.
	iamClient.deleteErr = errors.New("iam unavailable")
	require.Error(t, m.DeleteTenant(ctx, created.ID))
	assert.Len(t, net.vrfs, 1)
	iamClient.deleteErr = nil

	require.NoError(t, m.DeleteTenant(ctx, created.ID))
	assert.Empty(t, iamClient.tenants)
	assert.Empty(t, net.vrfs)
}

// failingDeleteIAM runs onDelete in place of the IAM delete, and its look-up
// fails once the context has ended, as a real one does.
type failingDeleteIAM struct {
	*mockIAMClient
	onDelete func(tenantID string) error
}

func (c *failingDeleteIAM) Delete(_ context.Context, tenantID string) error {
	return c.onDelete(tenantID)
}

func (c *failingDeleteIAM) Get(ctx context.Context, tenantID string) (*iam.Tenant, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return c.mockIAMClient.Get(ctx, tenantID)
}

func TestManager_DeleteTenant_IAMFailureAttachesVRFAgain(t *testing.T) {
	errIAM := errors.New("iam unavailable")
	for name, during := range map[string]func(iamClient *mockIAMClient, cancel func()){
		"delete refused":             func(*mockIAMClient, func()) {},
		"request cancelled":          func(_ *mockIAMClient, cancel func()) { cancel() },
		"tenant cannot be looked up": func(iamClient *mockIAMClient, _ func()) { iamClient.getErr = errIAM },
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			net := newFakeNetwork()
			m, iamClient, _ := newVRFManager(t, net)
			created := createVRFTenant(t, m, "acme")
			m.iamTenantClient = &failingDeleteIAM{iamClient, func(string) error {
				assert.Empty(t, net.vrfs, "the VRF is detached before the tenant is destroyed")
				during(iamClient, cancel)
				return errIAM
			}}

			err := m.DeleteTenant(ctx, created.ID)
			require.ErrorIs(t, err, errIAM)
			var failed ErrStorageFailed
			require.ErrorAs(t, err, &failed)
			assert.Contains(t, net.vrfs, created.ID)

			got, err := m.GetTenant(context.Background(), created.ID)
			require.NoError(t, err)
			assert.NotNil(t, got.VRF)
		})
	}
}

func TestManager_DeleteTenant_AttachAgainFails(t *testing.T) {
	errIAM := errors.New("iam unavailable")
	net := newFakeNetwork()
	m, iamClient, _ := newVRFManager(t, net)
	created := createVRFTenant(t, m, "acme")
	iamClient.deleteErr = errIAM
	net.attachErr = errVRFStore

	err := m.DeleteTenant(context.Background(), created.ID)
	require.ErrorIs(t, err, errIAM)
	require.ErrorIs(t, err, errVRFStore)
	var storage ErrStorageFailed
	require.ErrorAs(t, err, &storage)
	var failed ErrVRFOperationFailed
	require.ErrorAs(t, err, &failed)
	assert.Equal(t, "attach", failed.Operation)
}

func TestManager_DeleteTenant_TenantGoneAttachesNoVRF(t *testing.T) {
	for name, onDelete := range map[string]func(iamClient *mockIAMClient, tenantID string) error{
		"the delete says so": func(iamClient *mockIAMClient, _ string) error {
			iamClient.getErr = errors.New("iam unavailable")
			return sdkerrors.NewNotFound("iam.tenant.Delete", "tenant not found")
		},
		"the look-up says so": func(iamClient *mockIAMClient, tenantID string) error {
			delete(iamClient.tenants, tenantID)
			return errors.New("answer lost")
		},
	} {
		t.Run(name, func(t *testing.T) {
			net := newFakeNetwork()
			m, iamClient, _ := newVRFManager(t, net)
			created := createVRFTenant(t, m, "acme")
			m.iamTenantClient = &failingDeleteIAM{iamClient, func(tenantID string) error {
				return onDelete(iamClient, tenantID)
			}}

			var failed ErrStorageFailed
			require.ErrorAs(t, m.DeleteTenant(context.Background(), created.ID), &failed)
			assert.Empty(t, net.vrfs)
		})
	}
}

func TestManager_GetTenant_VRFAfterCacheRebuild(t *testing.T) {
	ctx := context.Background()
	net := newFakeNetwork()
	m, _, _ := newVRFManager(t, net)
	created := createVRFTenant(t, m, "acme")
	require.NotNil(t, created.VRF)

	assertReads := func(want *VRFInfo) {
		t.Helper()
		got, err := m.GetTenant(ctx, created.ID)
		require.NoError(t, err)
		assert.Equal(t, want, got.VRF)

		got, err = m.GetTenantByName(ctx, "acme")
		require.NoError(t, err)
		assert.Equal(t, want, got.VRF)

		list, _, err := m.ListTenants(ctx, 10, 0)
		require.NoError(t, err)
		require.Len(t, list, 1)
		assert.Equal(t, want, list[0].VRF)
	}

	m.InvalidateCache("")
	assertReads(created.VRF)

	name := "Acme Inc"
	updated, err := m.UpdateTenant(ctx, created.ID, &UpdateTenantRequest{DisplayName: &name})
	require.NoError(t, err)
	assert.Equal(t, created.VRF, updated.VRF)

	// The record decides, not the cached tenant.
	moved := VRFInfo{Name: "vrf-moved", L3VNI: 10400077}
	net.vrfs[created.ID] = moved
	assertReads(&moved)

	// A tenant without a record is not an error.
	delete(net.vrfs, created.ID)
	assertReads(nil)
}

func TestManager_VRFReadErrorIsReturned(t *testing.T) {
	ctx := context.Background()
	net := newFakeNetwork()
	m, _, _ := newVRFManager(t, net)
	created := createVRFTenant(t, m, "acme")
	net.getErr = errVRFStore

	_, err := m.GetTenant(ctx, created.ID)
	require.ErrorIs(t, err, errVRFStore)
	_, err = m.GetTenantByName(ctx, "acme")
	require.ErrorIs(t, err, errVRFStore)
	_, _, err = m.ListTenants(ctx, 10, 0)
	require.ErrorIs(t, err, errVRFStore)

	// An operation that does not need the VRF does not read it.
	require.NoError(t, m.SuspendTenant(ctx, created.ID))
}

func TestManager_TenantWithoutVRF_WarnsOnce(t *testing.T) {
	ctx := context.Background()
	net := newFakeNetwork()
	m, _, _ := newVRFManager(t, net)
	var logged bytes.Buffer
	m.logger = slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelWarn}))
	created := createVRFTenant(t, m, "acme")
	other := createVRFTenant(t, m, "globex")

	// read gets the tenant alone and in a list.
	read := func(wantVRF bool) {
		t.Helper()
		got, err := m.GetTenant(ctx, created.ID)
		require.NoError(t, err)
		assert.Equal(t, wantVRF, got.VRF != nil)
		list, _, err := m.ListTenants(ctx, 10, 0)
		require.NoError(t, err)
		assert.Len(t, list, 2)
	}
	warnings := func(tenantID string) int {
		return strings.Count(logged.String(), "tenant_id="+tenantID)
	}

	read(true)
	assert.Empty(t, logged.String())

	delete(net.vrfs, created.ID)
	read(false)
	read(false)
	assert.Equal(t, 1, warnings(created.ID))

	_, err := net.Attach(ctx, created.ID)
	require.NoError(t, err)
	read(true)
	delete(net.vrfs, created.ID)
	read(false)
	assert.Equal(t, 2, warnings(created.ID))
	assert.Zero(t, warnings(other.ID))

	// A deleted tenant is not remembered.
	require.NoError(t, m.DeleteTenant(ctx, created.ID))
	_, remembered := m.vrfWarned.Load(created.ID)
	assert.False(t, remembered)
}

func TestManager_NilNetwork_NoVRF(t *testing.T) {
	ctx := context.Background()
	m, _, _ := newVRFManager(t, nil)

	created := createVRFTenant(t, m, "acme")
	assert.Nil(t, created.VRF)

	got, err := m.GetTenant(ctx, created.ID)
	require.NoError(t, err)
	assert.Nil(t, got.VRF)

	list, _, err := m.ListTenants(ctx, 10, 0)
	require.NoError(t, err)
	require.Len(t, list, 1)
	assert.Nil(t, list[0].VRF)

	require.NoError(t, m.DeleteTenant(ctx, created.ID))
}

func TestTenantEntity_Clone_CopiesVRF(t *testing.T) {
	entity := &TenantEntity{ID: "t1", VRF: &VRFInfo{Name: "vrf-test", L3VNI: 10400001}}
	clone := entity.Clone()
	require.Equal(t, entity.VRF, clone.VRF)
	clone.VRF.L3VNI = 1
	assert.Equal(t, uint32(10400001), entity.VRF.L3VNI)
}
