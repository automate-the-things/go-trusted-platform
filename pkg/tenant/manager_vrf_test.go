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
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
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

func (f *fakeNetwork) Attach(_ context.Context, tenantID string) (VRFInfo, error) {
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

// panickingBarrier fails tenant creation in the step after the VRF. A barrier
// error is not fatal to a creation, so a panic is what ends one there.
type panickingBarrier struct{ TenantBarrierClient }

func (panickingBarrier) TenantBarrierInit(context.Context, *quicbaassdk.QRDBTenantBarrierInitRequest) error {
	panic("barrier init")
}

func TestManager_CreateTenant_LaterFailureDetachesVRF(t *testing.T) {
	net := newFakeNetwork()
	m, iamClient, dekClient := newVRFManager(t, net)
	m.tenantBarrierClient = panickingBarrier{}

	assert.PanicsWithValue(t, "barrier init", func() {
		_, _ = m.CreateTenant(context.Background(), &CreateTenantRequest{Name: "acme"})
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

	// The detach passes and the IAM delete fails: the tenant has no record
	// when the delete is run again, and that does not stop it.
	iamClient.deleteErr = errors.New("iam unavailable")
	require.Error(t, m.DeleteTenant(ctx, created.ID))
	assert.Empty(t, net.vrfs)
	iamClient.deleteErr = nil

	require.NoError(t, m.DeleteTenant(ctx, created.ID))
	assert.Empty(t, iamClient.tenants)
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
