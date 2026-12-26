// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package device

import (
	"context"
	"strconv"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

const ownerTestProfileID = uint64(7201)

// ownerTestProfile is a profile of tenantID under ownerTestProfileID.
func ownerTestProfile(tenantID string) *entities.DeviceProfile {
	return &entities.DeviceProfile{ID: ownerTestProfileID, TenantID: tenantID, Name: "profile of " + tenantID}
}

// TestProfileService_Save_IDOfAnotherTenant verifies a save never replaces
// another tenant's profile, while its own tenant may save it again.
func TestProfileService_Save_IDOfAnotherTenant(t *testing.T) {
	ctx := context.Background()
	service, err := NewProfileService(testProfileServiceDatastore(t))
	require.NoError(t, err)
	require.NoError(t, service.Save(ctx, ownerTestProfile(callerTestTenant)))

	for _, other := range []string{callerTestOtherTenant, ""} {
		err = service.Save(ctx, ownerTestProfile(other))
		require.ErrorIs(t, err, ErrProfileIDTaken{ID: ownerTestProfileID})
	}
	stored, err := service.Get(ctx, ownerTestProfileID)
	require.NoError(t, err)
	assert.Equal(t, callerTestTenant, stored.TenantID)
	assert.Equal(t, "profile of "+callerTestTenant, stored.Name)

	again := ownerTestProfile(callerTestTenant)
	again.Name = "renamed"
	require.NoError(t, service.Save(ctx, again))
	stored, err = service.Get(ctx, ownerTestProfileID)
	require.NoError(t, err)
	assert.Equal(t, "renamed", stored.Name)
}

// TestProfileService_Save_IDFreeAfterDelete verifies a deleted profile leaves
// its ID free for any tenant.
func TestProfileService_Save_IDFreeAfterDelete(t *testing.T) {
	ctx := context.Background()
	service, err := NewProfileService(testProfileServiceDatastore(t))
	require.NoError(t, err)
	first := ownerTestProfile(callerTestTenant)
	require.NoError(t, service.Save(ctx, first))
	require.NoError(t, service.Delete(ctx, first))

	require.NoError(t, service.Save(ctx, ownerTestProfile(callerTestOtherTenant)))
}

// TestProfileService_Save_IDFreeAfterFailedSave verifies a save that stored
// nothing leaves the ID free.
func TestProfileService_Save_IDFreeAfterFailedSave(t *testing.T) {
	ctx := context.Background()
	service, err := NewProfileService(testProfileServiceDatastore(t))
	require.NoError(t, err)
	refused := ownerTestProfile(callerTestTenant)
	refused.DeviceClass = "no-such-class"
	require.Error(t, service.Save(ctx, refused))

	require.NoError(t, service.Save(ctx, ownerTestProfile(callerTestOtherTenant)))
}

// TestProfileService_Save_TwoWritersOneProfileID verifies that of two tenants
// that create one ID at the same time, in one process or in two, one stores
// its profile and the other is refused.
func TestProfileService_Save_TwoWritersOneProfileID(t *testing.T) {
	for name, processes := range map[string]int{"one process": 1, "two processes": 2} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			store := newBarrierStorage(t)
			ds := NewDatastore(store, logging.DefaultLogger())
			services := make([]*ProfileService, processes)
			for i := range services {
				var err error
				services[i], err = NewProfileService(ds)
				require.NoError(t, err)
			}
			if processes == 2 {
				// Both writers read "no profile" before either writes.
				store.arm()
			}

			tenants := []string{callerTestTenant, callerTestOtherTenant}
			errs := make([]error, len(tenants))
			var wg sync.WaitGroup
			for i, tenantID := range tenants {
				wg.Add(1)
				go func(i int, service *ProfileService, tenantID string) {
					defer wg.Done()
					errs[i] = service.Save(ctx, ownerTestProfile(tenantID))
				}(i, services[i%processes], tenantID)
			}
			wg.Wait()

			winner := -1
			for i, err := range errs {
				if err == nil {
					require.Equal(t, -1, winner, "both writers stored a profile under one ID")
					winner = i
					continue
				}
				require.ErrorIs(t, err, ErrProfileIDTaken{ID: ownerTestProfileID})
			}
			require.NotEqual(t, -1, winner, "neither writer stored its profile: %v", errs)
			stored, err := services[0].Get(ctx, ownerTestProfileID)
			require.NoError(t, err)
			assert.Equal(t, tenants[winner], stored.TenantID)
		})
	}
}

// replacedTemplates answers the first read with one template and every later
// read with another, as when the template is replaced between two reads.
type replacedTemplates struct {
	DeviceTemplateService
	mu     sync.Mutex
	reads  int
	first  *entities.DeviceTemplate
	second *entities.DeviceTemplate
}

func (r *replacedTemplates) Get(context.Context, uint64) (*entities.DeviceTemplate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reads++
	if r.reads == 1 {
		return r.first, nil
	}
	return r.second, nil
}

func (r *replacedTemplates) ToProfile(ctx context.Context, id uint64, overrides *entities.DeviceProfile) (*entities.DeviceProfile, error) {
	template, err := r.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	return profileWithTemplateBMC(template, overrides)
}

// TestCreateProfileFromTemplate_ReplacedTemplate verifies the profile is
// copied from the template that was checked, not from one that replaced it.
func TestCreateProfileFromTemplate_ReplacedTemplate(t *testing.T) {
	ctx := context.Background()
	_, profiles := newCallerTestServices(t, callerTestTenant)
	foreign := callerTestTemplate(callerTestOtherTenant)
	foreign.Role = entities.DeviceRoleGateway
	foreign.BMC.Address = "bmc-replaced.example.com"
	templates := &replacedTemplates{first: callerTestTemplate(callerTestTenant), second: foreign}

	profile, err := CreateProfileFromTemplate(ctx, templates, profiles, callerTestTemplateID,
		&entities.DeviceProfile{Name: "node-01"}, boundCaller(callerTestTenant))
	require.NoError(t, err)

	stored, err := profiles.Get(ctx, profile.ID)
	require.NoError(t, err)
	assert.Equal(t, callerTestTenant, stored.TenantID)
	assert.Equal(t, entities.DeviceRoleWorker, stored.Role)
	require.NotNil(t, stored.BMC)
	assert.Equal(t, "bmc.example.com", stored.BMC.Address)
	assert.Equal(t, 1, templates.reads, "the template is read once")
}

// TestProfileService_Update_BMCPasswordFromReply verifies an update without a
// BMC password keeps the stored one for the same account on the same
// controller, and for no other.
func TestProfileService_Update_BMCPasswordFromReply(t *testing.T) {
	tests := map[string]struct {
		change func(*entities.BMCConfig)
		want   string
	}{
		"same account":        {func(*entities.BMCConfig) {}, callerTestBMCPassword},
		"another address":     {func(b *entities.BMCConfig) { b.Address = "bmc-2.example.com" }, ""},
		"another port":        {func(b *entities.BMCConfig) { b.Port = 8443 }, ""},
		"another username":    {func(b *entities.BMCConfig) { b.Username = "admin" }, ""},
		"another protocol":    {func(b *entities.BMCConfig) { b.Protocol = entities.BMCProtocolIPMI }, ""},
		"a password supplied": {func(b *entities.BMCConfig) { b.Password = "new-test-value" }, "new-test-value"},
	}
	id := ownerTestProfileID
	for name, tt := range tests {
		id++
		t.Run(name+" "+strconv.FormatUint(id, 10), func(t *testing.T) {
			ctx := context.Background()
			service, err := NewProfileService(testProfileServiceDatastore(t))
			require.NoError(t, err)
			require.NoError(t, service.Save(ctx, &entities.DeviceProfile{
				ID: id, TenantID: callerTestTenant, Name: "node-01", BMC: callerTestTemplate(callerTestTenant).BMC,
			}))
			stored, err := service.Get(ctx, id)
			require.NoError(t, err)

			reply := withoutBMCPassword(stored)
			reply.Name = "renamed"
			tt.change(reply.BMC)
			require.NoError(t, service.Update(ctx, reply))

			got, err := service.Get(ctx, id)
			require.NoError(t, err)
			assert.Equal(t, "renamed", got.Name)
			require.NotNil(t, got.BMC)
			assert.Equal(t, tt.want, got.BMC.Password)
			assert.Equal(t, reply.BMC.Address, got.BMC.Address)
		})
	}
}
