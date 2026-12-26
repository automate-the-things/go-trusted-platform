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

package device

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant"
)

// newTemplateServiceOver returns a template service over store.
func newTemplateServiceOver(t *testing.T, store quicbaas.Storage) *TemplateService {
	t.Helper()
	templates, err := NewTemplateService(NewDatastore(store, logging.DefaultLogger()))
	require.NoError(t, err)
	return templates
}

// TestTenantTemplates_CallerTenant verifies every call on a stored template
// answers another tenant's caller as for a missing one and changes nothing,
// and that the system tenant and the template's own tenant are served.
func TestTenantTemplates_CallerTenant(t *testing.T) {
	ctx := context.Background()
	calls := map[string]func(*TenantTemplates) error{
		"get": func(s *TenantTemplates) error {
			_, err := s.Get(ctx, callerTestTemplateID)
			return err
		},
		"update": func(s *TenantTemplates) error {
			changed := callerTestTemplate("")
			changed.Name = "changed"
			return s.Update(ctx, changed)
		},
		// The caller names its own tenant; the stored one decides.
		"delete": func(s *TenantTemplates) error {
			return s.Delete(ctx, callerTestTemplate(callerTestOtherTenant))
		},
		"to profile": func(s *TenantTemplates) error {
			_, err := s.ToProfile(ctx, callerTestTemplateID, nil)
			return err
		},
		"to profile with configuration": func(s *TenantTemplates) error {
			_, err := s.ToProfileWithConfigOverrides(ctx, callerTestTemplateID, nil, nil)
			return err
		},
	}
	callers := map[string]struct {
		caller TenantAuthorizer
		want   error
	}{
		"own tenant":     {boundCaller(callerTestTenant), nil},
		"system tenant":  {boundCaller(callerTestSystemTenant), nil},
		"another tenant": {boundCaller(callerTestOtherTenant), ErrTemplateNotFound{ID: callerTestTemplateID}},
		"no authorizer":  {nil, ErrTemplateNotFound{ID: callerTestTemplateID}},
		"undecided":      {undecidedCaller, errUndecided},
	}
	for callName, call := range calls {
		for callerName, tt := range callers {
			t.Run(callName+"/"+callerName, func(t *testing.T) {
				templates, _ := newCallerTestServices(t, callerTestTenant)
				err := call(NewTenantTemplates(templates, tt.caller))
				if tt.want == nil {
					require.NoError(t, err)
					return
				}
				require.ErrorIs(t, err, tt.want)
				stored, err := templates.Get(ctx, callerTestTemplateID)
				require.NoError(t, err, "a refused call removes nothing")
				assert.Equal(t, "bare-metal", stored.Name)
				assert.Equal(t, callerTestTenant, stored.TenantID)
			})
		}
	}
}

// TestTenantTemplates_Save verifies which tenants a caller may store a
// template in, and that an ID another tenant holds is refused.
func TestTenantTemplates_Save(t *testing.T) {
	ctx := context.Background()
	const newID = callerTestTemplateID + 1
	tests := map[string]struct {
		caller TenantAuthorizer
		id     uint64
		tenant string
		want   error
	}{
		"own tenant":                {boundCaller(callerTestTenant), newID, callerTestTenant, nil},
		"own template again":        {boundCaller(callerTestTenant), callerTestTemplateID, callerTestTenant, nil},
		"another tenant":            {boundCaller(callerTestTenant), newID, callerTestOtherTenant, tenant.ErrTenantForbidden{Requested: callerTestOtherTenant}},
		"ID of another tenant":      {boundCaller(callerTestOtherTenant), callerTestTemplateID, callerTestOtherTenant, ErrTemplateIDTaken{ID: callerTestTemplateID}},
		"system, another tenant":    {boundCaller(callerTestSystemTenant), newID, callerTestOtherTenant, nil},
		"system, ID already in use": {boundCaller(callerTestSystemTenant), callerTestTemplateID, callerTestOtherTenant, ErrTemplateIDTaken{ID: callerTestTemplateID}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			templates, _ := newCallerTestServices(t, callerTestTenant)
			template := callerTestTemplate(tt.tenant)
			template.ID = tt.id
			err := NewTenantTemplates(templates, tt.caller).Save(ctx, template)
			if tt.want == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, tt.want)
			}
			stored, err := templates.Get(ctx, callerTestTemplateID)
			require.NoError(t, err)
			assert.Equal(t, callerTestTenant, stored.TenantID)
			count, err := templates.Count(ctx)
			require.NoError(t, err)
			want := 1
			if tt.want == nil && tt.id == newID {
				want = 2
			}
			assert.Equal(t, want, count)
		})
	}
}

// TestTenantTemplates_Update_MovesToAnotherTenant verifies a template moves
// only when the caller may act in both tenants.
func TestTenantTemplates_Update_MovesToAnotherTenant(t *testing.T) {
	ctx := context.Background()
	for name, tt := range map[string]struct {
		caller TenantAuthorizer
		want   error
		tenant string
	}{
		"own tenant's caller": {boundCaller(callerTestTenant), tenant.ErrTenantForbidden{Requested: callerTestOtherTenant}, callerTestTenant},
		"new tenant's caller": {boundCaller(callerTestOtherTenant), ErrTemplateNotFound{ID: callerTestTemplateID}, callerTestTenant},
		"system tenant":       {boundCaller(callerTestSystemTenant), nil, callerTestOtherTenant},
	} {
		t.Run(name, func(t *testing.T) {
			templates, _ := newCallerTestServices(t, callerTestTenant)
			err := NewTenantTemplates(templates, tt.caller).Update(ctx, callerTestTemplate(callerTestOtherTenant))
			if tt.want == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, tt.want)
			}
			stored, err := templates.Get(ctx, callerTestTemplateID)
			require.NoError(t, err)
			assert.Equal(t, tt.tenant, stored.TenantID)
		})
	}
}

// TestTenantTemplates_Lists verifies pages, counts and names cover only the
// tenants a caller may act in, and that an undecided check fails the list.
func TestTenantTemplates_Lists(t *testing.T) {
	ctx := context.Background()
	templates, _ := newCallerTestServices(t, callerTestTenant)
	for i, tenantID := range []string{callerTestOtherTenant, callerTestTenant, "", callerTestTenant} {
		template := callerTestTemplate(tenantID)
		template.ID += uint64(i) + 1
		require.NoError(t, templates.Save(ctx, template))
	}

	own := NewTenantTemplates(templates, boundCaller(callerTestTenant))
	count, err := own.Count(ctx)
	require.NoError(t, err)
	assert.Equal(t, 3, count)
	query := datastore.NewPageQuery()
	query.PageSize = 2
	var seen int
	for query.Page = 1; query.Page <= 3; query.Page++ {
		result, err := own.Page(ctx, query)
		require.NoError(t, err)
		assert.Equal(t, 3, result.Total)
		assert.Equal(t, query.Page == 1, result.HasMore)
		for _, template := range result.Entities {
			assert.Equal(t, callerTestTenant, template.TenantID)
			seen++
		}
	}
	assert.Equal(t, 3, seen)

	_, err = own.FindByName(ctx, callerTestTenant, "bare-metal")
	require.NoError(t, err)
	_, err = own.FindByName(ctx, callerTestOtherTenant, "bare-metal")
	require.ErrorIs(t, err, ErrTemplateNameNotFound{Name: "bare-metal"})

	undecided := NewTenantTemplates(templates, undecidedCaller)
	_, err = undecided.Count(ctx)
	require.ErrorIs(t, err, errUndecided)
	_, err = undecided.Page(ctx, query)
	require.ErrorIs(t, err, errUndecided)
	_, err = undecided.FindByName(ctx, callerTestTenant, "bare-metal")
	require.ErrorIs(t, err, errUndecided)
}

// TestTenantTemplates_ToProfile_DestinationTenant verifies a profile made from
// a template names only a tenant the caller may act in.
func TestTenantTemplates_ToProfile_DestinationTenant(t *testing.T) {
	ctx := context.Background()
	templates, _ := newCallerTestServices(t, callerTestTenant)
	overrides := &entities.DeviceProfile{Name: "node-01", TenantID: callerTestOtherTenant}

	_, err := NewTenantTemplates(templates, boundCaller(callerTestTenant)).ToProfile(ctx, callerTestTemplateID, overrides)
	require.ErrorIs(t, err, tenant.ErrTenantForbidden{Requested: callerTestOtherTenant})
	profile, err := NewTenantTemplates(templates, boundCaller(callerTestSystemTenant)).ToProfile(ctx, callerTestTemplateID, overrides)
	require.NoError(t, err)
	assert.Equal(t, callerTestOtherTenant, profile.TenantID)
}

// TestTenantTemplates_Save_TwoWritersOneTemplateID verifies two tenants that
// create one template ID at once end with one template, of the one writer that
// was told it succeeded.
func TestTenantTemplates_Save_TwoWritersOneTemplateID(t *testing.T) {
	ctx := context.Background()
	store := newBarrierStorage(t)
	tenants := []string{callerTestTenant, callerTestOtherTenant}
	services := []*TemplateService{newTemplateServiceOver(t, store), newTemplateServiceOver(t, store)}
	// Both writers read "no template" before either writes.
	store.arm()

	errs := make([]error, len(tenants))
	var wg sync.WaitGroup
	for i, tenantID := range tenants {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = NewTenantTemplates(services[i], boundCaller(tenantID)).Save(ctx, callerTestTemplate(tenantID))
		}()
	}
	wg.Wait()

	winner := -1
	for i, err := range errs {
		if err == nil {
			require.Equal(t, -1, winner, "both writers stored a template under one ID")
			winner = i
			continue
		}
		require.ErrorIs(t, err, ErrTemplateIDTaken{ID: callerTestTemplateID})
	}
	require.NotEqual(t, -1, winner, "neither writer stored its template: %v", errs)
	stored, err := services[0].Get(ctx, callerTestTemplateID)
	require.NoError(t, err)
	assert.Equal(t, tenants[winner], stored.TenantID)
}

// TestTemplateService_IDClaim verifies the claim on a template ID ends with a
// failed save and with a delete, and that a delete that cannot release it
// leaves the template to delete again.
func TestTemplateService_IDClaim(t *testing.T) {
	ctx := context.Background()
	store := quicbaas.NewMockStorage()
	require.NoError(t, store.Start(ctx))
	templates := newTemplateServiceOver(t, store)

	working := templates.templateDAO
	errSave := errors.New("storage write failed")
	templates.templateDAO = failingSaveTemplateDAO{DeviceTemplateDAO: working, err: errSave}
	require.ErrorIs(t, templates.Save(ctx, callerTestTemplate(callerTestTenant)), errSave)
	templates.templateDAO = working
	require.NoError(t, templates.Save(ctx, callerTestTemplate(callerTestOtherTenant)), "a failed save keeps no claim")
	require.NoError(t, templates.Save(ctx, callerTestTemplate(callerTestOtherTenant)), "a tenant may save its template again")

	store.DeleteError = errors.New("storage delete failed")
	require.ErrorIs(t, templates.Delete(ctx, callerTestTemplate(callerTestOtherTenant)), store.DeleteError)
	_, err := templates.Get(ctx, callerTestTemplateID)
	require.NoError(t, err, "a failed delete keeps the template")
	store.DeleteError = nil
	require.NoError(t, templates.Delete(ctx, callerTestTemplate(callerTestOtherTenant)))
	require.NoError(t, templates.Save(ctx, callerTestTemplate(callerTestTenant)), "a deleted template frees its ID")
}
