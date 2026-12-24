package device

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/dao"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant"
)

const (
	callerTestTenant       = "tenant-a"
	callerTestOtherTenant  = "tenant-b"
	callerTestSystemTenant = "tenant-system"
	callerTestTemplateID   = uint64(2601)
	callerTestBMCPassword  = "bmc-test-value"
)

// callerTestTemplate is a template of tenantID with BMC settings.
func callerTestTemplate(tenantID string) *entities.DeviceTemplate {
	return &entities.DeviceTemplate{
		ID:       callerTestTemplateID,
		TenantID: tenantID,
		Name:     "bare-metal",
		Role:     entities.DeviceRoleWorker,
		BMC: &entities.BMCConfig{
			Address:  "bmc.example.com",
			Port:     443,
			Username: "operator",
			Password: callerTestBMCPassword,
			Protocol: entities.BMCProtocolRedfish,
		},
	}
}

// newCallerTestServices stores callerTestTemplate and returns the services
// over it.
func newCallerTestServices(t *testing.T, templateTenant string) (*TemplateService, *ProfileService) {
	t.Helper()
	ds := testTemplateServiceDatastore(t)
	templates, err := NewTemplateService(ds)
	require.NoError(t, err)
	profiles, err := NewProfileService(ds)
	require.NoError(t, err)
	require.NoError(t, templates.Save(context.Background(), callerTestTemplate(templateTenant)))
	return templates, profiles
}

// TestCreateProfileFromTemplate_CallerTenant verifies which templates and
// destination tenants a caller may use, and that a refusal stores nothing.
func TestCreateProfileFromTemplate_CallerTenant(t *testing.T) {
	bound := func(tenantID string) TemplateCaller {
		return NewTemplateCaller(tenantID, true, callerTestSystemTenant)
	}
	notFound := ErrTemplateNotFound{ID: callerTestTemplateID}
	forbidden := tenant.ErrTenantForbidden{Requested: callerTestOtherTenant}
	tests := map[string]struct {
		caller         TemplateCaller
		templateTenant string
		destination    string
		want           error
	}{
		"own template":                       {bound(callerTestTenant), callerTestTenant, "", nil},
		"own template, own destination":      {bound(callerTestTenant), callerTestTenant, callerTestTenant, nil},
		"another tenant's template":          {bound(callerTestTenant), callerTestOtherTenant, "", notFound},
		"another tenant's, own destination":  {bound(callerTestTenant), callerTestOtherTenant, callerTestTenant, notFound},
		"template of no tenant":              {bound(callerTestTenant), "", "", notFound},
		"another tenant as destination":      {bound(callerTestTenant), callerTestTenant, callerTestOtherTenant, forbidden},
		"system tenant":                      {bound(callerTestSystemTenant), callerTestTenant, callerTestOtherTenant, nil},
		"local caller":                       {NewTemplateCaller("", false, callerTestSystemTenant), callerTestTenant, "", nil},
		"unknown tenant":                     {bound(""), callerTestTenant, "", notFound},
		"unknown tenant, tenantless":         {bound(""), "", "", notFound},
		"unknown tenant, no system tenant":   {NewTemplateCaller("", true, ""), "", "", notFound},
		"zero caller":                        {TemplateCaller{}, callerTestTenant, "", notFound},
		"zero caller, template of no tenant": {TemplateCaller{}, "", "", notFound},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			templates, profiles := newCallerTestServices(t, tt.templateTenant)

			profile, err := CreateProfileFromTemplate(ctx, tt.caller, templates, profiles, callerTestTemplateID,
				&entities.DeviceProfile{Name: "node-01", TenantID: tt.destination})
			count, countErr := profiles.Count(ctx)
			require.NoError(t, countErr)
			if tt.want != nil {
				require.ErrorIs(t, err, tt.want)
				assert.Nil(t, profile)
				assert.Zero(t, count, "a refused create stores nothing")
				return
			}
			require.NoError(t, err)
			require.NotNil(t, profile)
			assert.Equal(t, 1, count)
		})
	}
}

// TestCreateProfileFromTemplate_AbsentAndForeignTemplateAnswerAlike verifies
// the answer does not tell a caller which templates exist.
func TestCreateProfileFromTemplate_AbsentAndForeignTemplateAnswerAlike(t *testing.T) {
	ctx := context.Background()
	templates, profiles := newCallerTestServices(t, callerTestOtherTenant)
	caller := NewTemplateCaller(callerTestTenant, true, callerTestSystemTenant)
	const absent = uint64(2699)

	_, err := CreateProfileFromTemplate(ctx, caller, templates, profiles, callerTestTemplateID, nil)
	require.ErrorIs(t, err, ErrTemplateNotFound{ID: callerTestTemplateID})
	_, err = CreateProfileFromTemplate(ctx, caller, templates, profiles, absent, nil)
	require.ErrorIs(t, err, ErrTemplateNotFound{ID: absent})
}

// TestCreateProfileFromTemplate_ReplyLeavesOutTheBMCPassword verifies the
// reply holds no BMC password while the stored profile keeps it.
func TestCreateProfileFromTemplate_ReplyLeavesOutTheBMCPassword(t *testing.T) {
	ctx := context.Background()
	templates, profiles := newCallerTestServices(t, callerTestTenant)

	profile, err := CreateProfileFromTemplate(ctx, NewTemplateCaller(callerTestTenant, true, ""),
		templates, profiles, callerTestTemplateID, &entities.DeviceProfile{Name: "node-01"})
	require.NoError(t, err)
	require.NotNil(t, profile.BMC)
	assert.Equal(t, "bmc.example.com", profile.BMC.Address)
	assert.Equal(t, "operator", profile.BMC.Username)
	assert.Empty(t, profile.BMC.Password)

	stored, err := profiles.Get(ctx, profile.ID)
	require.NoError(t, err)
	require.NotNil(t, stored.BMC)
	assert.Equal(t, callerTestBMCPassword, stored.BMC.Password)
}

// sharedTemplateDAO hands out the same template on every Get, as a caching
// store may. A store that decodes a new one each time would hide a profile
// that shares the template's settings.
type sharedTemplateDAO struct {
	dao.DeviceTemplateDAO
	template *entities.DeviceTemplate
}

func (d sharedTemplateDAO) Get(context.Context, uint64) (*entities.DeviceTemplate, error) {
	return d.template, nil
}

// TestToProfile_ChangingTheProfileKeepsTheTemplateBMC verifies the profile
// gets its own copy of the template's BMC settings.
func TestToProfile_ChangingTheProfileKeepsTheTemplateBMC(t *testing.T) {
	template := callerTestTemplate(callerTestTenant)
	templates := &TemplateService{templateDAO: sharedTemplateDAO{template: template}}

	profile, err := templates.ToProfile(context.Background(), callerTestTemplateID, nil)
	require.NoError(t, err)
	require.Equal(t, template.BMC, profile.BMC)

	profile.BMC.Address = "bmc-changed.example.com"
	profile.BMC.Password = "changed"
	assert.Equal(t, callerTestTemplate(callerTestTenant).BMC, template.BMC)
}
