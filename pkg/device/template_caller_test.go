package device

import (
	"context"
	"errors"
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

// errUndecided is the answer of an authorizer that cannot decide.
var errUndecided = errors.New("no decision")

func undecidedCaller(context.Context, string) error { return errUndecided }

// boundCaller admits a caller of tenantID to its own tenant, and one of the
// system tenant to every tenant.
func boundCaller(tenantID string) TenantAuthorizer {
	return func(_ context.Context, requested string) error {
		if tenantID == callerTestSystemTenant || (tenantID != "" && tenantID == requested) {
			return nil
		}
		return tenant.ErrTenantForbidden{Requested: requested}
	}
}

// TestCreateProfileFromTemplate_CallerTenant verifies which templates and
// destination tenants a caller may use, and that a refusal stores nothing.
func TestCreateProfileFromTemplate_CallerTenant(t *testing.T) {
	notFound := ErrTemplateNotFound{ID: callerTestTemplateID}
	forbidden := tenant.ErrTenantForbidden{Requested: callerTestOtherTenant}
	tests := map[string]struct {
		caller         TenantAuthorizer
		templateTenant string
		destination    string
		want           error
	}{
		"own template":                      {boundCaller(callerTestTenant), callerTestTenant, "", nil},
		"own template, own destination":     {boundCaller(callerTestTenant), callerTestTenant, callerTestTenant, nil},
		"another tenant's template":         {boundCaller(callerTestTenant), callerTestOtherTenant, "", notFound},
		"another tenant's, own destination": {boundCaller(callerTestTenant), callerTestOtherTenant, callerTestTenant, notFound},
		"template of no tenant":             {boundCaller(callerTestTenant), "", "", notFound},
		"another tenant as destination":     {boundCaller(callerTestTenant), callerTestTenant, callerTestOtherTenant, forbidden},
		"system tenant":                     {boundCaller(callerTestSystemTenant), callerTestTenant, callerTestOtherTenant, nil},
		"platform's own call":               {nil, callerTestTenant, "", nil},
		"unknown tenant":                    {boundCaller(""), callerTestTenant, "", notFound},
		"unknown tenant, tenantless":        {boundCaller(""), "", "", notFound},
		"undecided":                         {undecidedCaller, callerTestTenant, "", errUndecided},
		"undecided, tenantless":             {undecidedCaller, "", "", errUndecided},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			templates, profiles := newCallerTestServices(t, tt.templateTenant)

			var authorizers []TenantAuthorizer
			if tt.caller != nil {
				authorizers = append(authorizers, tt.caller)
			}
			profile, err := CreateProfileFromTemplate(ctx, templates, profiles, callerTestTemplateID,
				&entities.DeviceProfile{Name: "node-01", TenantID: tt.destination}, authorizers...)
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
	caller := boundCaller(callerTestTenant)
	const absent = uint64(2699)

	_, err := CreateProfileFromTemplate(ctx, templates, profiles, callerTestTemplateID, nil, caller)
	require.ErrorIs(t, err, ErrTemplateNotFound{ID: callerTestTemplateID})
	_, err = CreateProfileFromTemplate(ctx, templates, profiles, absent, nil, caller)
	require.ErrorIs(t, err, ErrTemplateNotFound{ID: absent})
}

// TestCreateProfileFromTemplate_ReplyLeavesOutTheBMCPassword verifies the
// reply holds no BMC password while the stored profile keeps it.
func TestCreateProfileFromTemplate_ReplyLeavesOutTheBMCPassword(t *testing.T) {
	ctx := context.Background()
	templates, profiles := newCallerTestServices(t, callerTestTenant)

	profile, err := CreateProfileFromTemplate(ctx, templates, profiles, callerTestTemplateID,
		&entities.DeviceProfile{Name: "node-01"}, boundCaller(callerTestTenant))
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
// failingSaveTemplateDAO is a template DAO whose saves fail.
type failingSaveTemplateDAO struct {
	dao.DeviceTemplateDAO
	err error
}

func (d failingSaveTemplateDAO) Save(context.Context, *entities.DeviceTemplate) error { return d.err }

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
