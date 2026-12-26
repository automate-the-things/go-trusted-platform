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

package device

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/jeremyhahn/go-trusted-platform/pkg/config"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/dao"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util"
)

// Compile-time interface check.
var _ DeviceTemplateService = (*TemplateService)(nil)

// TemplateService provides business logic for device templates.
type TemplateService struct {
	templateDAO dao.DeviceTemplateDAO
	profileDAO  dao.DeviceProfileDAO

	// guard lets one writer in the cluster create a template ID. Nil when
	// the store has no guarded create; saveMu then guards this process only.
	guard quicbaas.GuardedCreator

	// saveMu makes Save's owner check and its write one step within this
	// process; the owner claim (claimOwner) does so across processes.
	saveMu sync.Mutex
}

// NewTemplateService creates a new template service using the provided Datastore.
func NewTemplateService(ds *Datastore) (*TemplateService, error) {
	templateDAO, err := ds.TemplateDAO()
	if err != nil {
		return nil, &WrappedError{Msg: "failed to get template DAO", Err: err}
	}

	profileDAO, err := ds.ProfileDAO()
	if err != nil {
		return nil, &WrappedError{Msg: "failed to get profile DAO", Err: err}
	}

	guard, _ := ds.storage.(quicbaas.GuardedCreator)
	return &TemplateService{
		templateDAO: templateDAO,
		profileDAO:  profileDAO,
		guard:       guard,
	}, nil
}

// Save persists a device template. The template must have a non-zero ID.
func (s *TemplateService) Save(ctx context.Context, template *entities.DeviceTemplate) error {
	if template == nil {
		return ErrNilTemplate{}
	}

	if template.ID == 0 {
		return ErrInvalidTemplateID{}
	}

	if template.Name == "" {
		return ErrTemplateNameRequired{}
	}

	if template.CreatedAt.IsZero() {
		template.CreatedAt = time.Now()
	}
	template.UpdatedAt = time.Now()

	s.saveMu.Lock()
	defer s.saveMu.Unlock()

	claimed, err := s.claimOwner(ctx, template)
	if err != nil {
		return err
	}
	if err := s.templateDAO.Save(ctx, template); err != nil {
		err = &WrappedError{Msg: "failed to save template", Err: err}
		if claimed {
			// Nothing was stored under the ID, so the claim goes too, even
			// when ctx ended the save.
			if rerr := s.guard.ReleaseGuarded(context.WithoutCancel(ctx), templateOwnerKey(template.ID)); rerr != nil {
				return errors.Join(err, &WrappedError{Msg: "failed to release the template ID claim", Err: rerr})
			}
		}
		return err
	}

	return nil
}

// templateOwnerKey is the guarded key the first save of a template ID creates.
func templateOwnerKey(templateID uint64) string {
	return "device/template-owner/" + strconv.FormatUint(templateID, 10)
}

// claimOwner refuses a save that would replace another tenant's template, by
// the rule for profiles (ProfileService.claimOwner). It reports whether this
// call created the ID's owner key.
func (s *TemplateService) claimOwner(ctx context.Context, template *entities.DeviceTemplate) (bool, error) {
	stored, err := s.ownedByTenant(ctx, template)
	if err != nil || stored || s.guard == nil {
		return false, err
	}
	created, err := s.guard.PutIfAbsent(ctx, templateOwnerKey(template.ID), []byte("claimed"))
	if err != nil {
		return false, &WrappedError{Msg: "failed to save template: the template ID could not be claimed", Err: err}
	}
	if created {
		return true, nil
	}
	stored, err = s.ownedByTenant(ctx, template)
	if err != nil {
		return false, err
	}
	if !stored {
		return false, ErrTemplateIDTaken{ID: template.ID}
	}
	return false, nil
}

// ownedByTenant reports whether a template is stored under template's ID, and
// refuses one of another tenant with ErrTemplateIDTaken.
func (s *TemplateService) ownedByTenant(ctx context.Context, template *entities.DeviceTemplate) (bool, error) {
	existing, err := loadTemplate(ctx, s, template.ID)
	var absent ErrTemplateNotFound
	switch {
	case errors.As(err, &absent):
		return false, nil
	case err != nil:
		return false, &WrappedError{Msg: "failed to read the owner of the template ID", Err: err}
	case existing.TenantID != template.TenantID:
		return false, ErrTemplateIDTaken{ID: template.ID}
	}
	return true, nil
}

// Get retrieves a device template by its ID.
func (s *TemplateService) Get(ctx context.Context, id uint64) (*entities.DeviceTemplate, error) {
	if id == 0 {
		return nil, ErrInvalidTemplateID{}
	}

	template, err := s.templateDAO.Get(ctx, id)
	if err != nil {
		return nil, &WrappedError{Msg: "failed to get template", Err: err}
	}

	return template, nil
}

// Delete removes a device template from storage.
func (s *TemplateService) Delete(ctx context.Context, template *entities.DeviceTemplate) error {
	if template == nil {
		return ErrNilTemplate{}
	}

	if template.ID == 0 {
		return ErrInvalidTemplateID{}
	}

	// The ID claim goes first, as for profiles: when its release fails, the
	// template is still there to delete again.
	if s.guard != nil {
		if err := s.guard.ReleaseGuarded(ctx, templateOwnerKey(template.ID)); err != nil {
			return &WrappedError{Msg: "failed to delete template: the template ID claim could not be released", Err: err}
		}
	}
	if err := s.templateDAO.Delete(ctx, template); err != nil {
		return &WrappedError{Msg: "failed to delete template", Err: err}
	}

	return nil
}

// Update replaces an existing device template. The template must exist. An
// omitted tenant and an omitted BMC password keep the stored value.
func (s *TemplateService) Update(ctx context.Context, template *entities.DeviceTemplate) error {
	if template == nil {
		return ErrNilTemplate{}
	}

	if template.ID == 0 {
		return ErrInvalidTemplateID{}
	}

	// Verify template exists before updating; an update replaces the
	// template but never its creation time.
	stored, err := s.templateDAO.Get(ctx, template.ID)
	if err != nil {
		return &WrappedError{Msg: "failed to get template for update", Err: err}
	}

	template.CreatedAt = stored.CreatedAt
	template.UpdatedAt = time.Now()
	// The tenant decides who may use the template, so an omitted one is kept.
	// Replies leave out the BMC password, so an omitted one is kept by the
	// rule for profiles (keepBMCPassword).
	if template.TenantID == "" {
		template.TenantID = stored.TenantID
	}
	if template.BMC != nil {
		template.BMC = keepBMCPassword(template.BMC, stored.BMC)
	}

	if err := s.templateDAO.Save(ctx, template); err != nil {
		return &WrappedError{Msg: "failed to update template", Err: err}
	}

	return nil
}

// Count returns the total number of device templates.
func (s *TemplateService) Count(ctx context.Context) (int, error) {
	count, err := s.templateDAO.Count(ctx)
	if err != nil {
		return 0, &WrappedError{Msg: "failed to count templates", Err: err}
	}
	return count, nil
}

// Page retrieves a paginated list of device templates.
func (s *TemplateService) Page(ctx context.Context, query datastore.PageQuery) (datastore.PageResult[*entities.DeviceTemplate], error) {
	result, err := s.templateDAO.Page(ctx, query)
	if err != nil {
		return datastore.PageResult[*entities.DeviceTemplate]{}, &WrappedError{Msg: "failed to page templates", Err: err}
	}
	return result, nil
}

// FindByName finds a template by its name within a tenant.
func (s *TemplateService) FindByName(ctx context.Context, tenantID, name string) (*entities.DeviceTemplate, error) {
	if name == "" {
		return nil, ErrTemplateNameRequired{}
	}

	template, err := s.templateDAO.FindByName(ctx, tenantID, name)
	if err != nil {
		return nil, &WrappedError{Msg: "failed to find template by name", Err: err}
	}

	return template, nil
}

// ToProfile deep-copies the template config into a new DeviceProfile with optional overrides.
// It does NOT save the profile -- the caller is responsible for saving.
//
// The template's Config (raw YAML bytes) is the full base platform configuration.
// When configOverrides are provided, they are deep-merged onto the template config.
// The merged result is stored in both profile.Config (for HandleGetConfig delivery)
// and profile.PlatformdConfig.Inline (for backward compatibility).
func (s *TemplateService) ToProfile(
	ctx context.Context,
	templateID uint64,
	overrides *entities.DeviceProfile,
) (*entities.DeviceProfile, error) {

	if templateID == 0 {
		return nil, ErrInvalidTemplateID{}
	}
	template, err := s.templateDAO.Get(ctx, templateID)
	if err != nil {
		return nil, &WrappedError{Msg: "failed to get template for profile conversion", Err: err}
	}
	return profileWithTemplateBMC(template, overrides)
}

// ToProfileWithConfigOverrides creates a profile from a template, applying both
// structural overrides (name, role, networks, etc.) and config-level overrides
// (deep-merged into the template's platform YAML config). The bootstrap
// seeder's unauthenticated route calls it, so it leaves out the template's BMC
// settings, which hold a management password; ToProfile copies them.
func (s *TemplateService) ToProfileWithConfigOverrides(
	ctx context.Context,
	templateID uint64,
	overrides *entities.DeviceProfile,
	configOverrides map[string]interface{},
) (*entities.DeviceProfile, error) {

	if templateID == 0 {
		return nil, ErrInvalidTemplateID{}
	}

	template, err := s.templateDAO.Get(ctx, templateID)
	if err != nil {
		return nil, &WrappedError{Msg: "failed to get template for profile conversion", Err: err}
	}
	return profileFromTemplate(template, overrides, configOverrides)
}

// profileWithTemplateBMC is profileFromTemplate plus the template's BMC
// settings, unless the overrides name their own. The profile gets its own
// copy, so changing the profile never changes the template.
func profileWithTemplateBMC(template *entities.DeviceTemplate, overrides *entities.DeviceProfile) (*entities.DeviceProfile, error) {
	profile, err := profileFromTemplate(template, overrides, nil)
	if err != nil {
		return nil, err
	}
	if profile.BMC == nil && template.BMC != nil {
		bmc := *template.BMC
		profile.BMC = &bmc
	}
	return profile, nil
}

// profileFromTemplate copies a loaded template into a new profile and applies
// both kinds of overrides. The template's BMC settings are not copied.
func profileFromTemplate(
	template *entities.DeviceTemplate,
	overrides *entities.DeviceProfile,
	configOverrides map[string]interface{},
) (*entities.DeviceProfile, error) {
	profile := &entities.DeviceProfile{
		TenantID: template.TenantID,
		Role:     template.Role,
	}

	// Deep-copy the template config into a PlatformdConfigRef and profile.Config.
	// The template stores raw YAML bytes; unmarshal into a generic map
	// for the inline config to avoid import cycles with the app package.
	if len(template.Config) > 0 {
		var configMap map[string]interface{}
		if err := yaml.Unmarshal(template.Config, &configMap); err != nil {
			return nil, &WrappedError{Msg: "failed to unmarshal template config", Err: err}
		}

		// Apply config-level overrides (e.g. hostname, IP) via deep merge.
		if len(configOverrides) > 0 {
			config.DeepMergeMaps(configMap, configOverrides)
		}

		profile.PlatformdConfig = &entities.PlatformdConfigRef{
			ConfigType: "inline",
			Inline:     configMap,
		}

		// Store the full merged config in profile.Config so HandleGetConfig
		// can return it directly without needing to re-merge.
		profile.Config = configMap
	}

	// Deep-copy match rules via YAML round-trip
	if template.MatchRules != nil {
		rulesCopy, err := deepCopyMatchRules(template.MatchRules)
		if err != nil {
			return nil, &WrappedError{Msg: "failed to deep copy match rules", Err: err}
		}
		profile.MatchRules = rulesCopy
	}

	// Apply overrides from the caller
	if overrides != nil {
		if overrides.ID != 0 {
			profile.ID = overrides.ID
		}
		if overrides.TenantID != "" {
			profile.TenantID = overrides.TenantID
		}
		if overrides.Name != "" {
			profile.Name = overrides.Name
		}
		if overrides.Model != "" {
			profile.Model = overrides.Model
		}
		// Every transport decodes an absent role as DeviceRoleUnknown, so
		// it means "keep the template's role", not "clear it".
		if overrides.Role != "" && overrides.Role != entities.DeviceRoleUnknown {
			profile.Role = overrides.Role
		}
		// Identity binding and the profile-level zone travel with the same
		// override body as the networks; until #378 they were dropped here,
		// so a caller that set them saw a 201 and a profile without them.
		if overrides.EKSerial != "" {
			profile.EKSerial = overrides.EKSerial
		}
		if overrides.EKCert != "" {
			profile.EKCert = overrides.EKCert
		}
		if overrides.MACAddress != "" {
			profile.MACAddress = overrides.MACAddress
		}
		// The DICE identity and golden firmware hash ride the same override
		// body; dropping them stored a profile without the binding the
		// caller supplied.
		if overrides.DICEDeviceID != "" {
			profile.DICEDeviceID = overrides.DICEDeviceID
		}
		if overrides.DeviceClass != "" {
			profile.DeviceClass = overrides.DeviceClass
		}
		if overrides.GoldenFWHash != "" {
			profile.GoldenFWHash = overrides.GoldenFWHash
		}
		if overrides.TLSServerName != "" {
			profile.TLSServerName = overrides.TLSServerName
		}
		if overrides.BMC != nil {
			profile.BMC = overrides.BMC
		}
		if overrides.Zone != "" {
			profile.Zone = overrides.Zone
		}
		if overrides.Networks != nil {
			if profile.Networks == nil {
				profile.Networks = make(map[string]*entities.NetworkPhaseConfig)
			}
			for k, v := range overrides.Networks {
				profile.Networks[k] = v
			}
		}
		if overrides.EnrollmentNetwork != "" {
			profile.EnrollmentNetwork = overrides.EnrollmentNetwork
		}
		if overrides.PostEnrollmentNetwork != "" {
			profile.PostEnrollmentNetwork = overrides.PostEnrollmentNetwork
		}
		if overrides.FailureNetwork != "" {
			profile.FailureNetwork = overrides.FailureNetwork
		}
		if overrides.PlatformdConfig != nil {
			profile.PlatformdConfig = overrides.PlatformdConfig
		}
		if overrides.MatchRules != nil {
			profile.MatchRules = overrides.MatchRules
		}
		// The first-use flag rides the same body as the EK it stands in
		// for; dropping it stored a node's profile that no EK could ever
		// claim (#2608). Only the admin-gated transports decode it.
		if overrides.EKFirstUse {
			profile.EKFirstUse = true
		}
		// A caller's config (the bootstrap seeder's merged per-node config)
		// is the complete configuration: it replaces the template-derived
		// one, and an object also becomes the inline platformd config, so
		// config delivery hands the node exactly what the caller sent.
		if overrides.Config != nil {
			profile.Config = overrides.Config
			if inline, ok := overrides.Config.(map[string]interface{}); ok {
				if profile.PlatformdConfig == nil {
					profile.PlatformdConfig = &entities.PlatformdConfigRef{ConfigType: "inline"}
				}
				profile.PlatformdConfig.Inline = inline
			}
		}
		if overrides.WorkloadPCR != 0 {
			profile.WorkloadPCR = overrides.WorkloadPCR
		}
	}

	return profile, nil
}

// TenantAuthorizer decides whether the caller may act in tenantID, the tenant
// that owns a record. It answers tenant.ErrTenantForbidden to refuse; any other
// error means it could not decide, and refuses too.
type TenantAuthorizer func(ctx context.Context, tenantID string) error

// ErrTemplateLookup is a template store that could not answer. It is not a
// missing template, which is ErrTemplateNotFound. Msg names what failed; empty
// is a read of the template.
type ErrTemplateLookup struct {
	ID  uint64
	Msg string
	Err error
}

func (e ErrTemplateLookup) Error() string {
	msg := e.Msg
	if msg == "" {
		msg = "the template store could not read the template"
	}
	if e.ID != 0 {
		msg += " " + strconv.FormatUint(e.ID, 10)
	}
	if e.Err == nil {
		return msg
	}
	return msg + ": " + e.Err.Error()
}

// WithoutCause returns the error as a client may see it: the store's own error
// is for the log.
func (e ErrTemplateLookup) WithoutCause() ErrTemplateLookup {
	return ErrTemplateLookup{ID: e.ID, Msg: e.Msg}
}

func (e ErrTemplateLookup) Unwrap() error { return e.Err }

// authorizeTemplate refuses a caller that may not use the loaded template or
// may not create in the profile's tenant. Another tenant's template gets the
// answer a missing one gets, so the answer does not say which templates exist.
func authorizeTemplate(
	ctx context.Context,
	authorize TenantAuthorizer,
	templateID uint64,
	templateTenant, profileTenant string,
) error {
	if err := authorize(ctx, templateTenant); err != nil {
		var forbidden tenant.ErrTenantForbidden
		if errors.As(err, &forbidden) {
			return ErrTemplateNotFound{ID: templateID}
		}
		return err
	}
	if profileTenant == templateTenant {
		return nil
	}
	return authorize(ctx, profileTenant)
}

// withoutBMCPassword returns profile with the BMC password left out. It
// changes a copy, never the profile the store may hold.
func withoutBMCPassword(profile *entities.DeviceProfile) *entities.DeviceProfile {
	if profile.BMC == nil {
		return profile
	}
	reply := *profile
	bmc := *profile.BMC
	bmc.Password = ""
	reply.BMC = &bmc
	return &reply
}

// CreateProfileFromTemplate builds a profile from a template and stores it.
// It is the create-from-template path every transport uses: the template is
// loaded once, every authorizer must admit the caller to that template's
// tenant and to the new profile's, the loaded template is copied with the
// overrides applied, an ID is minted unless the overrides name one, and the
// profile service saves the result. The returned profile leaves out the BMC
// password; the stored one keeps it. A call without an authorizer is the
// platform's own and is not held to a tenant.
func CreateProfileFromTemplate(
	ctx context.Context,
	templates DeviceTemplateService,
	profiles DeviceProfileService,
	templateID uint64,
	overrides *entities.DeviceProfile,
	authorizers ...TenantAuthorizer,
) (*entities.DeviceProfile, error) {
	if templates == nil {
		return nil, ErrTemplateProfileDependency{Name: "template service"}
	}
	if profiles == nil {
		return nil, ErrTemplateProfileDependency{Name: "profile service"}
	}
	if templateID == 0 {
		return nil, ErrInvalidTemplateID{}
	}

	template, err := loadTemplate(ctx, templates, templateID)
	if err != nil {
		return nil, err
	}
	profile, err := profileWithTemplateBMC(template, overrides)
	if err != nil {
		return nil, err
	}
	for _, authorize := range authorizers {
		if err := authorizeTemplate(ctx, authorize, templateID, template.TenantID, profile.TenantID); err != nil {
			return nil, err
		}
	}
	// ProfileService.Save requires a non-zero ID because it doubles as the
	// update primitive; the template itself carries none.
	if profile.ID == 0 {
		profile.ID = NewID()
	}
	if err := profiles.Save(ctx, profile); err != nil {
		return nil, err
	}
	return withoutBMCPassword(profile), nil
}

// deepCopyMatchRules creates a deep copy of ProfileMatchRules using YAML marshal/unmarshal.
func deepCopyMatchRules(src *entities.ProfileMatchRules) (*entities.ProfileMatchRules, error) {
	data, err := yaml.Marshal(src)
	if err != nil {
		return nil, err
	}
	dst := &entities.ProfileMatchRules{}
	if err := yaml.Unmarshal(data, dst); err != nil {
		return nil, err
	}
	return dst, nil
}

// NewRoleTemplate builds the template the bootstrap seeder uploads for a
// node role: the canonical role spelling is the template's name and role, the
// config is stored verbatim, and the ID is derived from that name so
// re-seeding the same role — under any accepted spelling — updates the same
// record. A role outside the DeviceRole vocabulary is
// entities.ErrUnknownDeviceRole.
func NewRoleTemplate(role string, config []byte) (*entities.DeviceTemplate, error) {
	parsed, err := entities.ParseDeviceRole(role)
	if err != nil {
		return nil, err
	}
	name := string(parsed)
	return &entities.DeviceTemplate{
		ID:     util.NewID([]byte(name)),
		Name:   name,
		Role:   parsed,
		Config: config,
	}, nil
}
