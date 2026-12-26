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

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant"
)

// Compile-time interface check.
var _ DeviceTemplateService = (*TenantTemplates)(nil)

// ErrTemplateIDTaken refuses a new template under an ID that another tenant's
// template holds.
type ErrTemplateIDTaken struct {
	ID uint64
}

func (e ErrTemplateIDTaken) Error() string {
	return "template ID " + strconv.FormatUint(e.ID, 10) + " already exists"
}

// ErrTemplateNameNotFound is returned when a tenant has no template of a name.
type ErrTemplateNameNotFound struct {
	Name string
}

func (e ErrTemplateNameNotFound) Error() string {
	return "template not found: " + strconv.Quote(e.Name)
}

// TenantTemplates is a template service held to the tenants its caller may act
// in. Another tenant's template answers as a missing one and is left out of
// lists and counts. Naming another tenant as a template's owner is refused
// with the authorizer's error.
type TenantTemplates struct {
	templates DeviceTemplateService
	authorize TenantAuthorizer
}

// NewTenantTemplates holds templates to what authorize admits. A nil authorize
// admits no tenant.
func NewTenantTemplates(templates DeviceTemplateService, authorize TenantAuthorizer) *TenantTemplates {
	if authorize == nil {
		authorize = func(_ context.Context, tenantID string) error {
			return tenant.ErrTenantForbidden{Requested: tenantID}
		}
	}
	return &TenantTemplates{templates: templates, authorize: authorize}
}

// loadTemplate reads a template and tells a missing one, ErrTemplateNotFound,
// from a store that could not answer, ErrTemplateLookup.
func loadTemplate(ctx context.Context, templates DeviceTemplateService, id uint64) (*entities.DeviceTemplate, error) {
	if id == 0 {
		return nil, ErrInvalidTemplateID{}
	}
	template, err := templates.Get(ctx, id)
	if err != nil {
		if isLookupMiss(err) || IsProfileNotFound(err) {
			return nil, ErrTemplateNotFound{ID: id}
		}
		return nil, ErrTemplateLookup{ID: id, Err: err}
	}
	if template == nil {
		return nil, ErrTemplateNotFound{ID: id}
	}
	return template, nil
}

// storeFailure tells a failure of the store, which the template service wraps,
// from a refused template, which it returns as is.
func storeFailure(id uint64, err error) error {
	var wrapped *WrappedError
	if !errors.As(err, &wrapped) {
		return err
	}
	return ErrTemplateLookup{ID: id, Msg: wrapped.Msg, Err: wrapped.Err}
}

// Save stores a new template in a tenant the caller may act in. A template
// already stored under the ID is replaced only within its tenant.
func (s *TenantTemplates) Save(ctx context.Context, template *entities.DeviceTemplate) error {
	if template == nil {
		return ErrNilTemplate{}
	}
	if err := s.authorize(ctx, template.TenantID); err != nil {
		return err
	}
	stored, err := loadTemplate(ctx, s.templates, template.ID)
	var absent ErrTemplateNotFound
	if err != nil && !errors.As(err, &absent) {
		return err
	}
	if err == nil && stored.TenantID != template.TenantID {
		return ErrTemplateIDTaken{ID: template.ID}
	}
	return storeFailure(template.ID, s.templates.Save(ctx, template))
}

// Get returns a template of a tenant the caller may act in.
func (s *TenantTemplates) Get(ctx context.Context, id uint64) (*entities.DeviceTemplate, error) {
	template, err := loadTemplate(ctx, s.templates, id)
	if err != nil {
		return nil, err
	}
	if err := authorizeTemplate(ctx, s.authorize, id, template.TenantID, template.TenantID); err != nil {
		return nil, err
	}
	return template, nil
}

// Delete removes the stored template under template's ID. The stored tenant
// decides, not the one the caller names.
func (s *TenantTemplates) Delete(ctx context.Context, template *entities.DeviceTemplate) error {
	if template == nil {
		return ErrNilTemplate{}
	}
	stored, err := s.Get(ctx, template.ID)
	if err != nil {
		return err
	}
	return storeFailure(stored.ID, s.templates.Delete(ctx, stored))
}

// Update replaces a stored template. The caller must be admitted to the stored
// template's tenant and, when template names another, to that one too.
func (s *TenantTemplates) Update(ctx context.Context, template *entities.DeviceTemplate) error {
	if template == nil {
		return ErrNilTemplate{}
	}
	stored, err := s.Get(ctx, template.ID)
	if err != nil {
		return err
	}
	if template.TenantID != "" && template.TenantID != stored.TenantID {
		if err := s.authorize(ctx, template.TenantID); err != nil {
			return err
		}
	}
	return storeFailure(stored.ID, s.templates.Update(ctx, template))
}

// Count returns the number of templates the caller may read.
func (s *TenantTemplates) Count(ctx context.Context) (int, error) {
	templates, err := s.readable(ctx, datastore.SortAscending)
	return len(templates), err
}

// Page returns one page of the templates the caller may read. The totals count
// those templates only.
func (s *TenantTemplates) Page(ctx context.Context, query datastore.PageQuery) (datastore.PageResult[*entities.DeviceTemplate], error) {
	templates, err := s.readable(ctx, query.SortOrder)
	if err != nil {
		return datastore.PageResult[*entities.DeviceTemplate]{}, err
	}
	page, pageSize := max(query.Page, 1), query.PageSize
	if pageSize <= 0 {
		pageSize = datastore.NewPageQuery().PageSize
	}
	total := len(templates)
	// Compared before it is multiplied, so a huge page number cannot overflow.
	start := total
	if page-1 <= total/pageSize {
		start = min((page-1)*pageSize, total)
	}
	end := start + min(pageSize, total-start)
	return datastore.PageResult[*entities.DeviceTemplate]{
		Entities: templates[start:end],
		Page:     page,
		PageSize: pageSize,
		Total:    total,
		HasMore:  end < total,
	}, nil
}

// readable walks the whole store and keeps the templates of tenants the caller
// may act in. Each tenant is decided once. A decision that could not be made
// fails the walk, so a list is never silently short.
func (s *TenantTemplates) readable(ctx context.Context, sortOrder int) ([]*entities.DeviceTemplate, error) {
	admitted := make(map[string]bool)
	var templates []*entities.DeviceTemplate
	query := datastore.NewPageQuery()
	query.SortOrder = sortOrder
	for query.Page = 1; ; query.Page++ {
		result, err := s.templates.Page(ctx, query)
		if err != nil {
			return nil, ErrTemplateLookup{Msg: "failed to list templates", Err: err}
		}
		for _, template := range result.Entities {
			admit, decided := admitted[template.TenantID]
			if !decided {
				err := s.authorize(ctx, template.TenantID)
				var forbidden tenant.ErrTenantForbidden
				if err != nil && !errors.As(err, &forbidden) {
					return nil, err
				}
				admit = err == nil
				admitted[template.TenantID] = admit
			}
			if admit {
				templates = append(templates, template)
			}
		}
		if !result.HasMore || len(result.Entities) == 0 {
			return templates, nil
		}
	}
}

// FindByName finds a template by name in a tenant the caller may act in.
func (s *TenantTemplates) FindByName(ctx context.Context, tenantID, name string) (*entities.DeviceTemplate, error) {
	if name == "" {
		return nil, ErrTemplateNameRequired{}
	}
	absent := ErrTemplateNameNotFound{Name: name}
	if err := s.authorize(ctx, tenantID); err != nil {
		var forbidden tenant.ErrTenantForbidden
		if errors.As(err, &forbidden) {
			return nil, absent
		}
		return nil, err
	}
	template, err := s.templates.FindByName(ctx, tenantID, name)
	if err != nil {
		if isLookupMiss(err) || IsProfileNotFound(err) {
			return nil, absent
		}
		return nil, ErrTemplateLookup{Err: err}
	}
	if template == nil || template.TenantID != tenantID {
		return nil, absent
	}
	return template, nil
}

// ToProfile copies a template of a tenant the caller may act in into a profile
// of such a tenant.
func (s *TenantTemplates) ToProfile(ctx context.Context, templateID uint64, overrides *entities.DeviceProfile) (*entities.DeviceProfile, error) {
	if err := s.authorizeProfile(ctx, templateID, overrides); err != nil {
		return nil, err
	}
	return s.templates.ToProfile(ctx, templateID, overrides)
}

// ToProfileWithConfigOverrides is ToProfile with configuration overrides.
func (s *TenantTemplates) ToProfileWithConfigOverrides(ctx context.Context, templateID uint64, overrides *entities.DeviceProfile, configOverrides map[string]interface{}) (*entities.DeviceProfile, error) {
	if err := s.authorizeProfile(ctx, templateID, overrides); err != nil {
		return nil, err
	}
	return s.templates.ToProfileWithConfigOverrides(ctx, templateID, overrides, configOverrides)
}

// authorizeProfile admits the caller to the template's tenant and to the
// tenant the overrides name.
func (s *TenantTemplates) authorizeProfile(ctx context.Context, templateID uint64, overrides *entities.DeviceProfile) error {
	template, err := s.Get(ctx, templateID)
	if err != nil {
		return err
	}
	if overrides == nil || overrides.TenantID == "" || overrides.TenantID == template.TenantID {
		return nil
	}
	return s.authorize(ctx, overrides.TenantID)
}
