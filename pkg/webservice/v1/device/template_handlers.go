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
	"fmt"
	"io"
	"net/http"
	"strconv"
	"sync"

	"github.com/gorilla/mux"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant"
	mwiam "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware/iam"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/restwire"
)

// TemplateCRUDHandler provides REST handlers for device template and config delivery operations.
type TemplateCRUDHandler interface {
	// Template CRUD
	CreateTemplate(w http.ResponseWriter, r *http.Request)
	GetTemplate(w http.ResponseWriter, r *http.Request)
	UpdateTemplate(w http.ResponseWriter, r *http.Request)
	DeleteTemplate(w http.ResponseWriter, r *http.Request)
	ListTemplates(w http.ResponseWriter, r *http.Request)
	FindTemplateByName(w http.ResponseWriter, r *http.Request)

	// Template operations
	CreateProfileFromTemplate(w http.ResponseWriter, r *http.Request)

	// Config delivery
	FindConfigForDevice(w http.ResponseWriter, r *http.Request)
	AssignProfileToDevice(w http.ResponseWriter, r *http.Request)
	UnassignProfileFromDevice(w http.ResponseWriter, r *http.Request)
}

// TemplateHandler implements TemplateCRUDHandler.
type TemplateHandler struct {
	logger          *logging.Logger
	responseWriter  response.HttpWriter
	templateService device.DeviceTemplateService
	profileService  device.DeviceProfileService
	// deviceService resolves a registered device for assign-by-device_id;
	// nil disables that path with a 500, never a silent fall-through.
	deviceService device.DeviceService
}

// NewTemplateHandler creates a new TemplateHandler. deviceService may be nil
// when the deployment has no device service; the assign endpoint then
// rejects device_id bindings. Templates are held to the tenant of the caller
// the webservice middleware verified, unless templateService is held already
// (NewTenantTemplateService).
func NewTemplateHandler(
	logger *logging.Logger,
	responseWriter response.HttpWriter,
	templateService device.DeviceTemplateService,
	profileService device.DeviceProfileService,
	deviceService device.DeviceService,
) TemplateCRUDHandler {
	return &TemplateHandler{
		logger:          logger,
		responseWriter:  responseWriter,
		templateService: NewTenantTemplateService(templateService, "", nil),
		profileService:  profileService,
		deviceService:   deviceService,
	}
}

// ErrTemplateTenantForbidden refuses a template request that names a tenant
// other than the caller's own.
type ErrTemplateTenantForbidden struct {
	Requested string
}

func (e ErrTemplateTenantForbidden) Error() string {
	return fmt.Sprintf("device template request names tenant %q: caller may not act on another tenant", e.Requested)
}

// ErrTemplateCallerRefused refuses a template request whose caller acts in no
// tenant. Cause says why, when the caller's identity was refused.
type ErrTemplateCallerRefused struct {
	Cause error
}

func (e ErrTemplateCallerRefused) Error() string {
	const reason = "device template request refused: caller acts in no tenant"
	if e.Cause == nil {
		return reason
	}
	return reason + ": " + e.Cause.Error()
}

func (e ErrTemplateCallerRefused) Unwrap() error { return e.Cause }

// ErrTemplateIDTaken refuses to store a template under an ID the caller's
// tenant cannot use.
type ErrTemplateIDTaken struct {
	ID uint64
}

func (e ErrTemplateIDTaken) Error() string {
	return fmt.Sprintf("device template id %d already exists", e.ID)
}

// TemplateCaller returns the tenant the caller on ctx acts in. An error, or
// an empty tenant, refuses the caller.
type TemplateCaller func(ctx context.Context) (string, error)

// sessionTemplateCaller is the TemplateCaller of the webservice listener: the
// tenant of the platform token or IAM session its middleware verified.
func sessionTemplateCaller(ctx context.Context) (string, error) {
	if authCtx, ok := mwiam.AuthorizedContextFromContext(ctx); ok && authCtx != nil {
		return authCtx.TenantID, nil
	}
	if session, ok := mwiam.GetSessionFromContext(ctx); ok && session != nil {
		return session.TenantID(), nil
	}
	return "", nil
}

// tenantTemplatePageSize is how many templates one read of the store asks for
// when a page of one tenant's templates is gathered.
const tenantTemplatePageSize = 1000

// tenantTemplateService is a device.DeviceTemplateService held to the tenant
// of the caller on each call's context. A template records the caller's
// tenant when it is stored, a call that names another tenant is refused with
// ErrTemplateTenantForbidden, and another tenant's template is answered as an
// ID that is not stored. No tenant has a right in another one, the system
// tenant included. A template stored without a tenant belongs to the system
// tenant, or to nobody when none is configured.
type tenantTemplateService struct {
	device.DeviceTemplateService
	systemTenantID string
	caller         TemplateCaller
	// mu keeps the owner a write checked in place until the write is done.
	mu sync.RWMutex
}

// NewTenantTemplateService holds templates to the tenant caller names. A nil
// caller reads the platform token or IAM session of the webservice listener.
// A nil service stays nil, and one that is held already is returned as is.
func NewTenantTemplateService(
	templates device.DeviceTemplateService,
	systemTenantID string,
	caller TemplateCaller,
) device.DeviceTemplateService {
	if templates == nil {
		return nil
	}
	if held, ok := templates.(*tenantTemplateService); ok {
		return held
	}
	if caller == nil {
		caller = sessionTemplateCaller
	}
	return &tenantTemplateService{
		DeviceTemplateService: templates,
		systemTenantID:        systemTenantID,
		caller:                caller,
	}
}

// callerFor returns the caller's tenant for a request that names requested,
// where an empty requested means the caller's own.
func (s *tenantTemplateService) callerFor(ctx context.Context, requested string) (string, error) {
	caller, err := s.caller(ctx)
	if err != nil || caller == "" {
		return "", ErrTemplateCallerRefused{Cause: err}
	}
	if requested != "" && requested != caller {
		return "", ErrTemplateTenantForbidden{Requested: requested}
	}
	return caller, nil
}

// owned returns template as caller sees it, or false when it is another
// tenant's.
func (s *tenantTemplateService) owned(template *entities.DeviceTemplate, caller string) (*entities.DeviceTemplate, bool) {
	if template == nil {
		return nil, false
	}
	if template.TenantID != "" {
		return template, template.TenantID == caller
	}
	if !tenant.IsSystemTenant(s.systemTenantID, caller) {
		return nil, false
	}
	adopted := *template
	adopted.TenantID = caller
	return &adopted, true
}

// lookup reads caller's template id. msg opens the error of a failed read, so
// each verb answers another tenant's template with the text it has for an ID
// that is not stored.
func (s *tenantTemplateService) lookup(ctx context.Context, caller string, id uint64, msg string) (*entities.DeviceTemplate, error) {
	stored, err := s.DeviceTemplateService.Get(ctx, id)
	if err != nil {
		var wrapped *device.WrappedError
		if errors.As(err, &wrapped) {
			return nil, &device.WrappedError{Msg: msg, Err: wrapped.Err}
		}
		return nil, err
	}
	if template, ok := s.owned(stored, caller); ok {
		return template, nil
	}
	return nil, &device.WrappedError{Msg: msg, Err: quicbaas.ErrNotFound{EntityType: "DeviceTemplate", ID: id}}
}

// Save stores template in the caller's tenant.
func (s *tenantTemplateService) Save(ctx context.Context, template *entities.DeviceTemplate) error {
	if template == nil {
		return device.ErrNilTemplate{}
	}
	caller, err := s.callerFor(ctx, template.TenantID)
	if err != nil {
		return err
	}
	template.TenantID = caller
	if template.ID == 0 || template.Name == "" {
		return s.DeviceTemplateService.Save(ctx, template)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	stored, err := s.DeviceTemplateService.Get(ctx, template.ID)
	if err != nil && !templateMissing(err) {
		return err
	}
	if err == nil && stored != nil {
		if _, ok := s.owned(stored, caller); !ok {
			return ErrTemplateIDTaken{ID: template.ID}
		}
	}
	return s.DeviceTemplateService.Save(ctx, template)
}

// Get returns the caller's template id.
func (s *tenantTemplateService) Get(ctx context.Context, id uint64) (*entities.DeviceTemplate, error) {
	caller, err := s.callerFor(ctx, "")
	if err != nil {
		return nil, err
	}
	return s.lookup(ctx, caller, id, "failed to get template")
}

// Delete removes the caller's template.
func (s *tenantTemplateService) Delete(ctx context.Context, template *entities.DeviceTemplate) error {
	if template == nil {
		return device.ErrNilTemplate{}
	}
	caller, err := s.callerFor(ctx, "")
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	stored, err := s.lookup(ctx, caller, template.ID, "failed to get template")
	if err != nil {
		return err
	}
	return s.DeviceTemplateService.Delete(ctx, stored)
}

// Update replaces the caller's template. The template stays in its tenant.
func (s *tenantTemplateService) Update(ctx context.Context, template *entities.DeviceTemplate) error {
	if template == nil {
		return device.ErrNilTemplate{}
	}
	caller, err := s.callerFor(ctx, template.TenantID)
	if err != nil {
		return err
	}
	template.TenantID = caller
	if template.ID == 0 || template.Name == "" {
		return s.DeviceTemplateService.Update(ctx, template)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.lookup(ctx, caller, template.ID, "failed to get template for update"); err != nil {
		return err
	}
	return s.DeviceTemplateService.Update(ctx, template)
}

// Count returns the number of the caller's templates.
func (s *tenantTemplateService) Count(ctx context.Context) (int, error) {
	templates, err := s.own(ctx, datastore.SortAscending)
	return len(templates), err
}

// Page returns one page of the caller's templates. Its totals count the
// caller's templates only.
func (s *tenantTemplateService) Page(ctx context.Context, query datastore.PageQuery) (datastore.PageResult[*entities.DeviceTemplate], error) {
	templates, err := s.own(ctx, query.SortOrder)
	if err != nil {
		return datastore.PageResult[*entities.DeviceTemplate]{}, err
	}
	defaults := datastore.NewPageQuery()
	if query.Page < 1 {
		query.Page = defaults.Page
	}
	if query.PageSize < 1 {
		query.PageSize = defaults.PageSize
	}
	total := len(templates)
	start := total
	if query.Page-1 <= total/query.PageSize {
		start = min((query.Page-1)*query.PageSize, total)
	}
	end := start + min(query.PageSize, total-start)
	return datastore.PageResult[*entities.DeviceTemplate]{
		Entities: templates[start:end],
		Page:     query.Page,
		PageSize: query.PageSize,
		Total:    total,
		HasMore:  end < total,
	}, nil
}

// own reads every template of the caller's tenant in the store's order.
func (s *tenantTemplateService) own(ctx context.Context, order int) ([]*entities.DeviceTemplate, error) {
	caller, err := s.callerFor(ctx, "")
	if err != nil {
		return nil, err
	}
	templates := make([]*entities.DeviceTemplate, 0)
	query := datastore.PageQuery{Page: 1, PageSize: tenantTemplatePageSize, SortOrder: order}
	for {
		result, err := s.DeviceTemplateService.Page(ctx, query)
		if err != nil {
			return nil, err
		}
		for _, stored := range result.Entities {
			if template, ok := s.owned(stored, caller); ok {
				templates = append(templates, template)
			}
		}
		if !result.HasMore || len(result.Entities) == 0 {
			return templates, nil
		}
		query.Page++
	}
}

// FindByName returns the caller's template called name. An empty tenantID
// means the caller's own.
func (s *tenantTemplateService) FindByName(ctx context.Context, tenantID, name string) (*entities.DeviceTemplate, error) {
	caller, err := s.callerFor(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	template, err := s.DeviceTemplateService.FindByName(ctx, caller, name)
	if err == nil || !templateMissing(err) || !tenant.IsSystemTenant(s.systemTenantID, caller) {
		return template, err
	}
	unowned, unownedErr := s.DeviceTemplateService.FindByName(ctx, "", name)
	if unownedErr != nil {
		if templateMissing(unownedErr) {
			return nil, err
		}
		return nil, unownedErr
	}
	template, _ = s.owned(unowned, caller)
	return template, nil
}

// ToProfile builds a profile of the caller's tenant from its template.
func (s *tenantTemplateService) ToProfile(ctx context.Context, templateID uint64, overrides *entities.DeviceProfile) (*entities.DeviceProfile, error) {
	return s.toProfile(ctx, templateID, overrides, func() (*entities.DeviceProfile, error) {
		return s.DeviceTemplateService.ToProfile(ctx, templateID, overrides)
	})
}

// ToProfileWithConfigOverrides is ToProfile with configuration overrides.
func (s *tenantTemplateService) ToProfileWithConfigOverrides(
	ctx context.Context,
	templateID uint64,
	overrides *entities.DeviceProfile,
	configOverrides map[string]interface{},
) (*entities.DeviceProfile, error) {
	return s.toProfile(ctx, templateID, overrides, func() (*entities.DeviceProfile, error) {
		return s.DeviceTemplateService.ToProfileWithConfigOverrides(ctx, templateID, overrides, configOverrides)
	})
}

// toProfile runs build once the caller is known to own the template, and
// gives the profile the caller's tenant.
func (s *tenantTemplateService) toProfile(
	ctx context.Context,
	templateID uint64,
	overrides *entities.DeviceProfile,
	build func() (*entities.DeviceProfile, error),
) (*entities.DeviceProfile, error) {
	requested := ""
	if overrides != nil {
		requested = overrides.TenantID
	}
	caller, err := s.callerFor(ctx, requested)
	if err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, err := s.lookup(ctx, caller, templateID, "failed to get template for profile conversion"); err != nil {
		return nil, err
	}
	profile, err := build()
	if err != nil {
		return nil, err
	}
	profile.TenantID = caller
	return profile, nil
}

// templateMissing reports whether err says that no such template is stored,
// as opposed to a store that failed to answer.
func templateMissing(err error) bool {
	var byID quicbaas.ErrNotFound
	var byName quicbaas.ErrNotFoundByIndex
	return errors.As(err, &byID) || errors.As(err, &byName) || errors.Is(err, datastore.ErrRecordNotFound)
}

// handleTemplateErr answers a template service failure: 403 for a refused
// caller, 409 for an ID the caller cannot use, and handleServiceErr's status
// for everything else.
func (h *TemplateHandler) handleTemplateErr(w http.ResponseWriter, r *http.Request, err error) {
	var forbidden ErrTemplateTenantForbidden
	var refused ErrTemplateCallerRefused
	var taken ErrTemplateIDTaken
	switch {
	case errors.As(err, &forbidden) || errors.As(err, &refused):
		h.responseWriter.Error403(w, r, err, nil)
	case errors.As(err, &taken):
		h.responseWriter.Write(w, r, http.StatusConflict, restwire.WebServiceResponse{
			Code:    http.StatusConflict,
			Error:   err.Error(),
			Success: false,
		})
	default:
		handleServiceErr(h.responseWriter, w, r, err)
	}
}

// CreateTemplate handles POST /api/v1/device/templates
func (h *TemplateHandler) CreateTemplate(w http.ResponseWriter, r *http.Request) {
	if h.templateService == nil {
		h.responseWriter.Error500(w, r, ErrTemplateServiceNotInitialized{})
		return
	}

	var req TemplateRequest
	if err := decodeJSONBody(r, &req); err != nil {
		h.responseWriter.Error400(w, r, ErrInvalidRequestBody{Reason: err.Error()})
		return
	}

	templateEntity, err := h.createRequestToTemplate(&req)
	if err != nil {
		h.responseWriter.Error400(w, r, err)
		return
	}

	if err := h.templateService.Save(r.Context(), templateEntity); err != nil {
		h.logger.Errorf("failed to create template: %v", err)
		h.handleTemplateErr(w, r, err)
		return
	}

	h.logger.Infof("template created: id=%d name=%s", templateEntity.ID, templateEntity.Name)
	h.responseWriter.Success201(w, r, h.templateToResponse(templateEntity))
}

// GetTemplate handles GET /api/v1/device/templates/{id}
func (h *TemplateHandler) GetTemplate(w http.ResponseWriter, r *http.Request) {
	if h.templateService == nil {
		h.responseWriter.Error500(w, r, ErrTemplateServiceNotInitialized{})
		return
	}

	id, err := h.getTemplateID(r)
	if err != nil {
		h.responseWriter.Error400(w, r, ErrInvalidTemplateID{})
		return
	}

	templateEntity, err := h.templateService.Get(r.Context(), id)
	if err != nil {
		h.handleTemplateErr(w, r, err)
		return
	}

	h.responseWriter.Success200(w, r, h.templateToResponse(templateEntity))
}

// UpdateTemplate handles PUT /api/v1/device/templates/{id}
func (h *TemplateHandler) UpdateTemplate(w http.ResponseWriter, r *http.Request) {
	if h.templateService == nil {
		h.responseWriter.Error500(w, r, ErrTemplateServiceNotInitialized{})
		return
	}

	id, err := h.getTemplateID(r)
	if err != nil {
		h.responseWriter.Error400(w, r, ErrInvalidTemplateID{})
		return
	}

	var req TemplateRequest
	if err := decodeJSONBody(r, &req); err != nil {
		h.responseWriter.Error400(w, r, ErrInvalidRequestBody{Reason: err.Error()})
		return
	}

	// The `{template: {...}}` envelope is accepted here as on create. The path
	// names the template, so an id in the body is overwritten.
	if req.Template != nil {
		promoteTemplateEnvelope(&req, req.Template)
	}
	req.ID = ID(id)
	templateEntity, err := h.requestToTemplate(&req)
	if err != nil {
		h.responseWriter.Error400(w, r, err)
		return
	}

	if err := h.templateService.Update(r.Context(), templateEntity); err != nil {
		h.logger.Errorf("failed to update template: id=%d error=%v", id, err)
		h.handleTemplateErr(w, r, err)
		return
	}

	h.logger.Infof("template updated: id=%d", id)
	h.responseWriter.Success200(w, r, h.templateToResponse(templateEntity))
}

// DeleteTemplate handles DELETE /api/v1/device/templates/{id}
func (h *TemplateHandler) DeleteTemplate(w http.ResponseWriter, r *http.Request) {
	if h.templateService == nil {
		h.responseWriter.Error500(w, r, ErrTemplateServiceNotInitialized{})
		return
	}

	id, err := h.getTemplateID(r)
	if err != nil {
		h.responseWriter.Error400(w, r, ErrInvalidTemplateID{})
		return
	}

	templateEntity, err := h.templateService.Get(r.Context(), id)
	if err != nil {
		h.handleTemplateErr(w, r, err)
		return
	}

	if err := h.templateService.Delete(r.Context(), templateEntity); err != nil {
		h.logger.Errorf("failed to delete template: id=%d error=%v", id, err)
		h.handleTemplateErr(w, r, err)
		return
	}

	h.logger.Infof("template deleted: id=%d", id)
	w.WriteHeader(http.StatusNoContent)
}

// ListTemplates handles GET /api/v1/device/templates
func (h *TemplateHandler) ListTemplates(w http.ResponseWriter, r *http.Request) {
	if h.templateService == nil {
		h.responseWriter.Error500(w, r, ErrTemplateServiceNotInitialized{})
		return
	}

	query := parsePaginationQuery(r)

	result, err := h.templateService.Page(r.Context(), query)
	if err != nil {
		h.logger.Errorf("failed to list templates: %v", err)
		h.handleTemplateErr(w, r, err)
		return
	}

	templates := make([]TemplateResponse, 0, len(result.Entities))
	for _, t := range result.Entities {
		templates = append(templates, *h.templateToResponse(t))
	}

	resp := TemplateListResponse{
		Templates: templates,
		Pagination: PaginationResponse{
			Page:       result.Page,
			PageSize:   result.PageSize,
			Total:      result.Total,
			TotalPages: calculatePages(result.Total, result.PageSize),
			HasMore:    result.HasMore,
		},
	}

	h.responseWriter.Success200(w, r, resp)
}

// FindTemplateByName handles GET /api/v1/device/templates/name/{name}
func (h *TemplateHandler) FindTemplateByName(w http.ResponseWriter, r *http.Request) {
	if h.templateService == nil {
		h.responseWriter.Error500(w, r, ErrTemplateServiceNotInitialized{})
		return
	}

	name := mux.Vars(r)["name"]
	if name == "" {
		h.responseWriter.Error400(w, r, ErrMissingTemplateName{})
		return
	}

	tenantID := r.URL.Query().Get("tenant_id")

	templateEntity, err := h.templateService.FindByName(r.Context(), tenantID, name)
	if err != nil {
		h.handleTemplateErr(w, r, err)
		return
	}

	h.responseWriter.Success200(w, r, h.templateToResponse(templateEntity))
}

// CreateProfileFromTemplate handles POST /api/v1/device/templates/{id}/create-profile
func (h *TemplateHandler) CreateProfileFromTemplate(w http.ResponseWriter, r *http.Request) {
	if h.templateService == nil {
		h.responseWriter.Error500(w, r, ErrTemplateServiceNotInitialized{})
		return
	}
	if h.profileService == nil {
		h.responseWriter.Error500(w, r, ErrProfileServiceNotInitializedError{})
		return
	}

	templateID, err := h.getTemplateID(r)
	if err != nil {
		h.responseWriter.Error400(w, r, ErrInvalidTemplateID{})
		return
	}

	// The body is optional, but one that does not decode is refused rather
	// than silently creating the profile without the caller's overrides.
	var overrides *entities.DeviceProfile
	var req CreateProfileFromTemplateRequest
	if err := decodeJSONBody(r, &req); err != nil && !errors.Is(err, io.EOF) {
		h.responseWriter.Error400(w, r, ErrInvalidRequestBody{Reason: err.Error()})
		return
	}
	if req.Overrides != nil {
		// An EK certificate that does not parse can never match a presented
		// one, so it is refused before anything is stored.
		if err := entities.ValidateEKCertPEM(req.Overrides.EKCert); err != nil {
			h.responseWriter.Error400(w, r, err)
			return
		}
		overrides, err = profileRequestToEntity(req.Overrides)
		if err != nil {
			h.responseWriter.Error400(w, r, err)
			return
		}
	}

	profile, err := device.CreateProfileFromTemplate(r.Context(), h.templateService, h.profileService, templateID, overrides)
	if err != nil {
		h.logger.Errorf("failed to create profile from template: template_id=%d error=%v", templateID, err)
		h.handleTemplateErr(w, r, err)
		return
	}

	h.logger.Infof("profile created from template: template_id=%d profile_id=%d", templateID, profile.ID)
	h.responseWriter.Success201(w, r, profileToResponse(profile))
}

// FindConfigForDevice handles GET /api/v1/device/profiles/find-config
func (h *TemplateHandler) FindConfigForDevice(w http.ResponseWriter, r *http.Request) {
	if h.profileService == nil {
		h.responseWriter.Error500(w, r, ErrProfileServiceNotInitializedError{})
		return
	}

	ekSerial := r.URL.Query().Get("ek_serial")
	mac := r.URL.Query().Get("mac")

	if ekSerial == "" && mac == "" {
		h.responseWriter.Error400(w, r, ErrMissingDeviceIdentity{})
		return
	}

	finder, ok := h.profileService.(device.ConfigForDeviceFinder)
	if !ok {
		h.responseWriter.Error500(w, r, ErrProfileServiceNotInitializedError{})
		return
	}

	profile, err := finder.FindConfigForDevice(r.Context(), ekSerial, mac)
	if err != nil {
		handleServiceErr(h.responseWriter, w, r, err)
		return
	}

	h.responseWriter.Success200(w, r, profileToResponse(profile))
}

// AssignProfileToDevice handles POST /api/v1/device/profiles/{id}/assign
func (h *TemplateHandler) AssignProfileToDevice(w http.ResponseWriter, r *http.Request) {
	if h.profileService == nil {
		h.responseWriter.Error500(w, r, ErrProfileServiceNotInitializedError{})
		return
	}

	profileID, err := h.getProfileID(r)
	if err != nil {
		h.responseWriter.Error400(w, r, ErrInvalidProfileID{})
		return
	}

	var req AssignProfileToDeviceRequest
	if err := decodeJSONBody(r, &req); err != nil {
		h.responseWriter.Error400(w, r, ErrInvalidRequestBody{Reason: err.Error()})
		return
	}

	if req.DeviceID == 0 && req.EKSerial == "" && req.MACAddress == "" {
		h.responseWriter.Error400(w, r, ErrMissingDeviceIdentity{})
		return
	}

	// A prestaged EK certificate binds config delivery and remote UKI
	// signing to the hardware EK; an unparseable value can never match a
	// presented certificate, so reject it at the boundary.
	if err := entities.ValidateEKCertPEM(req.EKCert); err != nil {
		h.responseWriter.Error400(w, r, err)
		return
	}

	binding := device.DeviceBinding{EKSerial: req.EKSerial, MAC: req.MACAddress, EKCert: req.EKCert}
	if req.DeviceID != 0 {
		// Bind to a registered device: the EK serial and the prestaged
		// certificate derive from the device's stored EK certificate on the
		// server; explicit request values win (#463).
		if h.deviceService == nil {
			h.responseWriter.Error500(w, r, ErrDeviceServiceNotInitialized{})
			return
		}
		dev, err := h.deviceService.Get(r.Context(), uint64(req.DeviceID))
		if err != nil {
			handleServiceErr(h.responseWriter, w, r, err)
			return
		}
		binding, err = device.BindingFromDevice(dev, binding.EKSerial, binding.MAC, binding.EKCert)
		if err != nil {
			h.responseWriter.Error400(w, r, err)
			return
		}
	}

	if err := h.profileService.AssignToDeviceWithEK(r.Context(), profileID, binding.EKSerial, binding.MAC, binding.EKCert); err != nil {
		h.logger.Errorf("failed to assign profile to device: profile_id=%d error=%v", profileID, err)
		handleServiceErr(h.responseWriter, w, r, err)
		return
	}

	profile, err := h.profileService.Get(r.Context(), profileID)
	if err != nil {
		handleServiceErr(h.responseWriter, w, r, err)
		return
	}

	h.logger.Infof("profile assigned to device: profile_id=%d device_id=%d ek_serial=%s mac=%s ek_cert_prestaged=%t",
		profileID, uint64(req.DeviceID), binding.EKSerial, binding.MAC, binding.EKCert != "")
	h.responseWriter.Success200(w, r, profileToResponse(profile))
}

// UnassignProfileFromDevice handles POST /api/v1/device/profiles/{id}/unassign.
// It clears the profile's device binding: the EK serial, MAC address,
// prestaged EK certificate, and assignment state are all reset.
func (h *TemplateHandler) UnassignProfileFromDevice(w http.ResponseWriter, r *http.Request) {
	if h.profileService == nil {
		h.responseWriter.Error500(w, r, ErrProfileServiceNotInitializedError{})
		return
	}

	profileID, err := h.getProfileID(r)
	if err != nil {
		h.responseWriter.Error400(w, r, ErrInvalidProfileID{})
		return
	}

	if err := h.profileService.UnassignFromDevice(r.Context(), profileID); err != nil {
		h.logger.Errorf("failed to unassign profile from device: profile_id=%d error=%v", profileID, err)
		handleServiceErr(h.responseWriter, w, r, err)
		return
	}

	profile, err := h.profileService.Get(r.Context(), profileID)
	if err != nil {
		handleServiceErr(h.responseWriter, w, r, err)
		return
	}

	h.logger.Infof("profile unassigned from device: profile_id=%d", profileID)
	h.responseWriter.Success200(w, r, profileToResponse(profile))
}

// Helper methods

func (h *TemplateHandler) getTemplateID(r *http.Request) (uint64, error) {
	idStr := mux.Vars(r)["id"]
	return strconv.ParseUint(idStr, 10, 64)
}

func (h *TemplateHandler) getProfileID(r *http.Request) (uint64, error) {
	idStr := mux.Vars(r)["id"]
	return strconv.ParseUint(idStr, 10, 64)
}

func calculatePages(total, pageSize int) int {
	if pageSize <= 0 {
		return 0
	}
	pages := total / pageSize
	if total%pageSize > 0 {
		pages++
	}
	return pages
}

// createRequestToTemplate maps a create request to its entity. The
// `{template: {...}}` envelope has its fields promoted to the flat request
// first; a request without an ID is minted one server-side so callers need
// not mint identifiers client-side.
func (h *TemplateHandler) createRequestToTemplate(req *TemplateRequest) (*entities.DeviceTemplate, error) {
	if req.Template != nil {
		promoteTemplateEnvelope(req, req.Template)
	}
	template, err := h.requestToTemplate(req)
	if err != nil {
		return nil, err
	}
	if template.ID == 0 {
		template.ID = device.NewID()
	}
	return template, nil
}

// promoteTemplateEnvelope copies the set fields of a `{template: {...}}`
// envelope onto the flat request so one entity mapper serves both shapes.
func promoteTemplateEnvelope(req *TemplateRequest, nested *TemplateRequestNested) {
	if nested.ID != 0 {
		req.ID = nested.ID
	}
	if nested.TenantID != "" {
		req.TenantID = nested.TenantID
	}
	if nested.Name != "" {
		req.Name = nested.Name
	}
	if nested.Description != "" {
		req.Description = nested.Description
	}
	if nested.Role != "" {
		req.Role = nested.Role
	}
	if len(nested.Config) > 0 {
		req.Config = nested.Config
	}
	if nested.MatchRules != nil {
		req.MatchRules = nested.MatchRules
	}
}

func (h *TemplateHandler) requestToTemplate(req *TemplateRequest) (*entities.DeviceTemplate, error) {
	role, err := entities.ParseDeviceRole(req.Role)
	if err != nil {
		return nil, err
	}
	template := &entities.DeviceTemplate{
		ID:          uint64(req.ID),
		TenantID:    req.TenantID,
		Name:        req.Name,
		Description: req.Description,
		Role:        role,
		Config:      req.Config,
	}

	if req.MatchRules != nil {
		template.MatchRules = matchRulesRequestToEntity(req.MatchRules)
	}

	return template, nil
}

func (h *TemplateHandler) templateToResponse(t *entities.DeviceTemplate) *TemplateResponse {
	if t == nil {
		return nil
	}

	resp := &TemplateResponse{
		ID:          ID(t.ID),
		TenantID:    t.TenantID,
		Name:        t.Name,
		Description: t.Description,
		Role:        string(t.Role),
		Config:      t.Config,
		CreatedAt:   t.CreatedAt,
		UpdatedAt:   t.UpdatedAt,
	}

	if t.MatchRules != nil {
		resp.MatchRules = matchRulesEntityToResponse(t.MatchRules)
	}

	return resp
}

// Compile-time interface check.
var _ TemplateCRUDHandler = (*TemplateHandler)(nil)
