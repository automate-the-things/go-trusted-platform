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
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/gorilla/mux"
	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant"
	webiam "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware/iam"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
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
	// caller decides the tenants a caller may act in.
	caller device.TenantAuthorizer
}

// TemplateHandlerOption configures a TemplateHandler.
type TemplateHandlerOption func(*TemplateHandler)

// WithTemplateCaller sets what decides the tenants the caller of a template
// route may act in. The default is SessionTemplateCaller with no operating
// tenant, which holds every session to its own tenant.
func WithTemplateCaller(caller device.TenantAuthorizer) TemplateHandlerOption {
	return func(h *TemplateHandler) { h.caller = caller }
}

// The permission a caller of the operating tenant needs in another tenant to
// use that tenant's templates.
const (
	templateTenantResource = "device"
	templateTenantAction   = "write"
)

// tenantCheckTimeout bounds one IAM check, as the daemon's own checks are.
const tenantCheckTimeout = 30 * time.Second

// permissionDecider is the IAM decision point; the SDK's PEP client is one.
type permissionDecider interface {
	Check(ctx context.Context, req *iamsdk.CheckRequest) (*iamsdk.CheckResponse, error)
}

// callerSubject returns the caller the webservice middleware stored: its
// platform token, else its IAM session. It is empty when there is neither.
func callerSubject(ctx context.Context) iamsdk.CheckSubject {
	if authCtx, ok := webiam.AuthorizedContextFromContext(ctx); ok && authCtx != nil {
		return iamsdk.CheckSubject{ID: authCtx.Subject, TenantID: authCtx.TenantID, Roles: authCtx.Roles}
	}
	if session, ok := webiam.GetSessionFromContext(ctx); ok && session != nil {
		return iamsdk.CheckSubject{
			ID: session.UserID(), TenantID: session.TenantID(), Roles: session.Roles(), Groups: session.Groups(),
		}
	}
	return iamsdk.CheckSubject{}
}

// SessionTemplateCaller decides for the platform token or IAM session the
// webservice middleware stored. A caller may act in its own tenant. Any other
// tenant needs both systemTenantID, the platform's operating tenant, as the
// caller's and device:write from pep, asked with that tenant as the
// destination; a nil pep or a failed check refuses. A request that carries
// neither token nor session may act in no tenant.
func SessionTemplateCaller(systemTenantID string, pep permissionDecider) device.TenantAuthorizer {
	return func(ctx context.Context, tenantID string) error {
		subject := callerSubject(ctx)
		forbidden := tenant.ErrTenantForbidden{Requested: tenantID}
		if subject.TenantID == "" {
			return forbidden
		}
		if subject.TenantID == tenantID {
			return nil
		}
		// The embedded decision point does not compare the two tenants, so its
		// answer alone would let a tenant's administrator into every tenant.
		if !tenant.IsSystemTenant(systemTenantID, subject.TenantID) || subject.ID == "" {
			return forbidden
		}
		if pep == nil {
			return status.Error(codes.Unavailable, "no IAM decision point is configured")
		}
		checkCtx, cancel := context.WithTimeout(ctx, tenantCheckTimeout)
		defer cancel()
		resp, err := pep.Check(checkCtx, &iamsdk.CheckRequest{
			Subject:  subject,
			TenantID: tenantID,
			Resource: templateTenantResource,
			Action:   templateTenantAction,
		})
		if err != nil {
			return status.Errorf(codes.Unavailable, "the IAM check for another tenant failed: %v", err)
		}
		if resp == nil || !resp.Allowed {
			return forbidden
		}
		return nil
	}
}

// authorizeTenant asks the handler's authorizer. A handler without one admits
// its callers to no tenant.
func (h *TemplateHandler) authorizeTenant(ctx context.Context, tenantID string) error {
	if h.caller == nil {
		return tenant.ErrTenantForbidden{Requested: tenantID}
	}
	return h.caller(ctx, tenantID)
}

// tenantTemplates is the template service held to the tenants the caller of a
// request may act in.
func (h *TemplateHandler) tenantTemplates() device.DeviceTemplateService {
	return device.NewTenantTemplates(h.templateService, h.authorizeTenant)
}

// NewTemplateHandler creates a new TemplateHandler. deviceService may be nil
// when the deployment has no device service; the assign endpoint then
// rejects device_id bindings.
func NewTemplateHandler(
	logger *logging.Logger,
	responseWriter response.HttpWriter,
	templateService device.DeviceTemplateService,
	profileService device.DeviceProfileService,
	deviceService device.DeviceService,
	opts ...TemplateHandlerOption,
) TemplateCRUDHandler {
	h := &TemplateHandler{
		logger:          logger,
		responseWriter:  responseWriter,
		templateService: templateService,
		profileService:  profileService,
		deviceService:   deviceService,
		caller:          SessionTemplateCaller("", nil),
	}
	for _, opt := range opts {
		opt(h)
	}
	return h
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

	if templateEntity.TenantID == "" {
		templateEntity.TenantID = callerSubject(r.Context()).TenantID
	}

	if err := h.tenantTemplates().Save(r.Context(), templateEntity); err != nil {
		h.logger.Errorf("failed to create template: %v", err)
		handleServiceErr(h.responseWriter, w, r, err)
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

	templateEntity, err := h.tenantTemplates().Get(r.Context(), id)
	if err != nil {
		h.logger.Errorf("failed to get template: id=%d error=%v", id, err)
		handleServiceErr(h.responseWriter, w, r, err)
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

	if err := h.tenantTemplates().Update(r.Context(), templateEntity); err != nil {
		h.logger.Errorf("failed to update template: id=%d error=%v", id, err)
		handleServiceErr(h.responseWriter, w, r, err)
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

	templateEntity, err := h.tenantTemplates().Get(r.Context(), id)
	if err != nil {
		h.logger.Errorf("failed to get template for deletion: id=%d error=%v", id, err)
		handleServiceErr(h.responseWriter, w, r, err)
		return
	}

	if err := h.tenantTemplates().Delete(r.Context(), templateEntity); err != nil {
		h.logger.Errorf("failed to delete template: id=%d error=%v", id, err)
		handleServiceErr(h.responseWriter, w, r, err)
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

	result, err := h.tenantTemplates().Page(r.Context(), query)
	if err != nil {
		h.logger.Errorf("failed to list templates: %v", err)
		handleServiceErr(h.responseWriter, w, r, err)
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
	if tenantID == "" {
		tenantID = callerSubject(r.Context()).TenantID
	}

	templateEntity, err := h.tenantTemplates().FindByName(r.Context(), tenantID, name)
	if err != nil {
		h.logger.Errorf("failed to find template by name: %v", err)
		handleServiceErr(h.responseWriter, w, r, err)
		return
	}

	h.responseWriter.Success200(w, r, h.templateToResponse(templateEntity))
}

// profileFromTemplateBody is a CreateProfileFromTemplateRequest as the handler
// decodes it: it also reads the BMC settings the request type cannot carry, so
// that they are refused and not dropped unsaid.
type profileFromTemplateBody struct {
	CreateProfileFromTemplateRequest
	Overrides *struct {
		ProfileRequest
		BMC any `json:"bmc"`
	} `json:"overrides"`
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
	var req profileFromTemplateBody
	if err := decodeJSONBody(r, &req); err != nil && !errors.Is(err, io.EOF) {
		h.responseWriter.Error400(w, r, ErrInvalidRequestBody{Reason: err.Error()})
		return
	}
	if req.Overrides != nil {
		if req.Overrides.BMC != nil {
			h.responseWriter.Error400(w, r, ErrInvalidRequestBody{
				Reason: "overrides.bmc is not supported: the profile takes the BMC settings of its template",
			})
			return
		}
		// An EK certificate that does not parse can never match a presented
		// one, so it is refused before anything is stored.
		if err := entities.ValidateEKCertPEM(req.Overrides.EKCert); err != nil {
			h.responseWriter.Error400(w, r, err)
			return
		}
		overrides, err = profileRequestToEntity(&req.Overrides.ProfileRequest)
		if err != nil {
			h.responseWriter.Error400(w, r, err)
			return
		}
	}

	profile, err := device.CreateProfileFromTemplate(r.Context(), h.templateService, h.profileService,
		templateID, overrides, h.authorizeTenant)
	if err != nil {
		h.logger.Errorf("failed to create profile from template: template_id=%d error=%v", templateID, err)
		handleServiceErr(h.responseWriter, w, r, err)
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
