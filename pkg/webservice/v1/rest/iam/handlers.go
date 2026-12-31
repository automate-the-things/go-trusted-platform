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

package iam

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/mux"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/jeremyhahn/go-quicbaas/pkg/tenantctx"
	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/transport/embedded"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/errclass"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	iammw "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware/iam"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/internal/protorest"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/restwire"
)

const (
	defaultLimit  int32 = 50
	maxLimit      int32 = 1000
	defaultOffset int32 = 0

	requestTimeout = 30 * time.Second
)

// IAMClient defines the interface for IAM operations used by REST handlers.
// This abstracts the underlying transport (gRPC, SDK, etc.) from the REST layer.
type IAMClient interface {
	// User operations
	CreateUser(ctx context.Context, tenantID string, req *iamsdk.CreateUserRequest) (*iamsdk.User, error)
	GetUser(ctx context.Context, tenantID, userID string) (*iamsdk.User, error)
	GetUserByEmail(ctx context.Context, tenantID, email string) (*iamsdk.User, error)
	ListUsers(ctx context.Context, tenantID string, req *iamsdk.ListUsersRequest) (*iamsdk.ListUsersResponse, error)
	UpdateUser(ctx context.Context, tenantID, userID string, req *iamsdk.UpdateUserRequest) (*iamsdk.User, error)
	// SetUserRoles replaces the user's roles with the referenced ones (role
	// names or IDs); no references leaves them alone.
	SetUserRoles(ctx context.Context, tenantID, userID string, roles []string) error
	DeleteUser(ctx context.Context, tenantID, userID string) error
	AssignRole(ctx context.Context, tenantID, userID, roleID string) error
	RevokeRole(ctx context.Context, tenantID, userID, roleID string) error

	// Group operations
	CreateGroup(ctx context.Context, tenantID string, req *groupCreateSpec) (*iamGroup, error)
	GetGroup(ctx context.Context, tenantID, groupID string) (*iamGroup, error)
	ListGroups(ctx context.Context, tenantID string, req *listGroupsRequest) (*listGroupsResponse, error)
	UpdateGroup(ctx context.Context, tenantID, groupID string, req *groupUpdateSpec) (*iamGroup, error)
	DeleteGroup(ctx context.Context, tenantID, groupID string) error
	AddGroupMember(ctx context.Context, tenantID, groupID, userID string) error
	RemoveGroupMember(ctx context.Context, tenantID, groupID, userID string) error

	// Role operations
	CreateRole(ctx context.Context, tenantID string, req *iamsdk.CreateRoleRequest) (*iamsdk.Role, error)
	GetRole(ctx context.Context, tenantID, roleID string) (*iamsdk.Role, error)
	ListRoles(ctx context.Context, tenantID string, req *iamsdk.ListRolesRequest) (*iamsdk.ListRolesResponse, error)
	UpdateRole(ctx context.Context, tenantID, roleID string, req *iamsdk.UpdateRoleRequest) (*iamsdk.Role, error)
	DeleteRole(ctx context.Context, tenantID, roleID string) error

	// Tenant operations
	CreateTenant(ctx context.Context, req *CreateTenantRequest) (*TenantResponse, error)
	GetTenant(ctx context.Context, tenantID string) (*TenantResponse, error)
	ListTenants(ctx context.Context, limit, offset int32) (*ListTenantsResponse, error)
	UpdateTenant(ctx context.Context, tenantID string, req *UpdateTenantRequest) (*TenantResponse, error)
	DeleteTenant(ctx context.Context, tenantID string) error

	// Policy operations
	CreatePolicy(ctx context.Context, tenantID string, req *CreatePolicyRequest) (*PolicyResponse, error)
	GetPolicy(ctx context.Context, tenantID, policyName string) (*PolicyResponse, error)
	ListPolicies(ctx context.Context, tenantID string, limit, offset int32) (*ListPoliciesResponse, error)
	UpdatePolicy(ctx context.Context, tenantID, policyName string, req *UpdatePolicyRequest) (*PolicyResponse, error)
	DeletePolicy(ctx context.Context, tenantID, policyName string) error
	ValidatePolicy(ctx context.Context, tenantID, specYAML string) (*ValidatePolicyResponse, error)
	TestPolicy(ctx context.Context, tenantID string, req *TestPolicyRequest) (*TestPolicyResponse, error)

	// App operations
	RegisterApp(ctx context.Context, tenantID string, req *iamsdk.RegisterAppRequest) (*iamsdk.Application, error)
	GetApp(ctx context.Context, tenantID, clientID string) (*iamsdk.Application, error)
	ListApps(ctx context.Context, tenantID string, limit, offset int32) (*ListAppsResponse, error)
	UpdateApp(ctx context.Context, tenantID, clientID string, req *iamsdk.UpdateAppRequest) (*iamsdk.Application, error)
	DeleteApp(ctx context.Context, tenantID, clientID string) error
	RotateAppSecret(ctx context.Context, tenantID, clientID string) (*RotateSecretResponse, error)
}

// PEPClient defines the interface for PEP operations used by REST handlers.
type PEPClient interface {
	// Check performs an authorization check.
	Check(ctx context.Context, req *iamsdk.CheckRequest) (*iamsdk.CheckResponse, error)
}

// IAMHandlers provides REST handlers for IAM operations
// TokenVerifier verifies a bearer token and answers its verdict and claims.
// It is optional: without one the verify route answers 503.
type TokenVerifier interface {
	Verify(ctx context.Context, token string) (*TokenVerification, error)
}

type IAMHandlers struct {
	logger     *logging.Logger
	iamClient  IAMClient
	pepClient  PEPClient
	respWriter response.HttpWriter
	// tokenVerifier is nil until the daemon wires one (SetTokenVerifier).
	tokenVerifier TokenVerifier
}

// NewIAMHandlers creates a new IAMHandlers instance
func NewIAMHandlers(
	logger *logging.Logger,
	iamClient IAMClient,
	pepClient PEPClient,
	respWriter response.HttpWriter,
) *IAMHandlers {
	return &IAMHandlers{
		logger:     logger,
		iamClient:  iamClient,
		pepClient:  pepClient,
		respWriter: respWriter,
	}
}

// Helper methods

// getTenantID resolves the active tenant in priority order:
//  1. URL path variable {tenant} — tenant-scoped routes like
//     /iam/tenants/{tenant}/users, gated by RequireOwnTenant
//  2. the verified session's tenant — flat routes like /iam/users,
//     where the WebUI doesn't carry the tenant in the URL. A tenant_id
//     query on a flat route is never read here: RequireOwnTenant has
//     already refused it unless it names the session's own tenant.
//
// This dual-mode resolution lets the same handler back both
// /api/v1/iam/users (flat, browser-friendly) and
// /api/v1/iam/tenants/{tenant}/users (explicit, machine-friendly)
// without duplicating the handler body.
func (h *IAMHandlers) getTenantID(r *http.Request) string {
	if t := mux.Vars(r)["tenant"]; t != "" {
		// Guarded by RequireOwnTenant, which requires the named tenant to
		// be the caller's own, so this is not a caller-chosen value.
		return t
	}
	// Flat routes resolve the tenant from the VERIFIED session the auth
	// middleware published — never by decoding a token again.
	//
	// This used to base64-decode the request's JWT payload without
	// verifying it, and to fall back to the `jwt`/`token` cookie whenever
	// the Authorization header was not a Bearer. That let the two halves
	// disagree: a caller could authenticate with a valid header token for
	// tenant A and attach a forged cookie naming tenant B, passing the
	// role guard as A while the handler operated on B. Reading the session
	// makes one verified identity the source for both decisions.
	//
	// Empty when no session exists, which fails closed: the IAM routes are
	// gated, so a request that reaches a handler always carries one.
	if session, ok := iammw.GetSessionFromContext(r.Context()); ok && session != nil {
		return session.TenantID()
	}
	return ""
}

func (h *IAMHandlers) getUserID(r *http.Request) string {
	return mux.Vars(r)["id"]
}

func (h *IAMHandlers) getGroupID(r *http.Request) string {
	return mux.Vars(r)["id"]
}

func (h *IAMHandlers) getRoleID(r *http.Request) string {
	return mux.Vars(r)["id"]
}

func (h *IAMHandlers) getPolicyID(r *http.Request) string {
	return mux.Vars(r)["id"]
}

func (h *IAMHandlers) getAppID(r *http.Request) string {
	return mux.Vars(r)["id"]
}

func (h *IAMHandlers) getRoleName(r *http.Request) string {
	return mux.Vars(r)["role"]
}

func (h *IAMHandlers) getMemberID(r *http.Request) string {
	return mux.Vars(r)["user"]
}

// getPaginationParams reads the limit and offset of a list request. A limit
// above the maximum counts as the maximum and one below 1 as the default; a
// negative offset counts as zero. A value that is not a signed 32-bit
// integer is an error, never the first page.
func (h *IAMHandlers) getPaginationParams(r *http.Request) (limit, offset int32, err error) {
	limit = defaultLimit
	offset = defaultOffset

	if l := r.URL.Query().Get("limit"); l != "" {
		parsed, err := strconv.ParseInt(l, 10, 32)
		if err != nil {
			return 0, 0, ErrInvalidPaginationParams{Reason: "limit is not a 32-bit integer"}
		}
		limit = int32(parsed)
		if limit > maxLimit {
			limit = maxLimit
		}
		if limit < 1 {
			limit = defaultLimit
		}
	}

	if o := r.URL.Query().Get("offset"); o != "" {
		parsed, err := strconv.ParseInt(o, 10, 32)
		if err != nil {
			return 0, 0, ErrInvalidPaginationParams{Reason: "offset is not a 32-bit integer"}
		}
		offset = int32(parsed)
		if offset < 0 {
			offset = defaultOffset
		}
	}

	return limit, offset, nil
}

func (h *IAMHandlers) createContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), requestTimeout)
}

func (h *IAMHandlers) decodeJSON(r *http.Request, v interface{}) error {
	// IAM REST request structs intentionally accept extra unknown fields
	// because the JS SDK includes redundant context in the request body.
	// Rejecting unknowns would force every page to strip those fields
	// client-side. Validation of required fields happens after decode in
	// each handler. The tenant a body names is not redundant: see
	// decodeTenantBody.
	return json.NewDecoder(r.Body).Decode(v)
}

// tenantBody is a request body that may name a tenant; every request type
// embedding BodyTenant is one.
type tenantBody interface {
	namesOtherThan(tenant string) bool
}

// decodeTenantBody decodes the request body into v and refuses, with 403, a
// body naming a tenant other than tenantID, the tenant the route acts on. The
// tenant fields are decoded with the rest of v, so the body is read once. It
// reports whether the handler may go on; when it may not, the response has
// been written.
func (h *IAMHandlers) decodeTenantBody(w http.ResponseWriter, r *http.Request, tenantID string, v tenantBody) bool {
	if err := h.decodeJSON(r, v); err != nil {
		h.respWriter.Error400(w, r, ErrInvalidRequestBody{Reason: err.Error()})
		return false
	}
	return h.ownBodyTenant(w, r, tenantID, v)
}

// decodeListBodyTenant holds a list route to the same rule. A list is a GET
// whose parameters travel in the query, but the Go SDK's REST transport sends
// its proto List request, tenant_id included, as the GET body. An absent body
// names no tenant.
func (h *IAMHandlers) decodeListBodyTenant(w http.ResponseWriter, r *http.Request, tenantID string) bool {
	var body BodyTenant
	if r.Body != nil {
		if err := h.decodeJSON(r, &body); err != nil && !errors.Is(err, io.EOF) {
			h.respWriter.Error400(w, r, ErrInvalidRequestBody{Reason: err.Error()})
			return false
		}
	}
	return h.ownBodyTenant(w, r, tenantID, body)
}

// ownBodyTenant writes 403 and reports false when body names a tenant other
// than tenantID.
func (h *IAMHandlers) ownBodyTenant(w http.ResponseWriter, r *http.Request, tenantID string, body tenantBody) bool {
	if body.namesOtherThan(tenantID) {
		h.respWriter.Error403(w, r, ErrForeignBodyTenant{Tenant: tenantID}, nil)
		return false
	}
	return true
}

// consistentTenant refuses a tenant-scoped request whose tenant_id query
// names a tenant other than the path's {tenant}, with 403 and before next
// runs. The handler acts on the path's tenant, so a conflicting query was
// silently ignored; the request is ambiguous and is refused instead (#401).
// The same tenant in both, or no query, is served.
func (h *IAMHandlers) consistentTenant(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		pathTenant := mux.Vars(r)["tenant"]
		queryTenant := r.URL.Query().Get(tenantQueryParam)
		if pathTenant != "" && queryTenant != "" && queryTenant != pathTenant {
			h.respWriter.Error403(w, r, ErrConflictingQueryTenant{Path: pathTenant, Query: queryTenant}, nil)
			return
		}
		next(w, r)
	}
}

// Fixed reply texts of the application routes (docs/plans/3336.md, rule
// 3). A reply never carries the backend's error text: the backend error is
// only logged.
const (
	appBackendUnavailableText = "the IAM backend is unavailable"
	appListFailedText         = "the tenant's application list failed"
	appLookupUnconfirmedText  = "the backend could not confirm the application lookup"
)

// Operation names of the application routes, as their fixed failure bodies
// name them ("<operation> failed", "<operation> is not supported by the IAM
// backend").
const (
	appOpGet    = "application read"
	appOpUpdate = "application update"
	appOpDelete = "application deletion"
	appOpRotate = "application secret rotation"
)

// appReply is the fixed reply of an application route's failure: code
// chooses the status through protorest.WriteError and text is the whole
// error body. notConfigured records that the backend answered the
// SERVICE_NOT_CONFIGURED discriminator, apart from the service it named
// (service, which may be empty), so the reply keeps the discriminator even
// when no service was named.
type appReply struct {
	code          codes.Code
	text          string
	service       string
	notConfigured bool
}

func (e appReply) Error() string { return e.text }

// GRPCStatus answers the reply's code, with the SERVICE_NOT_CONFIGURED
// ErrorInfo (its reason and domain, and the service when one was named)
// whenever the backend answered that discriminator.
func (e appReply) GRPCStatus() *status.Status {
	st := status.New(e.code, e.text)
	if !e.notConfigured {
		return st
	}
	info := &errdetails.ErrorInfo{
		Reason: response.ReasonServiceNotConfigured,
		Domain: response.ErrorInfoDomain,
	}
	if e.service != "" {
		info.Metadata = map[string]string{"service": e.service}
	}
	detailed, err := st.WithDetails(info)
	if err != nil {
		return st
	}
	return detailed
}

// handleAppError writes the failure of the application route op (GET, PUT,
// DELETE and rotate on one application) as docs/plans/3336.md's outcome
// table sets it. The adapter's own outcomes decide first: the failed list
// (rows 3 to 6, through writeAppListFailure, the function ListApps uses),
// the lookup not read to its end (row 7, 503), the miss the second list did
// not confirm (row 8, 500) and the refused verb (rows 9 and 10, 501). An
// explicit code then decides by itself (appFailureReply); with none, only a
// type does: ErrTenantNotFound and ErrAppNotFound are 404s whose bodies are
// built from the request, so a foreign and an absent ID read byte-equal
// (rows 1 and 2). Every other body is fixed and names neither tenant nor
// ID.
func (h *IAMHandlers) handleAppError(w http.ResponseWriter, r *http.Request, op string, err error) {
	var listFailed errAppListFailed
	if errors.As(err, &listFailed) {
		h.writeAppListFailure(w, r, listFailed.err)
		return
	}
	var incomplete errAppLookupIncomplete
	if errors.As(err, &incomplete) {
		h.writeAppReply(w, r, appReply{code: codes.Unavailable, text: appLookupUnconfirmedText}, err)
		return
	}
	var unconfirmed errAppLookupUnconfirmed
	if errors.As(err, &unconfirmed) {
		h.writeAppReply(w, r, appReply{code: codes.Internal, text: appLookupUnconfirmedText}, err)
		return
	}
	var unsupported ErrAppOperationUnsupported
	var unsupportedPtr *ErrAppOperationUnsupported
	if errors.As(err, &unsupported) || (errors.As(err, &unsupportedPtr) && unsupportedPtr != nil) {
		h.writeAppReply(w, r, appReply{code: codes.Unimplemented, text: op + " is not supported by the IAM backend"}, err)
		return
	}
	if !hasExplicitCode(err) {
		if isTenantMiss(err) {
			h.respWriter.Error404(w, r, ErrTenantNotFound{TenantID: h.getTenantID(r)})
			return
		}
		if isAppOrTenantMiss(err) {
			h.respWriter.Error404(w, r, ErrAppNotFound{TenantID: h.getTenantID(r), AppID: h.getAppID(r)})
			return
		}
	}
	reply, notFound := appFailureReply(err, op+" failed")
	if notFound {
		h.respWriter.Error404(w, r, ErrAppNotFound{TenantID: h.getTenantID(r), AppID: h.getAppID(r)})
		return
	}
	h.writeAppReply(w, r, reply, err)
}

// isAppOrTenantMiss reports whether err carries an application or tenant
// miss in either form: the value (ErrAppNotFound) or a pointer to it
// (&ErrAppNotFound), wrapped or not. Both types have value receivers, so a
// pointer is an error too, and errors.As on the value type never matches it.
func isAppOrTenantMiss(err error) bool {
	var appMiss ErrAppNotFound
	var appMissPtr *ErrAppNotFound
	var tenantMiss ErrTenantNotFound
	var tenantMissPtr *ErrTenantNotFound
	return errors.As(err, &appMiss) || errors.As(err, &tenantMiss) ||
		(errors.As(err, &appMissPtr) && appMissPtr != nil) ||
		(errors.As(err, &tenantMissPtr) && tenantMissPtr != nil)
}

// isTenantMiss reports whether err carries a tenant miss, by value
// (ErrTenantNotFound) or by pointer, wrapped or not.
func isTenantMiss(err error) bool {
	var tenantMiss ErrTenantNotFound
	var tenantMissPtr *ErrTenantNotFound
	return errors.As(err, &tenantMiss) || (errors.As(err, &tenantMissPtr) && tenantMissPtr != nil)
}

// handleListAppsError writes a failed list of the tenant's applications
// through writeAppListFailure, the one function GetApp's failed list goes
// through, too (docs/plans/3336.md rows 3 to 6).
func (h *IAMHandlers) handleListAppsError(w http.ResponseWriter, r *http.Request, err error) {
	h.writeAppListFailure(w, r, err)
}

// writeAppListFailure writes a failed list of the tenant's applications
// (docs/plans/3336.md rows 3 to 6). An explicit NotFound is the unknown
// tenant (404, ErrTenantNotFound built from the request); the backend
// unavailable is the fixed 503 (row 4); any other explicit code keeps its
// status under the fixed list body (row 5); an uncoded failure, the store's
// missing index record among them, is the fixed 500 (row 6). A list takes
// no application, so an ErrAppNotFound is no 404 here.
func (h *IAMHandlers) writeAppListFailure(w http.ResponseWriter, r *http.Request, err error) {
	if !hasExplicitCode(err) && isTenantMiss(err) {
		h.respWriter.Error404(w, r, ErrTenantNotFound{TenantID: h.getTenantID(r)})
		return
	}
	reply, notFound := appFailureReply(err, appListFailedText)
	if notFound {
		h.respWriter.Error404(w, r, ErrTenantNotFound{TenantID: h.getTenantID(r)})
		return
	}
	h.writeAppReply(w, r, reply, err)
}

// writeAppReply logs cause, the backend's own error, and writes reply, the
// fixed body, by its code.
func (h *IAMHandlers) writeAppReply(w http.ResponseWriter, r *http.Request, reply appReply, cause error) {
	h.logger.Warn("iam application route failed", "code", reply.code.String(), "error", cause.Error(),
		"tenant_id", h.getTenantID(r), "app_id", h.getAppID(r))
	protorest.WriteError(w, r, h.respWriter, reply)
}

// hasExplicitCode reports whether err carries an explicit code: an SDK
// error, or else a gRPC status (docs/plans/3336.md rule 4).
func hasExplicitCode(err error) bool {
	var qb *sdkerrors.QBError
	if errors.As(err, &qb) {
		return true
	}
	_, ok := status.FromError(err)
	return ok
}

// appFailureReply reads the failure err by its code, never by its text
// (docs/plans/3336.md rule 4): an SDK error first, then a gRPC status, then,
// with no code, the types the embedded transport answers. notFound reports
// an explicit NotFound, whose body the caller builds from the request. The
// backend unavailable (gRPC Unavailable, SDK Unavailable, Sealed or
// NotInitialized, or ServiceNotConfiguredError) is the fixed 503 (row 4);
// any other code keeps its status under failText (grpcCodeOf); an uncoded
// error is failText's 500, or 501 for the transport's unknown method.
func appFailureReply(err error, failText string) (reply appReply, notFound bool) {
	var qb *sdkerrors.QBError
	if errors.As(err, &qb) {
		switch qb.Code {
		case sdkerrors.CodeNotFound:
			return appReply{}, true
		case sdkerrors.CodeUnavailable, sdkerrors.CodeSealed, sdkerrors.CodeNotInitialized:
			service, notConfigured := notConfiguredServiceIn(err)
			return appReply{code: codes.Unavailable, text: appBackendUnavailableText, service: service, notConfigured: notConfigured}, false
		default:
			return appReply{code: grpcCodeOf(qb.Code), text: failText}, false
		}
	}
	if st, ok := status.FromError(err); ok {
		switch st.Code() {
		case codes.NotFound:
			return appReply{}, true
		case codes.Unavailable:
			service, notConfigured := notConfiguredServiceIn(err)
			return appReply{code: codes.Unavailable, text: appBackendUnavailableText, service: service, notConfigured: notConfigured}, false
		default:
			return appReply{code: st.Code(), text: failText}, false
		}
	}
	var notConfigured *embedded.ServiceNotConfiguredError
	if errors.As(err, &notConfigured) {
		return appReply{code: codes.Unavailable, text: appBackendUnavailableText, service: notConfigured.Service, notConfigured: true}, false
	}
	// A bare store error of the embedded backend (#3435) is classified by
	// its database code through errclass, the classifier every transport
	// shares: ErrUnavailable is the fixed 503 of row 4, ErrTimeout a 504.
	// The store's missing record (ErrNotFound) is the adapter's to decide
	// (rows 6 and 8): it stays the uncoded 500 here, never a 404.
	if code, ok := storeCodeOf(err); ok {
		if code == codes.Unavailable {
			return appReply{code: codes.Unavailable, text: appBackendUnavailableText}, false
		}
		return appReply{code: code, text: failText}, false
	}
	var unknownMethod *embedded.UnknownMethodError
	if errors.As(err, &unknownMethod) {
		return appReply{code: codes.Unimplemented, text: failText}, false
	}
	return appReply{code: codes.Unknown, text: failText}, false
}

// notConfiguredServiceOf reports whether st carries the
// SERVICE_NOT_CONFIGURED ErrorInfo (found) and the service it names, which
// is "" when its metadata names none.
func notConfiguredServiceOf(st *status.Status) (service string, found bool) {
	for _, detail := range st.Details() {
		info, ok := detail.(*errdetails.ErrorInfo)
		if ok && info.GetReason() == response.ReasonServiceNotConfigured && info.GetDomain() == response.ErrorInfoDomain {
			return info.GetMetadata()["service"], true
		}
	}
	return "", false
}

// notConfiguredServiceIn answers the service err names as not configured: an
// embedded ServiceNotConfiguredError, or a gRPC status carrying the
// SERVICE_NOT_CONFIGURED ErrorInfo, anywhere in err's chain; found reports
// that err carries either, even when it names no service (#3416). An
// Unavailable, gRPC or SDK, holding either keeps the SERVICE_NOT_CONFIGURED
// discriminator on its 503.
func notConfiguredServiceIn(err error) (service string, found bool) {
	if err == nil {
		return "", false
	}
	var notConfigured *embedded.ServiceNotConfiguredError
	if errors.As(err, &notConfigured) && notConfigured != nil {
		return notConfigured.Service, true
	}
	if st, ok := status.FromError(err); ok {
		return notConfiguredServiceOf(st)
	}
	return "", false
}

// grpcCodeOf reads an SDK error code as the gRPC code it stands for
// (docs/plans/3336.md, SDK code table). Every SDK code is mapped, so none
// falls through to Unknown by omission.
func grpcCodeOf(code sdkerrors.ErrorCode) codes.Code {
	switch code {
	case sdkerrors.CodeInvalidInput:
		return codes.InvalidArgument
	case sdkerrors.CodeUnauthorized:
		return codes.Unauthenticated
	case sdkerrors.CodeForbidden:
		return codes.PermissionDenied
	case sdkerrors.CodeNotFound:
		return codes.NotFound
	case sdkerrors.CodeAlreadyExists:
		return codes.AlreadyExists
	case sdkerrors.CodeConflict:
		return codes.Aborted
	case sdkerrors.CodePreconditionFailed:
		return codes.FailedPrecondition
	case sdkerrors.CodeRateLimited, sdkerrors.CodeResourceExhausted:
		return codes.ResourceExhausted
	case sdkerrors.CodeUnimplemented:
		return codes.Unimplemented
	case sdkerrors.CodeUnavailable, sdkerrors.CodeSealed, sdkerrors.CodeNotInitialized,
		sdkerrors.CodeConnection, sdkerrors.CodeTransport:
		return codes.Unavailable
	case sdkerrors.CodeTimeout:
		return codes.DeadlineExceeded
	case sdkerrors.CodeCanceled:
		return codes.Canceled
	case sdkerrors.CodeInternal, sdkerrors.CodeConfiguration:
		return codes.Internal
	default:
		return codes.Unknown
	}
}

func (h *IAMHandlers) handleError(w http.ResponseWriter, r *http.Request, err error) {
	h.mapError(w, r, err, true)
}

// mapError writes err's status. notFoundByText reports whether a "not found"
// in the error text is read as 404; when false that text is a 500.
func (h *IAMHandlers) mapError(w http.ResponseWriter, r *http.Request, err error, notFoundByText bool) {
	// The embedded transport answers an operation it does not serve with
	// embedded.UnknownMethodError, which carries no gRPC status: normalise
	// it to Unimplemented so it is written as 501, never 500.
	// A backend the embedded transport has not configured (e.g. the PEP
	// on the default embedded deployment) answers the structured
	// SERVICE_NOT_CONFIGURED 503, never 500.
	// A list's missing index record is a server fault: 500 before any text
	// is read, so no word in it chooses another status (#3406).
	// An application lookup the backend did not confirm is a 500 by its
	// type, too, so it reads the same for a foreign and an absent ID.
	var listRecordMissing errAppListRecordMissing
	var lookupUnconfirmed errAppLookupUnconfirmed
	if errors.As(err, &listRecordMissing) || errors.As(err, &lookupUnconfirmed) {
		h.respWriter.Error500(w, r, err)
		return
	}
	// An explicit gRPC or SDK code decides the status before any type or
	// text is read, so an SDK Unavailable that wraps a gRPC Unimplemented
	// stays a 503, and an Unavailable or DeadlineExceeded whose message holds
	// "invalid", "required", "not found" or "permission denied" stays a 503
	// or a 504 (#3408). An explicit Unknown is a 500: its text is never read.
	// A bare embedded error carries no code, so the checks below decide it.
	if code, ok := explicitCodeOf(err); ok {
		h.writeExplicitCode(w, r, err, code)
		return
	}
	var notConfigured *embedded.ServiceNotConfiguredError
	if errors.As(err, &notConfigured) {
		protorest.WriteError(w, r, h.respWriter, &protorest.ErrServiceUnavailable{Service: notConfigured.Service})
		return
	}
	if isUnknownMethod(err) && status.Code(err) != codes.Unimplemented {
		err = status.Error(codes.Unimplemented, err.Error())
	}
	// The transport refusing the request type its own SDK hands it (the
	// pinned embedded PEP/Check: *iam.checkRequestInternal) cannot serve the
	// operation for any caller: 501, never the 400 its "invalid" text read as.
	var badType *embedded.InvalidRequestTypeError
	if errors.As(err, &badType) {
		err = status.Error(codes.Unimplemented, err.Error())
	}
	if st, ok := status.FromError(err); ok && st.Code() == codes.Unimplemented {
		// An operation the IAM service does not implement (e.g. policy
		// simulation over the embedded transport) is 501, never 500.
		protorest.WriteError(w, r, h.respWriter, err)
		return
	}
	if code, ok := storeCodeOf(err); ok {
		h.writeExplicitCode(w, r, status.Error(code, err.Error()), code)
		return
	}
	errStr := err.Error()
	switch {
	// A go-quicbaas ErrForbidden (a cross-tenant refusal from tenantctx,
	// "FORBIDDEN: <op>: ...") that carries no code is the caller's fault:
	// 403, never 500.
	case strings.HasPrefix(errStr, "FORBIDDEN:"):
		h.respWriter.Error403(w, r, err, nil)
	case strings.Contains(errStr, "not found"):
		if notFoundByText {
			h.respWriter.Error404(w, r, err)
		} else {
			h.respWriter.Error500(w, r, err)
		}
	case strings.Contains(errStr, "invalid"),
		strings.Contains(errStr, "required"),
		strings.Contains(errStr, "already exists"):
		h.respWriter.Error400(w, r, err)
	case strings.Contains(errStr, "permission denied"),
		strings.Contains(errStr, "unauthenticated"):
		h.respWriter.Error401(w, r, err)
	default:
		h.respWriter.Error500(w, r, err)
	}
}

// handleGRPCError maps gRPC status codes to HTTP error responses.
func (h *IAMHandlers) handleGRPCError(w http.ResponseWriter, r *http.Request, err error) {
	if code, ok := explicitCodeOf(err); ok {
		h.writeExplicitCode(w, r, err, code)
		return
	}
	if code, ok := storeCodeOf(err); ok {
		h.writeExplicitCode(w, r, status.Error(code, err.Error()), code)
		return
	}
	h.respWriter.Error500(w, r, err)
}

// storeCodeOf classifies a bare store error of the embedded backend, the
// SDK's *DatabaseError, by its database code through errclass, the
// classifier every transport shares (#3435): ErrUnavailable is Unavailable,
// ErrTimeout DeadlineExceeded, ErrInternal Internal (a 500 whose text is never
// read). ok is false for any other error and for the store's missing record
// (ErrNotFound), which the caller decides: on an application route it is
// the adapter's unconfirmed miss (docs/plans/3336.md rows 6 and 8), never a
// 404 by its code alone.
func storeCodeOf(err error) (code codes.Code, ok bool) {
	var dbErr *quicbaassdk.DatabaseError
	if !errors.As(err, &dbErr) || dbErr == nil || dbErr.Code == quicbaassdk.ErrNotFound {
		return codes.Unknown, false
	}
	code = errclass.Code(dbErr)
	return code, true
}

// explicitCodeOf returns the code err carries explicitly: an SDK error's
// code as its gRPC code, else a gRPC status code. ok is false for an error
// with neither.
func explicitCodeOf(err error) (code codes.Code, ok bool) {
	var qb *sdkerrors.QBError
	if errors.As(err, &qb) {
		return grpcCodeOf(qb.Code), true
	}
	if st, isStatus := status.FromError(err); isStatus {
		return st.Code(), true
	}
	return codes.Unknown, false
}

// writeExplicitCode writes err by code, the code it carries explicitly
// (explicitCodeOf); its text never chooses the status (#3408). NotFound is
// 404, InvalidArgument and OutOfRange 400, Unauthenticated 401; every other
// code is written by protorest.WriteError, as docs/iam/api.md section 9
// documents: PermissionDenied is 403, Unavailable 503 (with the
// SERVICE_NOT_CONFIGURED discriminator when err's chain holds it),
// DeadlineExceeded 504, ResourceExhausted 429, AlreadyExists,
// FailedPrecondition and Aborted 409, Unimplemented 501, and the rest
// (Unknown and Internal among them) 500.
func (h *IAMHandlers) writeExplicitCode(w http.ResponseWriter, r *http.Request, err error, code codes.Code) {
	switch code {
	case codes.NotFound:
		h.respWriter.Error404(w, r, err)
		return
	case codes.InvalidArgument, codes.OutOfRange:
		h.respWriter.Error400(w, r, err)
		return
	case codes.Unauthenticated:
		h.respWriter.Error401(w, r, err)
		return
	}
	// Only an Unavailable carries the discriminator, wherever err's chain
	// holds it: a gRPC status with no ErrorInfo of its own may be joined
	// with the embedded cause (#3573).
	var service string
	var notConfigured bool
	if code == codes.Unavailable {
		service, notConfigured = notConfiguredServiceIn(err)
	}
	var qb *sdkerrors.QBError
	if notConfigured || errors.As(err, &qb) {
		// An SDK error carries no gRPC status of its own: write the code
		// explicitCodeOf read with err's text and the discriminator found.
		err = appReply{code: code, text: err.Error(), service: service, notConfigured: notConfigured}
	}
	protorest.WriteError(w, r, h.respWriter, err)
}

// timeFromTimestamp converts a protobuf Timestamp to a *time.Time.
// Returns nil if ts is nil.
func timeFromTimestamp(ts *timestamppb.Timestamp) *time.Time {
	if ts == nil {
		return nil
	}
	t := ts.AsTime()
	return &t
}

// User Handlers

// CreateUser handles POST /api/v1/iam/tenants/{tenant}/users
func (h *IAMHandlers) CreateUser(w http.ResponseWriter, r *http.Request) {
	tenantID := h.getTenantID(r)
	if tenantID == "" {
		h.respWriter.Error400(w, r, ErrMissingTenantID{})
		return
	}

	var req CreateUserRequest
	if !h.decodeTenantBody(w, r, tenantID, &req) {
		return
	}

	if len(req.Groups) > 0 {
		h.handleError(w, r, groupsNotSupported("CreateUser"))
		return
	}

	ctx, cancel := h.createContext()
	defer cancel()

	// Username defaults to the email local-part when the WebUI form
	// only supplies an email. The IAM SDK rejects empty usernames.
	username := req.Username
	if username == "" {
		username = UsernameFromEmail(req.Email)
	}
	sdkReq := &iamsdk.CreateUserRequest{
		Username:    username,
		Email:       req.Email,
		DisplayName: req.Name,
		Roles:       req.Roles,
		Metadata:    req.Attributes,
	}

	user, err := h.iamClient.CreateUser(ctx, tenantID, sdkReq)
	if err != nil {
		h.handleError(w, r, err)
		return
	}

	h.respWriter.Success200(w, r, userToResponse(user))
}

// ListUsers handles GET /api/v1/iam/tenants/{tenant}/users
func (h *IAMHandlers) ListUsers(w http.ResponseWriter, r *http.Request) {
	tenantID := h.getTenantID(r)
	if tenantID == "" {
		h.respWriter.Error400(w, r, ErrMissingTenantID{})
		return
	}
	if !h.decodeListBodyTenant(w, r, tenantID) {
		return
	}

	if r.URL.Query().Get("group") != "" {
		h.handleError(w, r, groupsNotSupported("ListUsers"))
		return
	}

	limit, offset, err := h.getPaginationParams(r)
	if err != nil {
		h.respWriter.Error400(w, r, err)
		return
	}

	ctx, cancel := h.createContext()
	defer cancel()

	sdkReq := &iamsdk.ListUsersRequest{
		PageSize: int(limit),
		Filter:   r.URL.Query().Get("email"),
		RoleID:   r.URL.Query().Get("role"),
	}

	resp, err := h.iamClient.ListUsers(ctx, tenantID, sdkReq)
	if err != nil {
		h.handleError(w, r, err)
		return
	}

	users := make([]*platformv1.IAMUser, 0, len(resp.Users))
	for i := range resp.Users {
		users = append(users, UserToProto(&resp.Users[i]))
	}

	// The total is the count IAM reports; IAM is not sent the offset, so the
	// offset never enters it. Only an IAM that sends no count (the embedded
	// one) is answered with the users this page carries.
	total := int64(resp.Pagination.TotalCount)
	if total == 0 {
		total = int64(len(resp.Users))
	}
	protorest.WriteSuccess(w, r, h.respWriter, &platformv1.ListIAMUsersResponse{
		Users:      users,
		Pagination: ListPagination(limit, offset, total),
		Total:      total,
		Timestamp:  timestamppb.Now(),
	})
}

// GetUser handles GET /api/v1/iam/tenants/{tenant}/users/{id}
func (h *IAMHandlers) GetUser(w http.ResponseWriter, r *http.Request) {
	tenantID := h.getTenantID(r)
	userID := h.getUserID(r)

	if tenantID == "" {
		h.respWriter.Error400(w, r, ErrMissingTenantID{})
		return
	}
	if userID == "" {
		h.respWriter.Error400(w, r, ErrMissingUserID{})
		return
	}

	ctx, cancel := h.createContext()
	defer cancel()

	user, err := h.iamClient.GetUser(ctx, tenantID, userID)
	if err != nil {
		h.handleError(w, r, err)
		return
	}

	h.respWriter.Success200(w, r, userToResponse(user))
}

// UpdateUser handles PUT /api/v1/iam/tenants/{tenant}/users/{id}
func (h *IAMHandlers) UpdateUser(w http.ResponseWriter, r *http.Request) {
	tenantID := h.getTenantID(r)
	userID := h.getUserID(r)

	if tenantID == "" {
		h.respWriter.Error400(w, r, ErrMissingTenantID{})
		return
	}
	if userID == "" {
		h.respWriter.Error400(w, r, ErrMissingUserID{})
		return
	}

	var req UpdateUserRequest
	if !h.decodeTenantBody(w, r, tenantID, &req) {
		return
	}

	if len(req.Groups) > 0 {
		h.handleError(w, r, groupsNotSupported("UpdateUser"))
		return
	}

	ctx, cancel := h.createContext()
	defer cancel()

	// The SDK's update carries no roles; roles are replaced first, so an unknown
	// role refuses the whole update before anything is written.
	if err := h.iamClient.SetUserRoles(ctx, tenantID, userID, req.Roles); err != nil {
		h.handleError(w, r, err)
		return
	}

	sdkReq := &iamsdk.UpdateUserRequest{
		Email:       req.Email,
		DisplayName: req.Name,
		Metadata:    req.Attributes,
	}

	user, err := h.iamClient.UpdateUser(ctx, tenantID, userID, sdkReq)
	if err != nil {
		h.handleError(w, r, err)
		return
	}

	h.respWriter.Success200(w, r, userToResponse(user))
}

// DeleteUser handles DELETE /api/v1/iam/tenants/{tenant}/users/{id}
func (h *IAMHandlers) DeleteUser(w http.ResponseWriter, r *http.Request) {
	tenantID := h.getTenantID(r)
	userID := h.getUserID(r)

	if tenantID == "" {
		h.respWriter.Error400(w, r, ErrMissingTenantID{})
		return
	}
	if userID == "" {
		h.respWriter.Error400(w, r, ErrMissingUserID{})
		return
	}

	ctx, cancel := h.createContext()
	defer cancel()

	err := h.iamClient.DeleteUser(ctx, tenantID, userID)
	if err != nil {
		h.handleError(w, r, err)
		return
	}

	protorest.WriteSuccess(w, r, h.respWriter, &platformv1.DeleteIAMUserResponse{
		Status:    &platformv1.Status{Success: true, Message: "user deleted successfully"},
		Timestamp: timestamppb.Now(),
	})
}

// AssignUserRole handles POST /api/v1/iam/tenants/{tenant}/users/{id}/roles/{role}
func (h *IAMHandlers) AssignUserRole(w http.ResponseWriter, r *http.Request) {
	tenantID := h.getTenantID(r)
	userID := h.getUserID(r)
	roleName := h.getRoleName(r)

	if tenantID == "" {
		h.respWriter.Error400(w, r, ErrMissingTenantID{})
		return
	}
	if userID == "" {
		h.respWriter.Error400(w, r, ErrMissingUserID{})
		return
	}
	if roleName == "" {
		h.respWriter.Error400(w, r, ErrMissingRole{})
		return
	}

	ctx, cancel := h.createContext()
	defer cancel()

	err := h.iamClient.AssignRole(ctx, tenantID, userID, roleName)
	if err != nil {
		h.handleError(w, r, err)
		return
	}

	protorest.WriteSuccess(w, r, h.respWriter, &platformv1.AssignIAMRoleResponse{
		Status:    &platformv1.Status{Success: true, Message: "role assigned successfully"},
		Timestamp: timestamppb.Now(),
	})
}

// RevokeUserRole handles DELETE /api/v1/iam/tenants/{tenant}/users/{id}/roles/{role}
func (h *IAMHandlers) RevokeUserRole(w http.ResponseWriter, r *http.Request) {
	tenantID := h.getTenantID(r)
	userID := h.getUserID(r)
	roleName := h.getRoleName(r)

	if tenantID == "" {
		h.respWriter.Error400(w, r, ErrMissingTenantID{})
		return
	}
	if userID == "" {
		h.respWriter.Error400(w, r, ErrMissingUserID{})
		return
	}
	if roleName == "" {
		h.respWriter.Error400(w, r, ErrMissingRole{})
		return
	}

	ctx, cancel := h.createContext()
	defer cancel()

	err := h.iamClient.RevokeRole(ctx, tenantID, userID, roleName)
	if err != nil {
		h.handleGRPCError(w, r, err)
		return
	}

	protorest.WriteSuccess(w, r, h.respWriter, &platformv1.RevokeIAMRoleResponse{
		Status:    &platformv1.Status{Success: true, Message: "role revoked successfully"},
		Timestamp: timestamppb.Now(),
	})
}

func userToResponse(u *iamsdk.User) UserResponse {
	resp := UserResponse{
		ID:         u.ID,
		TenantID:   u.TenantID,
		Email:      u.Email,
		Name:       u.DisplayName,
		Roles:      u.Roles,
		Attributes: u.Metadata,
		// quicbaas v0.8.0 removed iam.User.MFAEnabled and models the account's
		// authentication policy as AuthMethods instead — the methods the account
		// is permitted to present ("webauthn", "piv"), empty meaning no
		// restriction. A non-empty list is therefore an account pinned to strong,
		// phishing-resistant authentication, which is the closest available
		// meaning for this long-standing wire field. The `mfa_verified` spelling
		// is legacy and inaccurate in both models: verification is a property of
		// a SESSION, not of a user record. It is kept because the field is
		// published on REST, QUIC, MCP and the web console types, and it is
		// informational — nothing gates on it.
		MFAVerified: len(u.AuthMethods) > 0,
	}
	if !u.CreatedAt.IsZero() {
		t := u.CreatedAt
		resp.CreatedAt = &t
	}
	if !u.UpdatedAt.IsZero() {
		t := u.UpdatedAt
		resp.UpdatedAt = &t
	}
	if u.LastLoginAt != nil && !u.LastLoginAt.IsZero() {
		resp.LastAuth = u.LastLoginAt
	}
	return resp
}

// Group Handlers

// CreateGroup handles POST /api/v1/iam/tenants/{tenant}/groups
func (h *IAMHandlers) CreateGroup(w http.ResponseWriter, r *http.Request) {
	tenantID := h.getTenantID(r)
	if tenantID == "" {
		h.respWriter.Error400(w, r, ErrMissingTenantID{})
		return
	}

	var req CreateGroupRequest
	if !h.decodeTenantBody(w, r, tenantID, &req) {
		return
	}

	ctx, cancel := h.createContext()
	defer cancel()

	sdkReq := &groupCreateSpec{
		ID:          req.ID,
		Name:        req.Name,
		Description: req.Description,
	}

	group, err := h.iamClient.CreateGroup(ctx, tenantID, sdkReq)
	if err != nil {
		h.handleError(w, r, err)
		return
	}

	h.respWriter.Success200(w, r, groupToResponse(group))
}

// ListGroups handles GET /api/v1/iam/tenants/{tenant}/groups
func (h *IAMHandlers) ListGroups(w http.ResponseWriter, r *http.Request) {
	tenantID := h.getTenantID(r)
	if tenantID == "" {
		h.respWriter.Error400(w, r, ErrMissingTenantID{})
		return
	}
	if !h.decodeListBodyTenant(w, r, tenantID) {
		return
	}

	limit, offset, err := h.getPaginationParams(r)
	if err != nil {
		h.respWriter.Error400(w, r, err)
		return
	}

	ctx, cancel := h.createContext()
	defer cancel()

	sdkReq := &listGroupsRequest{
		PageSize: int(limit),
	}

	resp, err := h.iamClient.ListGroups(ctx, tenantID, sdkReq)
	if err != nil {
		h.handleError(w, r, err)
		return
	}

	groups := make([]*platformv1.IAMGroup, 0, len(resp.Groups))
	for i := range resp.Groups {
		groups = append(groups, GroupToProto(&resp.Groups[i]))
	}

	total := int64(resp.Pagination.TotalCount)
	protorest.WriteSuccess(w, r, h.respWriter, &platformv1.ListIAMGroupsResponse{
		Groups:     groups,
		Pagination: ListPagination(limit, offset, total),
		Total:      total,
		Timestamp:  timestamppb.Now(),
	})
}

// Fixed members_unavailable reasons, one per class of member-lookup
// failure. The client sees only these; the backend's own error text, which
// can name internal services, hosts or records, is logged server-side.
const (
	membersLookupTimedOutReason     = "the member lookup timed out"
	membersLookupRefusedReason      = "the IAM backend refused the member lookup"
	membersLookupNotFoundReason     = "the IAM backend has no member list for the group"
	membersBackendUnavailableReason = "the IAM backend is unavailable"
	membersLookupFailedReason       = "the member lookup failed"
)

// membersUnavailableReason answers why a group's members could not be
// listed: a fixed reason per class of err (an unknown method, its SDK
// code, its gRPC code, or a context deadline or cancellation), never err's
// own text.
func membersUnavailableReason(err error) string {
	// An SDK error carries its category in its own code, which decides over
	// anything it wraps: a canceled SDK call that wraps a deadline is a
	// cancellation, an explicit CodeUnknown that wraps a NotFound status is
	// not proof the group has no member list, and a CodeUnavailable that
	// wraps an embedded unknown-method error is an unavailable backend.
	var sdkErr *sdkerrors.QBError
	if errors.As(err, &sdkErr) {
		return membersSDKReason(sdkErr.Code)
	}
	// The pinned embedded transport does not route IAM.Group/ListMembers:
	// its UnknownMethodError carries no gRPC status.
	if isUnknownMethod(err) {
		return MembersNotListedReason
	}
	switch {
	// Only a deadline's expiry is a timeout: a cancellation, which can come
	// while the deadline is still ahead, is the generic failure.
	case errors.Is(err, context.DeadlineExceeded):
		return membersLookupTimedOutReason
	case errors.Is(err, context.Canceled):
		return membersLookupFailedReason
	}
	switch status.Code(err) {
	case codes.DeadlineExceeded:
		return membersLookupTimedOutReason
	case codes.Unimplemented:
		return MembersNotListedReason
	case codes.NotFound:
		return membersLookupNotFoundReason
	case codes.PermissionDenied, codes.Unauthenticated:
		return membersLookupRefusedReason
	case codes.Unavailable:
		return membersBackendUnavailableReason
	default:
		return membersLookupFailedReason
	}
}

// membersSDKReason is the members_unavailable reason for an SDK error
// code. A cancellation, an explicit CodeUnknown and every code without a
// class of its own are the generic failure.
func membersSDKReason(code sdkerrors.ErrorCode) string {
	switch code {
	case sdkerrors.CodeUnimplemented:
		return MembersNotListedReason
	case sdkerrors.CodeTimeout:
		return membersLookupTimedOutReason
	case sdkerrors.CodeNotFound:
		return membersLookupNotFoundReason
	case sdkerrors.CodeForbidden, sdkerrors.CodeUnauthorized:
		return membersLookupRefusedReason
	// The codes errclass classes as Unavailable: a connection, transport
	// or sealed backend is unavailable, as the gRPC status it wraps says.
	case sdkerrors.CodeUnavailable, sdkerrors.CodeConnection,
		sdkerrors.CodeTransport, sdkerrors.CodeSealed:
		return membersBackendUnavailableReason
	default:
		return membersLookupFailedReason
	}
}

// GroupMemberLister lists a group's members: the IAM SDK's
// Group().ListMembers, or GroupMemberListingClient.ListGroupMembers.
type GroupMemberLister func(ctx context.Context, tenantID, groupID string) (*listMembersResponse, error)

// GroupMemberListingClient is the optional interface an IAMClient adapter
// implements when it can list a group's members. IAMClient does not require
// it, so an adapter written against the earlier interface still satisfies
// NewIAMRouter and NewWorkspaceRoleResolver; GetGroup then answers the group
// with MembersNotListedReason in members_unavailable.
type GroupMemberListingClient interface {
	ListGroupMembers(ctx context.Context, tenantID, groupID string) (*listMembersResponse, error)
}

// MembersNotListedReason is members_unavailable for an IAM adapter that
// does not implement GroupMemberListingClient.
const MembersNotListedReason = "the IAM backend does not list group members"

// groupMembers answers GetGroup's membership through the adapter's optional
// member listing, or MembersNotListedReason when it has none.
func (h *IAMHandlers) groupMembers(ctx context.Context, tenantID, groupID string) ([]string, string) {
	lister, ok := h.iamClient.(GroupMemberListingClient)
	if !ok {
		return nil, MembersNotListedReason
	}
	ids, unavailable, cause := GroupMemberIDs(ctx, lister.ListGroupMembers, tenantID, groupID)
	if cause != nil && h.logger != nil {
		h.logger.Warn("group members unavailable", "reason", unavailable, "error", cause.Error(), "tenant_id", tenantID, "group_id", groupID)
	}
	return ids, unavailable
}

// GroupMemberIDs answers the user IDs of a group's members, or, when they
// cannot be listed, why: a fixed reason for the client, and the lookup's
// error as cause for the caller to log (it never goes to the client).
// REST and gRPC GetGroup both answer membership through it, so the two
// transports agree on the same group.
func GroupMemberIDs(ctx context.Context, list GroupMemberLister, tenantID, groupID string) (ids []string, unavailable string, cause error) {
	members, err := list(ctx, tenantID, groupID)
	if err != nil {
		return nil, membersUnavailableReason(err), fmt.Errorf("list members of group %q in tenant %q: %w", groupID, tenantID, err)
	}
	if members == nil {
		return nil, "", nil
	}
	for _, m := range members.Members {
		ids = append(ids, m.UserID)
	}
	return ids, "", nil
}

// GetGroup handles GET /api/v1/iam/tenants/{tenant}/groups/{id}
func (h *IAMHandlers) GetGroup(w http.ResponseWriter, r *http.Request) {
	tenantID := h.getTenantID(r)
	groupID := h.getGroupID(r)

	if tenantID == "" {
		h.respWriter.Error400(w, r, ErrMissingTenantID{})
		return
	}
	if groupID == "" {
		h.respWriter.Error400(w, r, ErrMissingGroupID{})
		return
	}

	ctx, cancel := h.createContext()
	defer cancel()

	group, err := h.iamClient.GetGroup(ctx, tenantID, groupID)
	if err != nil {
		h.handleError(w, r, err)
		return
	}

	// The group record carries no members; the page's Remove rows come
	// from the member list. A group the backend can read stays readable
	// when its members cannot be listed (the embedded SDK does not serve
	// IAM.Group/ListMembers): the answer keeps the metadata and says why
	// in members_unavailable, so the detail page (and Delete) still render.
	resp := groupToResponse(group)
	resp.Members, resp.MembersUnavailable = h.groupMembers(ctx, tenantID, groupID)
	h.respWriter.Success200(w, r, resp)
}

// UpdateGroup handles PUT /api/v1/iam/tenants/{tenant}/groups/{id}
func (h *IAMHandlers) UpdateGroup(w http.ResponseWriter, r *http.Request) {
	tenantID := h.getTenantID(r)
	groupID := h.getGroupID(r)

	if tenantID == "" {
		h.respWriter.Error400(w, r, ErrMissingTenantID{})
		return
	}
	if groupID == "" {
		h.respWriter.Error400(w, r, ErrMissingGroupID{})
		return
	}

	var req UpdateGroupRequest
	if !h.decodeTenantBody(w, r, tenantID, &req) {
		return
	}

	ctx, cancel := h.createContext()
	defer cancel()

	sdkReq := &groupUpdateSpec{
		Name:        req.Name,
		Description: req.Description,
	}

	group, err := h.iamClient.UpdateGroup(ctx, tenantID, groupID, sdkReq)
	if err != nil {
		h.handleError(w, r, err)
		return
	}

	h.respWriter.Success200(w, r, groupToResponse(group))
}

// DeleteGroup handles DELETE /api/v1/iam/tenants/{tenant}/groups/{id}
func (h *IAMHandlers) DeleteGroup(w http.ResponseWriter, r *http.Request) {
	tenantID := h.getTenantID(r)
	groupID := h.getGroupID(r)

	if tenantID == "" {
		h.respWriter.Error400(w, r, ErrMissingTenantID{})
		return
	}
	if groupID == "" {
		h.respWriter.Error400(w, r, ErrMissingGroupID{})
		return
	}

	ctx, cancel := h.createContext()
	defer cancel()

	err := h.iamClient.DeleteGroup(ctx, tenantID, groupID)
	if err != nil {
		h.handleError(w, r, err)
		return
	}

	protorest.WriteSuccess(w, r, h.respWriter, &platformv1.DeleteIAMGroupResponse{
		Status:    &platformv1.Status{Success: true, Message: "group deleted successfully"},
		Timestamp: timestamppb.Now(),
	})
}

// AddGroupMember handles POST /api/v1/iam/tenants/{tenant}/groups/{id}/members/{user}
func (h *IAMHandlers) AddGroupMember(w http.ResponseWriter, r *http.Request) {
	tenantID := h.getTenantID(r)
	groupID := h.getGroupID(r)
	userID := h.getMemberID(r)

	if tenantID == "" {
		h.respWriter.Error400(w, r, ErrMissingTenantID{})
		return
	}
	if groupID == "" {
		h.respWriter.Error400(w, r, ErrMissingGroupID{})
		return
	}
	if userID == "" {
		h.respWriter.Error400(w, r, ErrMissingMember{})
		return
	}

	ctx, cancel := h.createContext()
	defer cancel()

	err := h.iamClient.AddGroupMember(ctx, tenantID, groupID, userID)
	if err != nil {
		h.handleError(w, r, err)
		return
	}

	protorest.WriteSuccess(w, r, h.respWriter, &platformv1.AddGroupMemberResponse{
		Status:    &platformv1.Status{Success: true, Message: "member added successfully"},
		Timestamp: timestamppb.Now(),
	})
}

// RemoveGroupMember handles DELETE /api/v1/iam/tenants/{tenant}/groups/{id}/members/{user}
func (h *IAMHandlers) RemoveGroupMember(w http.ResponseWriter, r *http.Request) {
	tenantID := h.getTenantID(r)
	groupID := h.getGroupID(r)
	userID := h.getMemberID(r)

	if tenantID == "" {
		h.respWriter.Error400(w, r, ErrMissingTenantID{})
		return
	}
	if groupID == "" {
		h.respWriter.Error400(w, r, ErrMissingGroupID{})
		return
	}
	if userID == "" {
		h.respWriter.Error400(w, r, ErrMissingMember{})
		return
	}

	ctx, cancel := h.createContext()
	defer cancel()

	err := h.iamClient.RemoveGroupMember(ctx, tenantID, groupID, userID)
	if err != nil {
		h.handleError(w, r, err)
		return
	}

	protorest.WriteSuccess(w, r, h.respWriter, &platformv1.RemoveGroupMemberResponse{
		Status:    &platformv1.Status{Success: true, Message: "member removed successfully"},
		Timestamp: timestamppb.Now(),
	})
}

func groupToResponse(g *iamGroup) GroupResponse {
	resp := GroupResponse{
		ID:          g.ID,
		TenantID:    g.TenantID,
		Name:        g.Name,
		Description: g.Description,
	}
	if !g.CreatedAt.IsZero() {
		t := g.CreatedAt
		resp.CreatedAt = &t
	}
	if !g.UpdatedAt.IsZero() {
		t := g.UpdatedAt
		resp.UpdatedAt = &t
	}
	return resp
}

// Role Handlers

// CreateRole handles POST /api/v1/iam/tenants/{tenant}/roles
func (h *IAMHandlers) CreateRole(w http.ResponseWriter, r *http.Request) {
	tenantID := h.getTenantID(r)
	if tenantID == "" {
		h.respWriter.Error400(w, r, ErrMissingTenantID{})
		return
	}

	var req CreateRoleRequest
	if !h.decodeTenantBody(w, r, tenantID, &req) {
		return
	}

	ctx, cancel := h.createContext()
	defer cancel()

	sdkReq := &iamsdk.CreateRoleRequest{
		ID:          req.ID,
		Name:        req.Name,
		Description: req.Description,
		Permissions: req.Permissions,
	}

	role, err := h.iamClient.CreateRole(ctx, tenantID, sdkReq)
	if err != nil {
		h.handleError(w, r, err)
		return
	}

	h.respWriter.Success200(w, r, roleToResponse(role))
}

// ListRoles handles GET /api/v1/iam/tenants/{tenant}/roles
func (h *IAMHandlers) ListRoles(w http.ResponseWriter, r *http.Request) {
	tenantID := h.getTenantID(r)
	if tenantID == "" {
		h.respWriter.Error400(w, r, ErrMissingTenantID{})
		return
	}
	if !h.decodeListBodyTenant(w, r, tenantID) {
		return
	}

	limit, offset, err := h.getPaginationParams(r)
	if err != nil {
		h.respWriter.Error400(w, r, err)
		return
	}

	ctx, cancel := h.createContext()
	defer cancel()

	sdkReq := &iamsdk.ListRolesRequest{
		PageSize: int(limit),
	}

	resp, err := h.iamClient.ListRoles(ctx, tenantID, sdkReq)
	if err != nil {
		h.handleError(w, r, err)
		return
	}

	roles := make([]*platformv1.IAMRole, 0, len(resp.Roles))
	for i := range resp.Roles {
		roles = append(roles, RoleToProto(&resp.Roles[i]))
	}

	total := int64(resp.Pagination.TotalCount)
	protorest.WriteSuccess(w, r, h.respWriter, &platformv1.ListIAMRolesResponse{
		Roles:      roles,
		Pagination: ListPagination(limit, offset, total),
		Total:      total,
		Timestamp:  timestamppb.Now(),
	})
}

// GetRole handles GET /api/v1/iam/tenants/{tenant}/roles/{id}
func (h *IAMHandlers) GetRole(w http.ResponseWriter, r *http.Request) {
	tenantID := h.getTenantID(r)
	roleID := h.getRoleID(r)

	if tenantID == "" {
		h.respWriter.Error400(w, r, ErrMissingTenantID{})
		return
	}
	if roleID == "" {
		h.respWriter.Error400(w, r, ErrMissingRoleID{})
		return
	}

	ctx, cancel := h.createContext()
	defer cancel()

	role, err := h.iamClient.GetRole(ctx, tenantID, roleID)
	if err != nil {
		h.handleError(w, r, err)
		return
	}

	h.respWriter.Success200(w, r, roleToResponse(role))
}

// UpdateRole handles PUT /api/v1/iam/tenants/{tenant}/roles/{id}
func (h *IAMHandlers) UpdateRole(w http.ResponseWriter, r *http.Request) {
	tenantID := h.getTenantID(r)
	roleID := h.getRoleID(r)

	if tenantID == "" {
		h.respWriter.Error400(w, r, ErrMissingTenantID{})
		return
	}
	if roleID == "" {
		h.respWriter.Error400(w, r, ErrMissingRoleID{})
		return
	}

	var req UpdateRoleRequest
	if !h.decodeTenantBody(w, r, tenantID, &req) {
		return
	}

	ctx, cancel := h.createContext()
	defer cancel()

	sdkReq := &iamsdk.UpdateRoleRequest{
		Name:        req.Name,
		Description: req.Description,
		Permissions: req.Permissions,
	}

	role, err := h.iamClient.UpdateRole(ctx, tenantID, roleID, sdkReq)
	if err != nil {
		h.handleError(w, r, err)
		return
	}

	h.respWriter.Success200(w, r, roleToResponse(role))
}

// DeleteRole handles DELETE /api/v1/iam/tenants/{tenant}/roles/{id}
func (h *IAMHandlers) DeleteRole(w http.ResponseWriter, r *http.Request) {
	tenantID := h.getTenantID(r)
	roleID := h.getRoleID(r)

	if tenantID == "" {
		h.respWriter.Error400(w, r, ErrMissingTenantID{})
		return
	}
	if roleID == "" {
		h.respWriter.Error400(w, r, ErrMissingRoleID{})
		return
	}

	ctx, cancel := h.createContext()
	defer cancel()

	err := h.iamClient.DeleteRole(ctx, tenantID, roleID)
	if err != nil {
		h.handleError(w, r, err)
		return
	}

	protorest.WriteSuccess(w, r, h.respWriter, &platformv1.DeleteIAMRoleResponse{
		Status:    &platformv1.Status{Success: true, Message: "role deleted successfully"},
		Timestamp: timestamppb.Now(),
	})
}

func roleToResponse(r *iamsdk.Role) RoleResponse {
	resp := RoleResponse{
		ID:          r.ID,
		TenantID:    r.TenantID,
		Name:        r.Name,
		Description: r.Description,
		Permissions: r.Permissions,
	}
	if !r.CreatedAt.IsZero() {
		t := r.CreatedAt
		resp.CreatedAt = &t
	}
	if !r.UpdatedAt.IsZero() {
		t := r.UpdatedAt
		resp.UpdatedAt = &t
	}
	return resp
}

// Tenant Handlers

// CreateTenant handles POST /api/v1/iam/tenants
func (h *IAMHandlers) CreateTenant(w http.ResponseWriter, r *http.Request) {
	var req CreateTenantRequest
	if err := h.decodeJSON(r, &req); err != nil {
		h.respWriter.Error400(w, r, ErrInvalidRequestBody{Reason: err.Error()})
		return
	}

	if req.ID == "" {
		h.respWriter.Error400(w, r, ErrMissingTenantID{})
		return
	}

	ctx, cancel := h.createContext()
	defer cancel()

	resp, err := h.iamClient.CreateTenant(ctx, &req)
	if err != nil {
		h.handleError(w, r, err)
		return
	}

	h.respWriter.Success200(w, r, resp)
}

// ListTenants handles GET /api/v1/iam/tenants
func (h *IAMHandlers) ListTenants(w http.ResponseWriter, r *http.Request) {
	limit, offset, err := h.getPaginationParams(r)
	if err != nil {
		h.respWriter.Error400(w, r, err)
		return
	}

	ctx, cancel := h.createContext()
	defer cancel()

	resp, err := h.iamClient.ListTenants(ctx, limit, offset)
	if err != nil {
		h.handleError(w, r, err)
		return
	}

	tenants := make([]*platformv1.IAMTenant, 0, len(resp.Tenants))
	for i := range resp.Tenants {
		tenants = append(tenants, tenantResponseToProto(&resp.Tenants[i]))
	}

	protorest.WriteSuccess(w, r, h.respWriter, &platformv1.ListIAMTenantsResponse{
		Tenants:    tenants,
		Pagination: ListPagination(limit, offset, resp.Total),
		Total:      resp.Total,
		Timestamp:  timestamppb.Now(),
	})
}

// GetTenant handles GET /api/v1/iam/tenants/{tenant}
func (h *IAMHandlers) GetTenant(w http.ResponseWriter, r *http.Request) {
	tenantID := h.getTenantID(r)
	if tenantID == "" {
		h.respWriter.Error400(w, r, ErrMissingTenantID{})
		return
	}

	ctx, cancel := h.createContext()
	defer cancel()

	resp, err := h.iamClient.GetTenant(ctx, tenantID)
	if err != nil {
		h.handleError(w, r, err)
		return
	}

	h.respWriter.Success200(w, r, resp)
}

// UpdateTenant handles PUT /api/v1/iam/tenants/{tenant}
func (h *IAMHandlers) UpdateTenant(w http.ResponseWriter, r *http.Request) {
	tenantID := h.getTenantID(r)
	if tenantID == "" {
		h.respWriter.Error400(w, r, ErrMissingTenantID{})
		return
	}

	var req UpdateTenantRequest
	if err := h.decodeJSON(r, &req); err != nil {
		h.respWriter.Error400(w, r, ErrInvalidRequestBody{Reason: err.Error()})
		return
	}

	ctx, cancel := h.createContext()
	defer cancel()

	resp, err := h.iamClient.UpdateTenant(ctx, tenantID, &req)
	if err != nil {
		h.handleError(w, r, err)
		return
	}

	h.respWriter.Success200(w, r, resp)
}

// DeleteTenant handles DELETE /api/v1/iam/tenants/{tenant}
func (h *IAMHandlers) DeleteTenant(w http.ResponseWriter, r *http.Request) {
	tenantID := h.getTenantID(r)
	if tenantID == "" {
		h.respWriter.Error400(w, r, ErrMissingTenantID{})
		return
	}

	ctx, cancel := h.createContext()
	defer cancel()

	err := h.iamClient.DeleteTenant(ctx, tenantID)
	if err != nil {
		h.handleError(w, r, err)
		return
	}

	protorest.WriteSuccess(w, r, h.respWriter, &platformv1.DeleteIAMTenantResponse{
		Status:    &platformv1.Status{Success: true, Message: "tenant deleted successfully"},
		Timestamp: timestamppb.Now(),
	})
}

// Policy Handlers

// CreatePolicy handles POST /api/v1/iam/tenants/{tenant}/policies
func (h *IAMHandlers) CreatePolicy(w http.ResponseWriter, r *http.Request) {
	tenantID := h.getTenantID(r)
	if tenantID == "" {
		h.respWriter.Error400(w, r, ErrMissingTenantID{})
		return
	}

	var req CreatePolicyRequest
	if !h.decodeTenantBody(w, r, tenantID, &req) {
		return
	}

	if req.Name == "" {
		h.respWriter.Error400(w, r, ErrInvalidRequestBody{Reason: "policy name is required"})
		return
	}
	if req.SpecYAML == "" {
		h.respWriter.Error400(w, r, ErrInvalidPolicySpec{Reason: "policy spec is required"})
		return
	}

	ctx, cancel := h.createContext()
	defer cancel()

	resp, err := h.iamClient.CreatePolicy(ctx, tenantID, &req)
	if err != nil {
		h.handleError(w, r, err)
		return
	}

	h.respWriter.Success200(w, r, resp)
}

// ListPolicies handles GET /api/v1/iam/tenants/{tenant}/policies
func (h *IAMHandlers) ListPolicies(w http.ResponseWriter, r *http.Request) {
	tenantID := h.getTenantID(r)
	if tenantID == "" {
		h.respWriter.Error400(w, r, ErrMissingTenantID{})
		return
	}
	if !h.decodeListBodyTenant(w, r, tenantID) {
		return
	}

	limit, offset, err := h.getPaginationParams(r)
	if err != nil {
		h.respWriter.Error400(w, r, err)
		return
	}

	ctx, cancel := h.createContext()
	defer cancel()

	resp, err := h.iamClient.ListPolicies(ctx, tenantID, limit, offset)
	if err != nil {
		h.handleError(w, r, err)
		return
	}

	policies := make([]*platformv1.IAMPolicy, 0, len(resp.Policies))
	for i := range resp.Policies {
		policies = append(policies, policyResponseToProto(&resp.Policies[i]))
	}

	protorest.WriteSuccess(w, r, h.respWriter, &platformv1.ListIAMPoliciesResponse{
		Policies:   policies,
		Pagination: ListPagination(limit, offset, resp.Total),
		Total:      resp.Total,
		Timestamp:  timestamppb.Now(),
	})
}

// GetPolicy handles GET /api/v1/iam/tenants/{tenant}/policies/{id}
func (h *IAMHandlers) GetPolicy(w http.ResponseWriter, r *http.Request) {
	tenantID := h.getTenantID(r)
	policyID := h.getPolicyID(r)

	if tenantID == "" {
		h.respWriter.Error400(w, r, ErrMissingTenantID{})
		return
	}
	if policyID == "" {
		h.respWriter.Error400(w, r, ErrMissingPolicyID{})
		return
	}

	ctx, cancel := h.createContext()
	defer cancel()

	resp, err := h.iamClient.GetPolicy(ctx, tenantID, policyID)
	if err != nil {
		h.handleError(w, r, err)
		return
	}

	h.respWriter.Success200(w, r, resp)
}

// UpdatePolicy handles PUT /api/v1/iam/tenants/{tenant}/policies/{id}
func (h *IAMHandlers) UpdatePolicy(w http.ResponseWriter, r *http.Request) {
	tenantID := h.getTenantID(r)
	policyID := h.getPolicyID(r)

	if tenantID == "" {
		h.respWriter.Error400(w, r, ErrMissingTenantID{})
		return
	}
	if policyID == "" {
		h.respWriter.Error400(w, r, ErrMissingPolicyID{})
		return
	}

	var req UpdatePolicyRequest
	if !h.decodeTenantBody(w, r, tenantID, &req) {
		return
	}

	ctx, cancel := h.createContext()
	defer cancel()

	resp, err := h.iamClient.UpdatePolicy(ctx, tenantID, policyID, &req)
	if err != nil {
		h.handleError(w, r, err)
		return
	}

	h.respWriter.Success200(w, r, resp)
}

// DeletePolicy handles DELETE /api/v1/iam/tenants/{tenant}/policies/{id}
func (h *IAMHandlers) DeletePolicy(w http.ResponseWriter, r *http.Request) {
	tenantID := h.getTenantID(r)
	policyID := h.getPolicyID(r)

	if tenantID == "" {
		h.respWriter.Error400(w, r, ErrMissingTenantID{})
		return
	}
	if policyID == "" {
		h.respWriter.Error400(w, r, ErrMissingPolicyID{})
		return
	}

	ctx, cancel := h.createContext()
	defer cancel()

	err := h.iamClient.DeletePolicy(ctx, tenantID, policyID)
	if err != nil {
		h.handleError(w, r, err)
		return
	}

	protorest.WriteSuccess(w, r, h.respWriter, &platformv1.DeleteIAMPolicyResponse{
		Status:    &platformv1.Status{Success: true, Message: "policy deleted successfully"},
		Timestamp: timestamppb.Now(),
	})
}

// ValidatePolicy handles POST /api/v1/iam/tenants/{tenant}/policies/validate
func (h *IAMHandlers) ValidatePolicy(w http.ResponseWriter, r *http.Request) {
	tenantID := h.getTenantID(r)
	if tenantID == "" {
		h.respWriter.Error400(w, r, ErrMissingTenantID{})
		return
	}

	var req ValidatePolicyRequest
	if !h.decodeTenantBody(w, r, tenantID, &req) {
		return
	}

	if req.SpecYAML == "" {
		h.respWriter.Error400(w, r, ErrInvalidPolicySpec{Reason: "policy spec is required"})
		return
	}

	ctx, cancel := h.createContext()
	defer cancel()

	resp, err := h.iamClient.ValidatePolicy(ctx, tenantID, req.SpecYAML)
	if err != nil {
		h.handleError(w, r, err)
		return
	}

	h.respWriter.Success200(w, r, resp)
}

// TestPolicy handles POST /api/v1/iam/tenants/{tenant}/policies/test
func (h *IAMHandlers) TestPolicy(w http.ResponseWriter, r *http.Request) {
	tenantID := h.getTenantID(r)
	if tenantID == "" {
		h.respWriter.Error400(w, r, ErrMissingTenantID{})
		return
	}

	var req TestPolicyRequest
	if !h.decodeTenantBody(w, r, tenantID, &req) {
		return
	}

	// policy_name is optional, as on main and in the SDKs: an unnamed
	// request goes to IAM like the gRPC TestPolicy, which has no name.
	if req.SubjectID == "" {
		h.respWriter.Error400(w, r, ErrInvalidRequestBody{Reason: "subject_id is required"})
		return
	}
	if req.Action == "" {
		h.respWriter.Error400(w, r, ErrInvalidRequestBody{Reason: "action is required"})
		return
	}
	if req.Resource == "" {
		h.respWriter.Error400(w, r, ErrInvalidRequestBody{Reason: "resource is required"})
		return
	}

	ctx, cancel := h.createContext()
	defer cancel()

	resp, err := h.iamClient.TestPolicy(ctx, tenantID, &req)
	var noDecision ErrPolicyTestNoDecision
	if errors.As(err, &noDecision) {
		// The reason can carry upstream evaluation text: log it, answer a
		// fixed message.
		if h.logger != nil {
			h.logger.Error(err, "tenant_id", tenantID, "policy_name", req.PolicyName)
		}
		h.respWriter.Error500(w, r, ErrPolicyTestFailed{})
		return
	}
	if err != nil {
		h.handleError(w, r, err)
		return
	}

	h.respWriter.Success200(w, r, resp)
}

// CheckPermission handles POST /api/v1/iam/permissions/check and its
// /tenants/{tenant}/ twin. It asks the policy enforcement point the gRPC
// CheckPermission RPC uses for the live decision on one subject, action and
// resource; the subject's tenant is always the request's resolved tenant.
func (h *IAMHandlers) CheckPermission(w http.ResponseWriter, r *http.Request) {
	if h.pepClient == nil {
		h.respWriter.Write(w, r, http.StatusServiceUnavailable,
			response.NewServiceUnavailableResponse(pepServiceName, ErrPEPClientMissing{}.Error()))
		return
	}

	tenantID := h.getTenantID(r)
	if tenantID == "" {
		h.respWriter.Error400(w, r, ErrMissingTenantID{})
		return
	}

	var req CheckPermissionRequest
	if !h.decodeTenantBody(w, r, tenantID, &req) {
		return
	}

	if req.SubjectID == "" {
		h.respWriter.Error400(w, r, ErrInvalidRequestBody{Reason: "subject_id is required"})
		return
	}
	if req.Action == "" {
		h.respWriter.Error400(w, r, ErrInvalidRequestBody{Reason: "action is required"})
		return
	}
	if req.Resource == "" {
		h.respWriter.Error400(w, r, ErrInvalidRequestBody{Reason: "resource is required"})
		return
	}

	ctx, cancel := h.createContext()
	defer cancel()
	// The PEP answers a check only for the tenant the caller acts for: the
	// SDK refuses a system-bound caller naming another tenant
	// (tenantctx.Target). tenantID is the caller's own tenant (RequireOwnTenant
	// on the route, or the verified session), so the check is bound to it.
	ctx = tenantctx.WithTenant(ctx, tenantID)

	resp, err := h.pepClient.Check(ctx, &iamsdk.CheckRequest{
		Subject: iamsdk.CheckSubject{
			ID:         req.SubjectID,
			TenantID:   tenantID,
			Roles:      req.Roles,
			Groups:     req.Groups,
			Attributes: toAnyMap(req.Attributes),
		},
		Action:   req.Action,
		Resource: req.Resource,
		Context:  toAnyMap(req.Context),
	})
	if err != nil {
		h.handleError(w, r, err)
		return
	}

	h.respWriter.Success200(w, r, &CheckPermissionResponse{
		Allowed:          resp.Allowed,
		MatchedPolicy:    resp.MatchedPolicy,
		MatchedRule:      resp.MatchedRule,
		EvaluationTimeNs: resp.EvaluationTimeNs,
	})
}

// VerifyToken verifies a token through the wired TokenVerifier. The claims
// of a valid token are answered only when the token belongs to the
// resolved tenant; another tenant's token answers valid=false with the
// reason "foreign_tenant" and no claims. Without a verifier it answers 503.
func (h *IAMHandlers) VerifyToken(w http.ResponseWriter, r *http.Request) {
	if h.tokenVerifier == nil {
		err := ErrTokenVerifierMissing{}
		h.respWriter.Write(w, r, http.StatusServiceUnavailable, restwire.WebServiceResponse{
			Code:  http.StatusServiceUnavailable,
			Error: err.Error(),
		})
		return
	}

	tenantID := h.getTenantID(r)
	if tenantID == "" {
		h.respWriter.Error400(w, r, ErrMissingTenantID{})
		return
	}

	var req VerifyTokenRequest
	if !h.decodeTenantBody(w, r, tenantID, &req) {
		return
	}
	if req.Token == "" {
		h.respWriter.Error400(w, r, ErrInvalidRequestBody{Reason: "token is required"})
		return
	}

	ctx, cancel := h.createContext()
	defer cancel()

	v, err := h.tokenVerifier.Verify(ctx, req.Token)
	if err != nil {
		h.handleError(w, r, err)
		return
	}
	if v == nil {
		h.handleError(w, r, ErrTokenVerifierMissing{})
		return
	}

	resp := &VerifyTokenResponse{Valid: v.Valid, Reason: v.Reason}
	if v.Valid {
		if v.TenantID != tenantID {
			resp = &VerifyTokenResponse{Valid: false, Reason: "foreign_tenant"}
		} else {
			resp.Subject = v.Subject
			resp.TenantID = v.TenantID
			resp.Scopes = v.Scopes
			resp.Roles = v.Roles
			if !v.ExpiresAt.IsZero() {
				resp.ExpiresAt = v.ExpiresAt.Unix()
			}
		}
	}
	h.respWriter.Success200(w, r, resp)
}

// toAnyMap widens a string map to the map[string]interface{} the PEP's
// subject attributes and request context take; an empty map stays nil.
func toAnyMap(in map[string]string) map[string]interface{} {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]interface{}, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// App Handlers

// RegisterApp handles POST /api/v1/iam/tenants/{tenant}/apps
func (h *IAMHandlers) RegisterApp(w http.ResponseWriter, r *http.Request) {
	tenantID := h.getTenantID(r)
	if tenantID == "" {
		h.respWriter.Error400(w, r, ErrMissingTenantID{})
		return
	}

	var req RegisterAppRequest
	if !h.decodeTenantBody(w, r, tenantID, &req) {
		return
	}

	if req.Name == "" {
		h.respWriter.Error400(w, r, ErrInvalidRequestBody{Reason: "app name is required"})
		return
	}

	ctx, cancel := h.createContext()
	defer cancel()

	req.Resolve()
	sdkReq := &iamsdk.RegisterAppRequest{
		Name:           req.Name,
		RedirectURIs:   req.RedirectURIs,
		GrantTypes:     parseGrantTypes(req.GrantTypes),
		ResponseTypes:  req.ResponseTypes,
		ResourcePrefix: req.ResourcePrefix,
	}

	app, err := h.iamClient.RegisterApp(ctx, tenantID, sdkReq)
	if err != nil {
		h.handleError(w, r, err)
		return
	}

	h.respWriter.Success200(w, r, appToResponse(app))
}

// ListApps handles GET /api/v1/iam/tenants/{tenant}/apps
func (h *IAMHandlers) ListApps(w http.ResponseWriter, r *http.Request) {
	tenantID := h.getTenantID(r)
	if tenantID == "" {
		h.respWriter.Error400(w, r, ErrMissingTenantID{})
		return
	}
	if !h.decodeListBodyTenant(w, r, tenantID) {
		return
	}

	limit, offset, err := h.getPaginationParams(r)
	if err != nil {
		h.respWriter.Error400(w, r, err)
		return
	}

	ctx, cancel := h.createContext()
	defer cancel()

	resp, err := h.iamClient.ListApps(ctx, tenantID, limit, offset)
	if err != nil {
		// A list misses only on its tenant, by type or by an explicit
		// NotFound code: no error text makes a backend failure a 404, and
		// an application miss is no miss of a list, which takes none.
		h.handleListAppsError(w, r, err)
		return
	}

	apps := make([]*platformv1.IAMApp, 0, len(resp.Apps))
	for i := range resp.Apps {
		// A list is a read: the client secret is answered only at register
		// and rotate, never here, whatever the backend handed back.
		app := resp.Apps[i]
		app.ClientSecret = ""
		apps = append(apps, appResponseToProto(&app))
	}

	protorest.WriteSuccess(w, r, h.respWriter, &platformv1.ListIAMAppsResponse{
		Apps:       apps,
		Pagination: ListPagination(limit, offset, resp.Total),
		Total:      resp.Total,
		Timestamp:  timestamppb.Now(),
	})
}

// GetApp handles GET /api/v1/iam/tenants/{tenant}/apps/{id}
func (h *IAMHandlers) GetApp(w http.ResponseWriter, r *http.Request) {
	tenantID := h.getTenantID(r)
	appID := h.getAppID(r)

	if tenantID == "" {
		h.respWriter.Error400(w, r, ErrMissingTenantID{})
		return
	}
	if appID == "" {
		h.respWriter.Error400(w, r, ErrMissingAppID{})
		return
	}

	ctx, cancel := h.createContext()
	defer cancel()

	app, err := h.iamClient.GetApp(ctx, tenantID, appID)
	if err != nil {
		h.handleAppError(w, r, appOpGet, err)
		return
	}

	h.respWriter.Success200(w, r, appToSecretlessResponse(app))
}

// UpdateApp handles PUT /api/v1/iam/tenants/{tenant}/apps/{id}
func (h *IAMHandlers) UpdateApp(w http.ResponseWriter, r *http.Request) {
	tenantID := h.getTenantID(r)
	appID := h.getAppID(r)

	if tenantID == "" {
		h.respWriter.Error400(w, r, ErrMissingTenantID{})
		return
	}
	if appID == "" {
		h.respWriter.Error400(w, r, ErrMissingAppID{})
		return
	}

	var req UpdateAppRequest
	if !h.decodeTenantBody(w, r, tenantID, &req) {
		return
	}

	ctx, cancel := h.createContext()
	defer cancel()

	sdkReq := &iamsdk.UpdateAppRequest{
		Name:           req.Name,
		RedirectURIs:   req.RedirectURIs,
		GrantTypes:     parseGrantTypes(req.GrantTypes),
		ResponseTypes:  req.ResponseTypes,
		ResourcePrefix: req.ResourcePrefix,
	}

	app, err := h.iamClient.UpdateApp(ctx, tenantID, appID, sdkReq)
	if err != nil {
		h.handleAppError(w, r, appOpUpdate, err)
		return
	}

	h.respWriter.Success200(w, r, appToSecretlessResponse(app))
}

// DeleteApp handles DELETE /api/v1/iam/tenants/{tenant}/apps/{id}
func (h *IAMHandlers) DeleteApp(w http.ResponseWriter, r *http.Request) {
	tenantID := h.getTenantID(r)
	appID := h.getAppID(r)

	if tenantID == "" {
		h.respWriter.Error400(w, r, ErrMissingTenantID{})
		return
	}
	if appID == "" {
		h.respWriter.Error400(w, r, ErrMissingAppID{})
		return
	}

	ctx, cancel := h.createContext()
	defer cancel()

	err := h.iamClient.DeleteApp(ctx, tenantID, appID)
	if err != nil {
		h.handleAppError(w, r, appOpDelete, err)
		return
	}

	protorest.WriteSuccess(w, r, h.respWriter, &platformv1.DeleteIAMAppResponse{
		Status:    &platformv1.Status{Success: true, Message: "app deleted successfully"},
		Timestamp: timestamppb.Now(),
	})
}

// RotateAppSecret handles POST /api/v1/iam/tenants/{tenant}/apps/{id}/rotate
func (h *IAMHandlers) RotateAppSecret(w http.ResponseWriter, r *http.Request) {
	tenantID := h.getTenantID(r)
	appID := h.getAppID(r)

	if tenantID == "" {
		h.respWriter.Error400(w, r, ErrMissingTenantID{})
		return
	}
	if appID == "" {
		h.respWriter.Error400(w, r, ErrMissingAppID{})
		return
	}

	ctx, cancel := h.createContext()
	defer cancel()

	resp, err := h.iamClient.RotateAppSecret(ctx, tenantID, appID)
	if err != nil {
		h.handleAppError(w, r, appOpRotate, err)
		return
	}

	h.respWriter.Success200(w, r, resp)
}

// appToSecretlessResponse converts an application for every reply but the
// registration: the client secret is answered once, at register, so a read
// or an update never carries it, whatever the backend returns (#3404).
func appToSecretlessResponse(a *iamsdk.Application) AppResponse {
	resp := appToResponse(a)
	resp.ClientSecret = ""
	return resp
}

func appToResponse(a *iamsdk.Application) AppResponse {
	resp := AppResponse{
		ClientID:     a.ClientID,
		ClientSecret: a.ClientSecret,
		TenantID:     a.TenantID,
		Name:         a.Name,
		RedirectURIs: a.RedirectURIs,
		GrantTypes:   grantTypesToStrings(a.GrantTypes),

		ResponseTypes:  a.ResponseTypes,
		ResourcePrefix: a.ResourcePrefix,
	}
	if !a.CreatedAt.IsZero() {
		t := a.CreatedAt
		resp.CreatedAt = &t
	}
	if !a.UpdatedAt.IsZero() {
		t := a.UpdatedAt
		resp.UpdatedAt = &t
	}
	return resp
}

// parseGrantTypes converts string grant types to SDK GrantType values.
func parseGrantTypes(types []string) []iamsdk.GrantType {
	if len(types) == 0 {
		return nil
	}
	result := make([]iamsdk.GrantType, 0, len(types))
	for _, t := range types {
		result = append(result, iamsdk.ParseGrantType(t))
	}
	return result
}

// grantTypesToStrings converts SDK GrantType values to string representations.
func grantTypesToStrings(types []iamsdk.GrantType) []string {
	if len(types) == 0 {
		return nil
	}
	result := make([]string, 0, len(types))
	for _, t := range types {
		result = append(result, t.String())
	}
	return result
}
