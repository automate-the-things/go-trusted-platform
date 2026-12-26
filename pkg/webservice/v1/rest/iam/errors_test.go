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
	"net/http"
	"net/http/httptest"
	"testing"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/transport/embedded"
	"github.com/jeremyhahn/go-trusted-platform/internal/iamtransport"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/restwire"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestErrMissingTenantID_Error(t *testing.T) {
	t.Parallel()
	err := ErrMissingTenantID{}
	assert.Equal(t, "tenant ID is required", err.Error())
}

func TestErrMissingTenantID_ImplementsErrorInterface(t *testing.T) {
	t.Parallel()
	var err error = ErrMissingTenantID{}
	assert.NotNil(t, err)
	assert.Equal(t, "tenant ID is required", err.Error())
}

func TestErrMissingUserID_Error(t *testing.T) {
	t.Parallel()
	err := ErrMissingUserID{}
	assert.Equal(t, "user ID is required", err.Error())
}

func TestErrMissingUserID_ImplementsErrorInterface(t *testing.T) {
	t.Parallel()
	var err error = ErrMissingUserID{}
	assert.NotNil(t, err)
	assert.Equal(t, "user ID is required", err.Error())
}

func TestErrMissingGroupID_Error(t *testing.T) {
	t.Parallel()
	err := ErrMissingGroupID{}
	assert.Equal(t, "group ID is required", err.Error())
}

func TestErrMissingGroupID_ImplementsErrorInterface(t *testing.T) {
	t.Parallel()
	var err error = ErrMissingGroupID{}
	assert.NotNil(t, err)
	assert.Equal(t, "group ID is required", err.Error())
}

func TestErrMissingRoleID_Error(t *testing.T) {
	t.Parallel()
	err := ErrMissingRoleID{}
	assert.Equal(t, "role ID is required", err.Error())
}

func TestErrMissingRoleID_ImplementsErrorInterface(t *testing.T) {
	t.Parallel()
	var err error = ErrMissingRoleID{}
	assert.NotNil(t, err)
	assert.Equal(t, "role ID is required", err.Error())
}

func TestErrMissingPolicyID_Error(t *testing.T) {
	t.Parallel()
	err := ErrMissingPolicyID{}
	assert.Equal(t, "policy ID is required", err.Error())
}

func TestErrMissingPolicyID_ImplementsErrorInterface(t *testing.T) {
	t.Parallel()
	var err error = ErrMissingPolicyID{}
	assert.NotNil(t, err)
	assert.Equal(t, "policy ID is required", err.Error())
}

func TestErrMissingAppID_Error(t *testing.T) {
	t.Parallel()
	err := ErrMissingAppID{}
	assert.Equal(t, "app ID is required", err.Error())
}

func TestErrMissingAppID_ImplementsErrorInterface(t *testing.T) {
	t.Parallel()
	var err error = ErrMissingAppID{}
	assert.NotNil(t, err)
	assert.Equal(t, "app ID is required", err.Error())
}

func TestErrInvalidRequestBody_Error(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		reason   string
		expected string
	}{
		{
			name:     "with simple reason",
			reason:   "missing email field",
			expected: "invalid request body: missing email field",
		},
		{
			name:     "with empty reason",
			reason:   "",
			expected: "invalid request body: ",
		},
		{
			name:     "with JSON parse error",
			reason:   "unexpected end of JSON input",
			expected: "invalid request body: unexpected end of JSON input",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ErrInvalidRequestBody{Reason: tt.reason}
			assert.Equal(t, tt.expected, err.Error())
		})
	}
}

func TestErrInvalidRequestBody_ImplementsErrorInterface(t *testing.T) {
	t.Parallel()
	var err error = ErrInvalidRequestBody{Reason: "test reason"}
	assert.NotNil(t, err)
	assert.Contains(t, err.Error(), "invalid request body")
}

func TestErrInvalidPaginationParams_Error(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		reason   string
		expected string
	}{
		{
			name:     "negative limit",
			reason:   "limit must be positive",
			expected: "invalid pagination parameters: limit must be positive",
		},
		{
			name:     "offset too large",
			reason:   "offset exceeds maximum",
			expected: "invalid pagination parameters: offset exceeds maximum",
		},
		{
			name:     "empty reason",
			reason:   "",
			expected: "invalid pagination parameters: ",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ErrInvalidPaginationParams{Reason: tt.reason}
			assert.Equal(t, tt.expected, err.Error())
		})
	}
}

func TestErrInvalidPaginationParams_ImplementsErrorInterface(t *testing.T) {
	t.Parallel()
	var err error = ErrInvalidPaginationParams{Reason: "test"}
	assert.NotNil(t, err)
	assert.Contains(t, err.Error(), "invalid pagination parameters")
}

func TestErrUserNotFound_Error(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		tenantID string
		userID   string
		expected string
	}{
		{
			name:     "with both IDs",
			tenantID: "tenant-123",
			userID:   "user-456",
			expected: "user not found: tenant=tenant-123, user=user-456",
		},
		{
			name:     "with empty tenant ID",
			tenantID: "",
			userID:   "user-456",
			expected: "user not found: tenant=, user=user-456",
		},
		{
			name:     "with empty user ID",
			tenantID: "tenant-123",
			userID:   "",
			expected: "user not found: tenant=tenant-123, user=",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ErrUserNotFound{TenantID: tt.tenantID, UserID: tt.userID}
			assert.Equal(t, tt.expected, err.Error())
		})
	}
}

func TestErrUserNotFound_ImplementsErrorInterface(t *testing.T) {
	t.Parallel()
	var err error = ErrUserNotFound{TenantID: "t1", UserID: "u1"}
	assert.NotNil(t, err)
	assert.Contains(t, err.Error(), "user not found")
}

func TestErrGroupNotFound_Error(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		tenantID string
		groupID  string
		expected string
	}{
		{
			name:     "with both IDs",
			tenantID: "tenant-123",
			groupID:  "group-456",
			expected: "group not found: tenant=tenant-123, group=group-456",
		},
		{
			name:     "with empty tenant ID",
			tenantID: "",
			groupID:  "group-456",
			expected: "group not found: tenant=, group=group-456",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ErrGroupNotFound{TenantID: tt.tenantID, GroupID: tt.groupID}
			assert.Equal(t, tt.expected, err.Error())
		})
	}
}

func TestErrGroupNotFound_ImplementsErrorInterface(t *testing.T) {
	t.Parallel()
	var err error = ErrGroupNotFound{TenantID: "t1", GroupID: "g1"}
	assert.NotNil(t, err)
	assert.Contains(t, err.Error(), "group not found")
}

func TestErrRoleNotFound_Error(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		tenantID string
		roleID   string
		expected string
	}{
		{
			name:     "with both IDs",
			tenantID: "tenant-123",
			roleID:   "admin",
			expected: "role not found: tenant=tenant-123, role=admin",
		},
		{
			name:     "with empty role ID",
			tenantID: "tenant-123",
			roleID:   "",
			expected: "role not found: tenant=tenant-123, role=",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ErrRoleNotFound{TenantID: tt.tenantID, RoleID: tt.roleID}
			assert.Equal(t, tt.expected, err.Error())
		})
	}
}

func TestErrRoleNotFound_ImplementsErrorInterface(t *testing.T) {
	t.Parallel()
	var err error = ErrRoleNotFound{TenantID: "t1", RoleID: "r1"}
	assert.NotNil(t, err)
	assert.Contains(t, err.Error(), "role not found")
}

func TestErrTenantNotFound_Error(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		tenantID string
		expected string
	}{
		{
			name:     "with tenant ID",
			tenantID: "tenant-123",
			expected: "tenant not found: tenant-123",
		},
		{
			name:     "with empty tenant ID",
			tenantID: "",
			expected: "tenant not found: ",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ErrTenantNotFound{TenantID: tt.tenantID}
			assert.Equal(t, tt.expected, err.Error())
		})
	}
}

func TestErrTenantNotFound_ImplementsErrorInterface(t *testing.T) {
	t.Parallel()
	var err error = ErrTenantNotFound{TenantID: "t1"}
	assert.NotNil(t, err)
	assert.Contains(t, err.Error(), "tenant not found")
}

func TestErrPolicyNotFound_Error(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		tenantID string
		policyID string
		expected string
	}{
		{
			name:     "with both IDs",
			tenantID: "tenant-123",
			policyID: "admin-policy",
			expected: "policy not found: tenant=tenant-123, policy=admin-policy",
		},
		{
			name:     "with empty policy ID",
			tenantID: "tenant-123",
			policyID: "",
			expected: "policy not found: tenant=tenant-123, policy=",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ErrPolicyNotFound{TenantID: tt.tenantID, PolicyID: tt.policyID}
			assert.Equal(t, tt.expected, err.Error())
		})
	}
}

func TestErrPolicyNotFound_ImplementsErrorInterface(t *testing.T) {
	t.Parallel()
	var err error = ErrPolicyNotFound{TenantID: "t1", PolicyID: "p1"}
	assert.NotNil(t, err)
	assert.Contains(t, err.Error(), "policy not found")
}

func TestErrAppNotFound_Error(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		tenantID string
		appID    string
		expected string
	}{
		{
			name:     "with both IDs",
			tenantID: "tenant-123",
			appID:    "client-abc",
			expected: "application not found: tenant=tenant-123, app=client-abc",
		},
		{
			name:     "with empty app ID",
			tenantID: "tenant-123",
			appID:    "",
			expected: "application not found: tenant=tenant-123, app=",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ErrAppNotFound{TenantID: tt.tenantID, AppID: tt.appID}
			assert.Equal(t, tt.expected, err.Error())
		})
	}
}

func TestErrAppNotFound_ImplementsErrorInterface(t *testing.T) {
	t.Parallel()
	var err error = ErrAppNotFound{TenantID: "t1", AppID: "a1"}
	assert.NotNil(t, err)
	assert.Contains(t, err.Error(), "application not found")
}

func TestErrInvalidPolicySpec_Error(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		reason   string
		expected string
	}{
		{
			name:     "with syntax error",
			reason:   "invalid YAML syntax at line 5",
			expected: "invalid policy spec: invalid YAML syntax at line 5",
		},
		{
			name:     "with missing field",
			reason:   "missing required field 'rules'",
			expected: "invalid policy spec: missing required field 'rules'",
		},
		{
			name:     "with empty reason",
			reason:   "",
			expected: "invalid policy spec: ",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ErrInvalidPolicySpec{Reason: tt.reason}
			assert.Equal(t, tt.expected, err.Error())
		})
	}
}

func TestErrInvalidPolicySpec_ImplementsErrorInterface(t *testing.T) {
	t.Parallel()
	var err error = ErrInvalidPolicySpec{Reason: "test"}
	assert.NotNil(t, err)
	assert.Contains(t, err.Error(), "invalid policy spec")
}

func TestErrMissingRole_Error(t *testing.T) {
	t.Parallel()
	err := ErrMissingRole{}
	assert.Equal(t, "role is required", err.Error())
}

func TestErrMissingRole_ImplementsErrorInterface(t *testing.T) {
	t.Parallel()
	var err error = ErrMissingRole{}
	assert.NotNil(t, err)
	assert.Equal(t, "role is required", err.Error())
}

func TestErrMissingMember_Error(t *testing.T) {
	t.Parallel()
	err := ErrMissingMember{}
	assert.Equal(t, "member ID is required", err.Error())
}

func TestErrMissingMember_ImplementsErrorInterface(t *testing.T) {
	t.Parallel()
	var err error = ErrMissingMember{}
	assert.NotNil(t, err)
	assert.Equal(t, "member ID is required", err.Error())
}

func TestErrConflictingQueryTenant_Error(t *testing.T) {
	t.Parallel()
	err := ErrConflictingQueryTenant{Path: "tenant-a", Query: "tenant-b"}
	assert.Equal(t, `rest/iam: tenant_id query "tenant-b" conflicts with path tenant "tenant-a"`, err.Error())
}

func TestErrConflictingQueryTenant_ImplementsErrorInterface(t *testing.T) {
	t.Parallel()
	var err error = ErrConflictingQueryTenant{Path: "tenant-a", Query: "tenant-b"}
	var conflict ErrConflictingQueryTenant
	assert.ErrorAs(t, err, &conflict)
	assert.Equal(t, "tenant-b", conflict.Query)
}

func TestAllErrorTypesAreDistinct(t *testing.T) {
	t.Parallel()
	errors := []error{
		ErrMissingTenantID{},
		ErrMissingUserID{},
		ErrMissingGroupID{},
		ErrMissingRoleID{},
		ErrMissingPolicyID{},
		ErrMissingAppID{},
		ErrInvalidRequestBody{Reason: "test"},
		ErrInvalidPaginationParams{Reason: "test"},
		ErrUserNotFound{TenantID: "t", UserID: "u"},
		ErrGroupNotFound{TenantID: "t", GroupID: "g"},
		ErrRoleNotFound{TenantID: "t", RoleID: "r"},
		ErrTenantNotFound{TenantID: "t"},
		ErrPolicyNotFound{TenantID: "t", PolicyID: "p"},
		ErrAppNotFound{TenantID: "t", AppID: "a"},
		ErrInvalidPolicySpec{Reason: "test"},
		ErrMissingRole{},
		ErrMissingMember{},
	}

	errorMessages := make(map[string]bool)
	for _, err := range errors {
		msg := err.Error()
		if errorMessages[msg] {
			t.Errorf("Duplicate error message found: %s", msg)
		}
		errorMessages[msg] = true
	}
}

// lookupApps answers Get with app or err and List with listErr, or with
// listed under TotalCount total: a total above len(listed) is an incomplete
// list.
type lookupApps struct {
	iamsdk.AppClient
	app     *iamsdk.Application
	err     error
	listed  []iamsdk.Application
	total   int
	listErr error
}

func (l lookupApps) Get(context.Context, string, string) (*iamsdk.Application, error) {
	return l.app, l.err
}

func (l lookupApps) List(context.Context, string) (*iamsdk.ListAppsResponse, error) {
	if l.listErr != nil {
		return nil, l.listErr
	}
	return &iamsdk.ListAppsResponse{Applications: l.listed, TotalCount: l.total}, nil
}

// lookupAppsClient is the cov964 upstream client with lookupApps as its app
// client.
type lookupAppsClient struct {
	*cov964Client
	apps lookupApps
}

func (c *lookupAppsClient) App() iamsdk.AppClient { return c.apps }

// TestGetApp_ForeignAndAbsentAnswerAlike proves an absent client ID (the
// store's miss or an explicit NotFound) and another tenant's client ID
// answer the same status and body by one rule, the tenant's list: a fixed
// body naming neither tenant nor ID while the list fails or is short of its
// total (503), and the same 404 once it succeeds complete without the ID
// (#3404).
func TestGetApp_ForeignAndAbsentAnswerAlike(t *testing.T) {
	t.Parallel()
	other := []iamsdk.Application{{ClientID: "c2", TenantID: "tenant-a"}}
	// A failed list keeps its Unavailable code (503, docs/iam/api.md
	// section 9) under a fixed body (docs/plans/3336.md row 4). A list that
	// does not hold the ID decides with no Get (rules 1 and 2): a short one
	// is row 7's fixed 503, a complete one the same 404 for every ID.
	lists := map[string]struct {
		apps    lookupApps
		status  int
		wantErr error
		body    string
	}{
		"list fails":         {lookupApps{listErr: status.Error(codes.Unavailable, "tenant-a shard down")}, http.StatusServiceUnavailable, nil, appBackendUnavailableText},
		"sdk list fails":     {lookupApps{listErr: sdkerrors.NewUnavailable("iam.app.list", "tenant-a shard down")}, http.StatusServiceUnavailable, nil, appBackendUnavailableText},
		"list short":         {lookupApps{listed: other, total: 5}, http.StatusServiceUnavailable, nil, appLookupUnconfirmedText},
		"list complete":      {lookupApps{listed: other, total: 1}, http.StatusNotFound, ErrAppNotFound{TenantID: "tenant-a", AppID: "c1"}, ""},
		"list complete, nil": {lookupApps{}, http.StatusNotFound, ErrAppNotFound{TenantID: "tenant-a", AppID: "c1"}, ""},
	}
	ids := map[string]func(l lookupApps) lookupApps{
		"absent": func(l lookupApps) lookupApps { l.err = storeRecordMiss(); return l },
		"absent, explicit not found": func(l lookupApps) lookupApps {
			l.err = sdkerrors.NewNotFound("iam.app.get", "no such application")
			return l
		},
		"foreign": func(l lookupApps) lookupApps {
			l.app = &iamsdk.Application{ClientID: "c1", TenantID: "tenant-b", Name: "secret-name"}
			return l
		},
		"nil app": func(l lookupApps) lookupApps { return l },
	}
	for listName, list := range lists {
		bodies := map[string]string{}
		for idName, with := range ids {
			adapter := NewQuicBaaSIAMAdapter(&lookupAppsClient{cov964Client: cov964NewClient(), apps: with(list.apps)})
			writer := &mockHttpWriter{}
			handlers := NewIAMHandlers(newTestLogger(), adapter, &mockPEPClient{}, writer)
			req := createRequestWithVars(http.MethodGet, "/api/v1/iam/tenants/tenant-a/apps/c1", nil, map[string]string{"tenant": "tenant-a", "id": "c1"})
			rec := httptest.NewRecorder()
			handlers.GetApp(rec, req)
			assert.Equal(t, list.status, writer.lastStatus, "%s, %s", listName, idName)
			if list.wantErr != nil {
				assert.Equal(t, list.wantErr, writer.lastError, "%s, %s", listName, idName)
			} else {
				assert.Contains(t, rec.Body.String(), list.body, "%s, %s", listName, idName)
			}
			assert.NotContains(t, rec.Body.String(), "tenant-b", "%s, %s", listName, idName)
			assert.NotContains(t, rec.Body.String(), "iam.kv.get", "%s, %s", listName, idName)
			assert.NotContains(t, rec.Body.String(), "shard down", "%s, %s", listName, idName)
			bodies[idName] = rec.Body.String()
		}
		assert.Equal(t, bodies["absent"], bodies["foreign"], listName)
		assert.Equal(t, bodies["absent"], bodies["nil app"], listName)
		assert.Equal(t, bodies["absent"], bodies["absent, explicit not found"], listName)
	}
}

// TestAppErrors_ExplicitCodeDecidesNotText proves an explicit code, a gRPC
// status or an SDK error, is written by its code alone on an application
// route and on the list route: a failure code whose text says "invalid",
// "already exists" or "permission denied" stays a 500 (Internal) or a 503
// (Unavailable, docs/iam/api.md section 9), and InvalidArgument is a 400
// whatever its text (#3406).
// appErrorRoutes answers the two failure writers of the application
// routes: GET on one application and the tenant's list.
func appErrorRoutes() map[string]func(h *IAMHandlers, w http.ResponseWriter, r *http.Request, err error) {
	return map[string]func(h *IAMHandlers, w http.ResponseWriter, r *http.Request, err error){
		"app": func(h *IAMHandlers, w http.ResponseWriter, r *http.Request, err error) {
			h.handleAppError(w, r, appOpGet, err)
		},
		"list": (*IAMHandlers).handleListAppsError,
	}
}

func TestAppErrors_ExplicitCodeDecidesNotText(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		err    error
		status int
	}{}
	for _, text := range []string{"invalid shard map", "replica already exists", "permission denied by the raft log", "backend down"} {
		cases["grpc unavailable: "+text] = struct {
			err    error
			status int
		}{status.Error(codes.Unavailable, text), http.StatusServiceUnavailable}
		cases["grpc internal: "+text] = struct {
			err    error
			status int
		}{status.Error(codes.Internal, text), http.StatusInternalServerError}
		cases["sdk unavailable: "+text] = struct {
			err    error
			status int
		}{sdkerrors.NewUnavailable("iam.app.get", text), http.StatusServiceUnavailable}
		cases["sdk internal: "+text] = struct {
			err    error
			status int
		}{sdkerrors.NewInternal("iam.app.get", text), http.StatusInternalServerError}
		cases["grpc invalid argument: "+text] = struct {
			err    error
			status int
		}{status.Error(codes.InvalidArgument, text), http.StatusBadRequest}
		cases["sdk invalid input: "+text] = struct {
			err    error
			status int
		}{sdkerrors.NewInvalidInput("iam.app.get", text), http.StatusBadRequest}
	}
	for name, tc := range cases {
		for route, write := range appErrorRoutes() {
			writer := &mockHttpWriter{}
			handlers := NewIAMHandlers(newTestLogger(), nil, &mockPEPClient{}, writer)
			req := createRequestWithVars(http.MethodGet, "/api/v1/iam/tenants/tenant-a/apps/c1", nil, map[string]string{"tenant": "tenant-a", "id": "c1"})
			rec := httptest.NewRecorder()
			write(handlers, rec, req, tc.err)
			require.Equal(t, tc.status, writer.lastStatus, "%s on the %s route", name, route)
			// The body is the route's fixed text (docs/plans/3336.md rule
			// 3), never the backend's.
			want := appListFailedText
			if route == "app" {
				want = appOpGet + " failed"
			}
			if tc.status == http.StatusServiceUnavailable {
				// protorest writes a 503 through Write, which records no
				// error: the body carries the error written.
				var body restwire.WebServiceResponse
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body), "%s on the %s route", name, route)
				assert.Equal(t, appBackendUnavailableText, body.Error, "%s on the %s route", name, route)
			} else {
				require.Error(t, writer.lastError, "%s on the %s route", name, route)
				assert.Equal(t, want, writer.lastError.Error(), "%s on the %s route", name, route)
			}
		}
	}
}

// TestAppErrors_SDKCodeDecidesOverWrappedStatus proves the SDK error's own
// code decides over any status it wraps and is written as docs/iam/api.md
// section 9 sets it: an SDK Unavailable wrapping an Unimplemented status is
// 503, never 501, an SDK Forbidden is 403 and an SDK AlreadyExists is 409,
// on an application route and on the list route.
func TestAppErrors_SDKCodeDecidesOverWrappedStatus(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		err    error
		status int
	}{
		"sdk unavailable wrapping unimplemented": {
			sdkerrors.Wrap(status.Error(codes.Unimplemented, "no such verb"), sdkerrors.CodeUnavailable, "iam.app.get", "down"),
			http.StatusServiceUnavailable,
		},
		"sdk forbidden":                 {sdkerrors.New(sdkerrors.CodeForbidden, "iam.app.get", "denied"), http.StatusForbidden},
		"sdk already exists":            {sdkerrors.New(sdkerrors.CodeAlreadyExists, "iam.app.get", "exists"), http.StatusConflict},
		"sdk forbidden wrapping unauth": {sdkerrors.Wrap(status.Error(codes.Unauthenticated, "who"), sdkerrors.CodeForbidden, "iam.app.get", "denied"), http.StatusForbidden},
	} {
		for route, write := range appErrorRoutes() {
			writer := &mockHttpWriter{}
			handlers := NewIAMHandlers(newTestLogger(), nil, &mockPEPClient{}, writer)
			req := createRequestWithVars(http.MethodGet, "/api/v1/iam/tenants/tenant-a/apps/c1", nil, map[string]string{"tenant": "tenant-a", "id": "c1"})
			write(handlers, httptest.NewRecorder(), req, tc.err)
			assert.Equal(t, tc.status, writer.lastStatus, "%s on the %s route", name, route)
		}
	}
}

// unconfirmedApps lists c1 as the tenant's own on every list and reads it,
// then answers each mutating call with the store's missing-record error: a
// store miss its second list contradicts.
type unconfirmedApps struct{ iamsdk.AppClient }

func (unconfirmedApps) Get(_ context.Context, tenantID, clientID string) (*iamsdk.Application, error) {
	return &iamsdk.Application{ClientID: clientID, TenantID: tenantID, Name: "docs"}, nil
}

func (unconfirmedApps) List(_ context.Context, tenantID string) (*iamsdk.ListAppsResponse, error) {
	return &iamsdk.ListAppsResponse{Applications: []iamsdk.Application{{ClientID: "c1", TenantID: tenantID}}, TotalCount: 1}, nil
}

func (unconfirmedApps) Update(context.Context, string, string, *iamsdk.UpdateAppRequest) (*iamsdk.Application, error) {
	return nil, storeRecordMiss()
}

func (unconfirmedApps) Delete(context.Context, string, string) error { return storeRecordMiss() }

func (unconfirmedApps) RotateSecret(context.Context, string, string) (*iamsdk.RotateSecretResponse, error) {
	return nil, storeRecordMiss()
}

// unconfirmedAppsClient is the cov964 upstream client with unconfirmedApps
// as its app client.
type unconfirmedAppsClient struct{ *cov964Client }

func (unconfirmedAppsClient) App() iamsdk.AppClient { return unconfirmedApps{} }

// TestAppMutations_UncodedStoreMissStillListedIs500 proves an update,
// delete or rotation whose mutation answers the store's uncoded
// missing-record error is decided by a second list (docs/plans/3336.md row
// 8): the tenant still lists the ID, so the fixed errAppLookupUnconfirmed
// (500), never the store's own error and never an unsupported 501.
func TestAppMutations_UncodedStoreMissStillListedIs500(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	adapter := NewQuicBaaSIAMAdapter(unconfirmedAppsClient{cov964Client: cov964NewClient()})
	_, err := adapter.UpdateApp(ctx, "tenant-a", "c1", &iamsdk.UpdateAppRequest{Name: "docs-v2"})
	assert.Equal(t, errAppLookupUnconfirmed{}, err, "update")
	assert.Equal(t, errAppLookupUnconfirmed{}, adapter.DeleteApp(ctx, "tenant-a", "c1"), "delete")
	_, err = adapter.RotateAppSecret(ctx, "tenant-a", "c1")
	assert.Equal(t, errAppLookupUnconfirmed{}, err, "rotate")

	for verb, call := range map[string]func(h *IAMHandlers, w http.ResponseWriter, r *http.Request){
		"update": func(h *IAMHandlers, w http.ResponseWriter, r *http.Request) { h.UpdateApp(w, r) },
		"delete": func(h *IAMHandlers, w http.ResponseWriter, r *http.Request) { h.DeleteApp(w, r) },
		"rotate": func(h *IAMHandlers, w http.ResponseWriter, r *http.Request) { h.RotateAppSecret(w, r) },
	} {
		writer := &mockHttpWriter{}
		handlers := NewIAMHandlers(newTestLogger(), adapter, &mockPEPClient{}, writer)
		req := createRequestWithVars(http.MethodPut, "/api/v1/iam/tenants/tenant-a/apps/c1", map[string]any{"name": "docs-v2"}, map[string]string{"tenant": "tenant-a", "id": "c1"})
		rec := httptest.NewRecorder()
		call(handlers, rec, req)
		assert.Equal(t, http.StatusInternalServerError, writer.lastStatus, verb)
		assert.Contains(t, rec.Body.String(), appLookupUnconfirmedText, verb)
		assert.NotContains(t, rec.Body.String(), "iam.kv.get", verb)
	}
}

// misleadingTexts are backend messages whose words the text rules would read
// as another status: an explicit code must decide before them (#3408).
var misleadingTexts = []string{"invalid shard map", "replica id required", "leader not found", "permission denied by the raft log"}

// transientErrors returns the explicitly coded transient failures, each
// carrying text, with the status each must answer: gRPC and SDK Unavailable
// 503, DeadlineExceeded and Timeout 504, ResourceExhausted 429, and a bare
// store error (the SDK's *DatabaseError) with ErrUnavailable 503 and with
// ErrTimeout 504 (#3435).
func transientErrors(text string) map[string]struct {
	err    error
	status int
} {
	return map[string]struct {
		err    error
		status int
	}{
		"grpc unavailable":        {status.Error(codes.Unavailable, text), http.StatusServiceUnavailable},
		"grpc deadline exceeded":  {status.Error(codes.DeadlineExceeded, text), http.StatusGatewayTimeout},
		"grpc resource exhausted": {status.Error(codes.ResourceExhausted, text), http.StatusTooManyRequests},
		"sdk unavailable":         {sdkerrors.NewUnavailable("iam.user", text), http.StatusServiceUnavailable},
		"sdk timeout":             {sdkerrors.New(sdkerrors.CodeTimeout, "iam.user", text), http.StatusGatewayTimeout},
		"store unavailable":       {quicbaassdk.NewDatabaseError(quicbaassdk.ErrUnavailable, "iam.kv.get", text), http.StatusServiceUnavailable},
		"store timeout":           {quicbaassdk.NewDatabaseError(quicbaassdk.ErrTimeout, "iam.kv.get", text), http.StatusGatewayTimeout},
	}
}

// TestGeneralErrors_ExplicitCodeDecidesBeforeText: on the general routes
// (mapError, through handleError, and handleGRPCError) an explicit gRPC, SDK
// or store code decides the status through the real REST writer, whatever
// words the message holds (#3408, #3435).
func TestGeneralErrors_ExplicitCodeDecidesBeforeText(t *testing.T) {
	t.Parallel()
	writers := map[string]func(h *IAMHandlers, w http.ResponseWriter, r *http.Request, err error){
		"handleError":     (*IAMHandlers).handleError,
		"handleGRPCError": (*IAMHandlers).handleGRPCError,
	}
	for _, text := range misleadingTexts {
		for name, tc := range transientErrors(text) {
			for writerName, write := range writers {
				handlers := NewIAMHandlers(newTestLogger(), nil, &mockPEPClient{}, response.NewResponseWriter(newTestLogger(), nil))
				rec := httptest.NewRecorder()
				write(handlers, rec, httptest.NewRequest(http.MethodGet, "/api/v1/iam/tenants/tenant-a/users/u1", nil), tc.err)
				assert.Equal(t, tc.status, rec.Code, "%s %q through %s", name, text, writerName)
				var body restwire.WebServiceResponse
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body), "%s %q through %s", name, text, writerName)
				assert.Equal(t, tc.status, body.Code, "%s %q through %s", name, text, writerName)
			}
		}
	}
	// An explicit code decides before the embedded-type and Unimplemented
	// checks and before any text; an explicit Unknown or Internal is 500
	// whatever its text reads (#3508).
	for name, tc := range map[string]struct {
		err    error
		status int
	}{
		"sdk unavailable wrapping grpc unimplemented": {
			sdkerrors.Wrap(status.Error(codes.Unimplemented, "no such verb"), sdkerrors.CodeUnavailable, "iam.user", "down"),
			http.StatusServiceUnavailable,
		},
		"grpc unknown with a not found text":  {status.Error(codes.Unknown, "leader not found"), http.StatusInternalServerError},
		"sdk unknown with a not found text":   {sdkerrors.New(sdkerrors.CodeUnknown, "iam.user", "leader not found"), http.StatusInternalServerError},
		"store internal with an invalid text": {quicbaassdk.NewDatabaseError(quicbaassdk.ErrInternal, "iam.kv.get", "invalid shard map"), http.StatusInternalServerError},
		"grpc already exists":                 {status.Error(codes.AlreadyExists, "user already exists"), http.StatusConflict},
		"store conflict":                      {quicbaassdk.NewDatabaseError(quicbaassdk.ErrConflict, "iam.kv.put", "already exists"), http.StatusConflict},
		"grpc permission denied":              {status.Error(codes.PermissionDenied, "permission denied"), http.StatusForbidden},
		"sdk forbidden":                       {sdkerrors.New(sdkerrors.CodeForbidden, "iam.user", "permission denied"), http.StatusForbidden},
		"grpc unauthenticated":                {status.Error(codes.Unauthenticated, "unauthenticated"), http.StatusUnauthorized},
	} {
		for writerName, write := range writers {
			t.Run(name+" through "+writerName, func(t *testing.T) {
				handlers := NewIAMHandlers(newTestLogger(), nil, &mockPEPClient{}, response.NewResponseWriter(newTestLogger(), nil))
				rec := httptest.NewRecorder()
				write(handlers, rec, httptest.NewRequest(http.MethodGet, "/api/v1/iam/tenants/tenant-a/users/u1", nil), tc.err)
				assert.Equal(t, tc.status, rec.Code)
				var body restwire.WebServiceResponse
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
				assert.Equal(t, tc.status, body.Code)
			})
		}
	}
}

// TestPolicyVerbs_WrappedUnimplementedIsAnOutage: an SDK Unavailable that
// wraps a gRPC Unimplemented is the backend's outage, by the SDK error's own
// code, on every policy verb: through the adapter and the REST handler it
// answers 503, never 501, and the verb stays offered and served once the
// backend recovers. A real refusal still answers 501 and is remembered
// (#3573).
func TestPolicyVerbs_WrappedUnimplementedIsAnOutage(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const spec = "spec:\n  rules:\n    - name: ok\n      actions: [read]\n"
	verbs := map[string]struct {
		body any
		call func(h *IAMHandlers, w http.ResponseWriter, r *http.Request)
	}{
		opUpdatePolicy:   {map[string]any{"description": "changed"}, (*IAMHandlers).UpdatePolicy},
		opValidatePolicy: {map[string]any{"spec_yaml": spec}, (*IAMHandlers).ValidatePolicy},
		opTestPolicy: {
			map[string]any{"policy_name": "read-only", "subject_id": "u1", "action": "read", "resource": "doc"},
			(*IAMHandlers).TestPolicy,
		},
	}
	unimplemented := status.Error(codes.Unimplemented, "no such verb")
	for op, verb := range verbs {
		t.Run(op, func(t *testing.T) {
			t.Parallel()
			client := cov964NewClient()
			client.policies.validRes = &iamsdk.ValidationResult{Valid: true}
			client.policies.testRes = &iamsdk.TestPolicyResponse{Passed: 1, Results: []iamsdk.TestCaseResult{{
				Passed: true, ActualResult: iamsdk.EffectAllow, MatchedRule: "read",
			}}}
			adapter := NewQuicBaaSIAMAdapter(iamtransport.State(client, false))
			serve := func(backendErr error) int {
				client.policies.err = backendErr
				handlers := NewIAMHandlers(newTestLogger(), adapter, &mockPEPClient{}, response.NewResponseWriter(newTestLogger(), nil))
				req := createRequestWithVars(http.MethodPost, "/api/v1/iam/tenants/tenant-a/policies/read-only", verb.body,
					map[string]string{"tenant": "tenant-a", "id": "read-only"})
				rec := httptest.NewRecorder()
				verb.call(handlers, rec, req)
				return rec.Code
			}

			outage := sdkerrors.Wrap(unimplemented, sdkerrors.CodeUnavailable, "iam.policy", "down")
			assert.Equal(t, http.StatusServiceUnavailable, serve(outage), "outage")
			assert.True(t, adapter.supportsOperation(ctx, op), "an outage keeps the operation offered")
			assert.Equal(t, http.StatusOK, serve(nil), "recovered")

			assert.Equal(t, http.StatusNotImplemented, serve(unimplemented), "refused")
			assert.False(t, adapter.supportsOperation(ctx, op), "a refusal is remembered")
		})
	}
}

// TestErrors_UnavailableKeepsNotConfiguredFromChain: an Unavailable whose
// chain holds an embedded ServiceNotConfiguredError beside the gRPC status
// or the SDK error that decides the code keeps the SERVICE_NOT_CONFIGURED
// reason and the service on its 503, on the general and the application
// routes. Another code never takes the discriminator, and a plain
// Unavailable stays a transient outage (#3573).
func TestErrors_UnavailableKeepsNotConfiguredFromChain(t *testing.T) {
	t.Parallel()
	cause := embedded.NewServiceNotConfiguredError("IAM.User")
	writers := appErrorRoutes()
	writers["handleError"] = (*IAMHandlers).handleError
	writers["handleGRPCError"] = (*IAMHandlers).handleGRPCError
	for name, tc := range map[string]struct {
		err     error
		status  int
		reason  string
		service string
	}{
		"grpc status joined with the cause": {
			errors.Join(status.Error(codes.Unavailable, "iam down"), cause),
			http.StatusServiceUnavailable, response.ReasonServiceNotConfigured, "IAM.User",
		},
		"sdk error joined with the cause": {
			errors.Join(sdkerrors.NewUnavailable("iam.user", "iam down"), cause),
			http.StatusServiceUnavailable, response.ReasonServiceNotConfigured, "IAM.User",
		},
		"plain grpc unavailable": {status.Error(codes.Unavailable, "iam down"), http.StatusServiceUnavailable, "", ""},
		"grpc internal joined with the cause": {
			errors.Join(status.Error(codes.Internal, "iam failed"), cause),
			http.StatusInternalServerError, "", "",
		},
	} {
		for writerName, write := range writers {
			t.Run(name+" through "+writerName, func(t *testing.T) {
				t.Parallel()
				handlers := NewIAMHandlers(newTestLogger(), nil, &mockPEPClient{}, response.NewResponseWriter(newTestLogger(), nil))
				rec := httptest.NewRecorder()
				write(handlers, rec, httptest.NewRequest(http.MethodGet, "/api/v1/iam/tenants/tenant-a/users/u1", nil), tc.err)
				assert.Equal(t, tc.status, rec.Code)
				var body response.ServiceUnavailableResponse
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
				assert.Equal(t, tc.reason, body.Reason)
				assert.Equal(t, tc.service, body.Service)
			})
		}
	}
}

// TestAppErrors_StoreErrorClassified: a bare store error of the embedded
// backend on the ownership list answers its database class on every
// application route through the real REST writer, never the 500 of an
// unclassified failure (#3435): ErrUnavailable is row 4's fixed 503,
// ErrTimeout the fixed list body under 504. The same on the Get or the
// mutation after a held ID. No misleading word in the store's message
// chooses another status, and the message never reaches the body.
func TestAppErrors_StoreErrorClassified(t *testing.T) {
	t.Parallel()
	ownC1 := iamsdk.Application{ClientID: "c1", TenantID: "tenant-a"}
	for _, text := range misleadingTexts {
		for name, tc := range map[string]struct {
			code     quicbaassdk.DatabaseErrorCode
			status   int
			listText string
		}{
			"unavailable": {quicbaassdk.ErrUnavailable, http.StatusServiceUnavailable, appBackendUnavailableText},
			"timeout":     {quicbaassdk.ErrTimeout, http.StatusGatewayTimeout, appListFailedText},
		} {
			storeErr := quicbaassdk.NewDatabaseError(tc.code, "iam.kv.list", text)
			for _, route := range []string{"get", "update", "delete", "rotate", "list"} {
				apps := &outcomeApps{pages: []outcomePage{{err: storeErr}}}
				assertReply(t, serveApp(t, route, "c1", apps), tc.status, tc.listText, "list %s %q on %s", name, text, route)
				assert.Zero(t, apps.gets+apps.muts, "list %s %q on %s", name, text, route)
			}
			opErr := quicbaassdk.NewDatabaseError(tc.code, "iam.kv.get", text)
			for route, op := range map[string]string{"get": appOpGet, "update": appOpUpdate, "delete": appOpDelete, "rotate": appOpRotate} {
				apps := &outcomeApps{pages: listing(ownC1)}
				if route == "get" {
					apps.getErr = opErr
				} else {
					apps.mutErr = opErr
				}
				want := op + " failed"
				if tc.status == http.StatusServiceUnavailable {
					want = appBackendUnavailableText
				}
				assertReply(t, serveApp(t, route, "c1", apps), tc.status, want, "op %s %q on %s", name, text, route)
			}
		}
	}
}

// TestHandleError_RefusalIsForbidden guards the 403 of the general IAM routes
// through handleError and the real REST writer: a coded refusal (gRPC
// PermissionDenied, SDK CodeForbidden) and an uncoded go-quicbaas ErrForbidden
// ("FORBIDDEN: <op>: ...") answer 403. A "FORBIDDEN: " text under another
// explicit code keeps that code's status, and Unauthenticated stays 401.
// The pinned go-quicbaas store (DatabaseError) has no forbidden code, so no
// store error is listed here.
func TestHandleError_RefusalIsForbidden(t *testing.T) {
	t.Parallel()
	const refusal = "FORBIDDEN: iam.user.get: tenant tenant-b is not tenant-a"
	for name, tc := range map[string]struct {
		err    error
		status int
	}{
		"grpc permission denied":        {status.Error(codes.PermissionDenied, "caller may not read user u1"), http.StatusForbidden},
		"sdk forbidden":                 {sdkerrors.NewForbidden("iam.user.get", "caller may not read user u1"), http.StatusForbidden},
		"uncoded forbidden prefix":      {errors.New(refusal), http.StatusForbidden},
		"wrapped uncoded forbidden":     {fmt.Errorf("%w", errors.New(refusal)), http.StatusForbidden},
		"sdk unavailable with prefix":   {sdkerrors.NewUnavailable("iam.user", refusal), http.StatusServiceUnavailable},
		"grpc unauthenticated":          {status.Error(codes.Unauthenticated, "no credentials"), http.StatusUnauthorized},
		"grpc unauthenticated prefixed": {status.Error(codes.Unauthenticated, refusal), http.StatusUnauthorized},
	} {
		handlers := NewIAMHandlers(newTestLogger(), nil, &mockPEPClient{}, response.NewResponseWriter(newTestLogger(), nil))
		rec := httptest.NewRecorder()
		handlers.handleError(rec, httptest.NewRequest(http.MethodGet, "/api/v1/iam/tenants/tenant-a/users/u1", nil), tc.err)
		assert.Equal(t, tc.status, rec.Code, name)
		var body restwire.WebServiceResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body), name)
		assert.Equal(t, tc.status, body.Code, name)
	}
}
