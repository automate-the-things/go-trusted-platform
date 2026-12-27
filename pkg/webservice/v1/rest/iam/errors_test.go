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
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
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
// store's candidate miss) and another tenant's client ID answer the same
// status and body by one rule: 500 with a fixed body naming neither tenant
// nor ID while the confirming list fails or is incomplete, and the same 404
// once it succeeds complete without the ID (#3404).
func TestGetApp_ForeignAndAbsentAnswerAlike(t *testing.T) {
	t.Parallel()
	other := []iamsdk.Application{{ClientID: "c2", TenantID: "tenant-a"}}
	lists := map[string]struct {
		apps   lookupApps
		status int
	}{
		"list fails":         {lookupApps{listErr: status.Error(codes.Unavailable, "tenant-a shard down")}, http.StatusInternalServerError},
		"list incomplete":    {lookupApps{listed: other, total: 5}, http.StatusInternalServerError},
		"list complete":      {lookupApps{listed: other, total: 1}, http.StatusNotFound},
		"list complete, nil": {lookupApps{}, http.StatusNotFound},
	}
	ids := map[string]func(l lookupApps) lookupApps{
		"absent": func(l lookupApps) lookupApps { l.err = storeRecordMiss(); return l },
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
			if list.status == http.StatusInternalServerError {
				assert.Equal(t, errAppLookupUnconfirmed{}, writer.lastError, "%s, %s", listName, idName)
			} else {
				assert.Equal(t, ErrAppNotFound{TenantID: "tenant-a", AppID: "c1"}, writer.lastError, "%s, %s", listName, idName)
			}
			assert.NotContains(t, rec.Body.String(), "tenant-b", "%s, %s", listName, idName)
			assert.NotContains(t, rec.Body.String(), "iam.kv.get", "%s, %s", listName, idName)
			assert.NotContains(t, rec.Body.String(), "shard down", "%s, %s", listName, idName)
			bodies[idName] = rec.Body.String()
		}
		assert.Equal(t, bodies["absent"], bodies["foreign"], listName)
		assert.Equal(t, bodies["absent"], bodies["nil app"], listName)
	}
}

// TestAppErrors_ExplicitCodeDecidesNotText proves an explicit code, a gRPC
// status or an SDK error, is written by its code alone on an application
// route and on the list route: a failure code whose text says "invalid",
// "already exists" or "permission denied" stays a 500, and InvalidArgument
// is a 400 whatever its text (#3406).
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
		}{status.Error(codes.Unavailable, text), http.StatusInternalServerError}
		cases["grpc internal: "+text] = struct {
			err    error
			status int
		}{status.Error(codes.Internal, text), http.StatusInternalServerError}
		cases["sdk unavailable: "+text] = struct {
			err    error
			status int
		}{sdkerrors.NewUnavailable("iam.app.get", text), http.StatusInternalServerError}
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
		for route, write := range map[string]func(h *IAMHandlers, w http.ResponseWriter, r *http.Request, err error){
			"app":  (*IAMHandlers).handleAppError,
			"list": (*IAMHandlers).handleListAppsError,
		} {
			writer := &mockHttpWriter{}
			handlers := NewIAMHandlers(newTestLogger(), nil, &mockPEPClient{}, writer)
			req := createRequestWithVars(http.MethodGet, "/api/v1/iam/tenants/tenant-a/apps/c1", nil, map[string]string{"tenant": "tenant-a", "id": "c1"})
			write(handlers, httptest.NewRecorder(), req, tc.err)
			require.Equal(t, tc.status, writer.lastStatus, "%s on the %s route", name, route)
			assert.True(t, errors.Is(writer.lastError, tc.err), "%s on the %s route", name, route)
		}
	}
}
