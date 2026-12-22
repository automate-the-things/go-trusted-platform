//go:build raft

package iam_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/iam"
)

// newEmbeddedIAMAdapter starts a real embedded QuicBaaS, the transport the
// real-server e2e config runs IAM on, and returns the REST IAM adapter over
// its SDK with one tenant created.
func newEmbeddedIAMAdapter(t *testing.T, tenantID string, maxUsers int32) *iam.QuicBaaSIAMAdapter {
	t.Helper()
	ctx := context.Background()
	f, err := quicbaas.NewFactory(quicbaas.MemoryTestConfig(t), logging.DefaultLogger(), nil)
	if err != nil {
		t.Fatalf("NewFactory: %v", err)
	}
	if err := f.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := f.Stop(stopCtx); err != nil {
			t.Errorf("Stop: %v", err)
		}
	})
	adapter := iam.NewQuicBaaSIAMAdapter(f.SDK().Identity().IAM())
	req := &iam.CreateTenantRequest{ID: tenantID, Name: tenantID}
	if maxUsers > 0 {
		req.Settings = &iam.TenantSettings{MaxUsers: maxUsers}
	}
	if _, err := adapter.CreateTenant(ctx, req); err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	return adapter
}

func createEmbeddedUser(t *testing.T, adapter *iam.QuicBaaSIAMAdapter, tenantID, username, email, role string) {
	t.Helper()
	_, err := adapter.CreateUser(context.Background(), tenantID, &iamsdk.CreateUserRequest{
		Username: username,
		Email:    email,
		Roles:    []string{role},
	})
	if err != nil {
		t.Fatalf("CreateUser %s: %v", email, err)
	}
}

// The adapter stores role IDs on the user; the session guards check role
// names. Over the embedded SDK the resolver must answer the names (#2150:
// the e2e admin got 403 "required role not present").
func TestWorkspaceRoleResolverReturnsRoleNamesOverTheEmbeddedSDK(t *testing.T) {
	const tenantID = "workspace-e2e"
	adapter := newEmbeddedIAMAdapter(t, tenantID, 0)
	createEmbeddedUser(t, adapter, tenantID, "admin", "admin@example.com", "admin")

	resolver, err := iam.NewWorkspaceRoleResolver(adapter)
	if err != nil {
		t.Fatalf("NewWorkspaceRoleResolver: %v", err)
	}
	roles, err := resolver.Roles(context.Background(), tenantID, "admin@example.com")
	if err != nil {
		t.Fatalf("Roles: %v", err)
	}
	if !slices.Equal(roles, []string{"admin"}) {
		t.Fatalf("expected the role name [admin], got %v", roles)
	}
}

// The embedded ListUsers only ever reads the first page of users. A user
// beyond it must not be answered "no roles": the resolver fails closed with
// ErrWorkspaceUserListingIncomplete.
func TestWorkspaceRoleResolverRefusesAnIncompleteEmbeddedListing(t *testing.T) {
	const tenantID = "workspace-big"
	adapter := newEmbeddedIAMAdapter(t, tenantID, 1000)
	// "admin" is a system role on every tenant; "member" is not seeded
	// by the embedded store.
	var last string
	for i := 0; i < 101; i++ {
		last = fmt.Sprintf("user-%03d@example.com", i)
		createEmbeddedUser(t, adapter, tenantID, fmt.Sprintf("user-%03d", i), last, "admin")
	}

	resolver, err := iam.NewWorkspaceRoleResolver(adapter)
	if err != nil {
		t.Fatalf("NewWorkspaceRoleResolver: %v", err)
	}
	roles, err := resolver.Roles(context.Background(), tenantID, last)
	if err == nil && slices.Equal(roles, []string{"admin"}) {
		// A complete lookup (the upstream listing fix) is also correct.
		return
	}
	// The adapter's listing fallback fails closed on a truncated listing
	// with an Unavailable error naming the tenant, never a NotFound.
	if !sdkerrors.IsUnavailable(err) {
		t.Fatalf("expected an Unavailable error for a user beyond the first page, got roles %v err %v", roles, err)
	}
	if sdkerrors.IsNotFound(err) {
		t.Fatalf("a truncated listing must not answer NotFound, got %v", err)
	}
	if !strings.Contains(err.Error(), tenantID) {
		t.Fatalf("expected tenant %q in the error, got %v", tenantID, err)
	}
	if roles != nil {
		t.Fatalf("an incomplete listing must grant no roles, got %v", roles)
	}
}

// Over the embedded SDK, go-quicbaas v0.16.2 serves no IAM groups
// (docs/plans/2735.md): every group operation of the real embedded adapter
// refuses with ErrGroupsNotSupported, never a silent empty answer. This
// replaces the group read test of #2521, whose groups the SDK removed.
func TestEmbeddedGroupOperationsRefuseWithErrGroupsNotSupported(t *testing.T) {
	const tenantID = "groups-e2e"
	ctx := context.Background()
	adapter := newEmbeddedIAMAdapter(t, tenantID, 0)
	createEmbeddedUser(t, adapter, tenantID, "member", "member@example.com", "admin")

	_, createErr := adapter.CreateGroup(ctx, tenantID, nil)
	_, getErr := adapter.GetGroup(ctx, tenantID, "engineering")
	_, listErr := adapter.ListGroups(ctx, tenantID, nil)
	_, updateErr := adapter.UpdateGroup(ctx, tenantID, "engineering", nil)
	_, membersErr := adapter.ListGroupMembers(ctx, tenantID, "engineering")
	for op, err := range map[string]error{
		"CreateGroup":       createErr,
		"GetGroup":          getErr,
		"ListGroups":        listErr,
		"UpdateGroup":       updateErr,
		"DeleteGroup":       adapter.DeleteGroup(ctx, tenantID, "engineering"),
		"AddGroupMember":    adapter.AddGroupMember(ctx, tenantID, "engineering", "member"),
		"RemoveGroupMember": adapter.RemoveGroupMember(ctx, tenantID, "engineering", "member"),
		"ListGroupMembers":  membersErr,
	} {
		if !errors.Is(err, iam.ErrGroupsNotSupported) {
			t.Errorf("%s: expected ErrGroupsNotSupported, got %v", op, err)
		}
	}

	// The workspace roles, which need no groups, still resolve beside the
	// refusal.
	resolver, err := iam.NewWorkspaceRoleResolver(adapter)
	if err != nil {
		t.Fatalf("NewWorkspaceRoleResolver: %v", err)
	}
	roles, err := resolver.Roles(ctx, tenantID, "member@example.com")
	if err != nil {
		t.Fatalf("Roles: %v", err)
	}
	if !slices.Equal(roles, []string{"admin"}) {
		t.Fatalf("expected the role name [admin], got %v", roles)
	}
}

// TestEmbeddedGroupHandlersAnswer501 drives the group routes through the
// real embedded adapter and handler: the refused group operations answer
// 501, which the console reads as unavailable, never 500 or 200.
func TestEmbeddedGroupHandlersAnswer501(t *testing.T) {
	const tenantID = "groups-members"
	adapter := newEmbeddedIAMAdapter(t, tenantID, 0)
	handlers := iam.NewIAMHandlers(logging.DefaultLogger(), adapter, nil, response.NewResponseWriter(logging.DefaultLogger(), nil))
	call := func(method, path string, vars map[string]string, fn http.HandlerFunc) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("Accept", "application/json")
		req = mux.SetURLVars(req, vars)
		rec := httptest.NewRecorder()
		fn(rec, req)
		return rec
	}
	base := "/api/v1/iam/tenants/" + tenantID + "/groups"
	group := map[string]string{"tenant": tenantID, "id": "ops"}
	member := map[string]string{"tenant": tenantID, "id": "ops", "user": "member"}
	for _, tc := range []struct {
		op  string
		rec *httptest.ResponseRecorder
	}{
		{"ListGroups", call(http.MethodGet, base, map[string]string{"tenant": tenantID}, handlers.ListGroups)},
		{"GetGroup", call(http.MethodGet, base+"/ops", group, handlers.GetGroup)},
		{"DeleteGroup", call(http.MethodDelete, base+"/ops", group, handlers.DeleteGroup)},
		{"AddGroupMember", call(http.MethodPost, base+"/ops/members/member", member, handlers.AddGroupMember)},
		{"RemoveGroupMember", call(http.MethodDelete, base+"/ops/members/member", member, handlers.RemoveGroupMember)},
	} {
		if tc.rec.Code != http.StatusNotImplemented {
			t.Errorf("%s: expected 501, got %d: %s", tc.op, tc.rec.Code, tc.rec.Body.String())
		}
	}
}
