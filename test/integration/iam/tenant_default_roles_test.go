//go:build integration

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
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/mcpwire"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
	"github.com/jeremyhahn/go-trusted-platform/test/integration/helpers"
)

// tenantOwnerRole is the role the registration mirror gives a tenant owner
// (service.DefaultTenantOwnerRole).
const tenantOwnerRole = "admin"

// TestIAMTenantDefaultRoles_OwnerMirrorSucceeds asserts the IAM operation the
// registration mirror performs: creating an owner, a user holding the admin
// role. In the caller's own tenant the default roles are there, so the owner is
// accepted and reads back by its ID with that role. In a tenant created
// through the platform tenant API every administrator of the system tenant, the
// local operator (CLI, Unix) included, gets the transport's cross-tenant
// refusal: a tenant's users are administered from inside it (docs/iam/api.md
// §8, the tenant-binding table; docs/auth/architecture.md §6c).
//
// The integration platformd's webservice listener has no WebAuthn configured,
// so WebAuthn registration itself cannot run here. The harness has no
// credential bound to a tenant created here: its one credential outside the
// system tenant is pinned to helpers.ForeignTenantID, while the platform tenant
// API assigns a fresh ID.
func TestIAMTenantDefaultRoles_OwnerMirrorSucceeds(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	rest := NewRESTAdapter()
	helpers.RequireAdapterSetup(t, "iam", "REST", rest.Setup(ctx))
	defer func() {
		_ = rest.Teardown(ctx)
	}()
	tenantID := createPlatformTenant(t, ctx, rest)

	for name, caller := range systemTenantCallers() {
		t.Run(name, func(t *testing.T) {
			adapter := setUpCaller(t, ctx, name, caller.newAdapter())
			testOwnerMirrorSucceeds(t, ctx, adapter, helpers.HarnessTenantID)
			testOwnerMirrorRefused(t, ctx, adapter, tenantID, caller.refused)
		})
	}
}

// testOwnerMirrorRefused asserts an administrator of the system tenant is
// refused creating the owner in another tenant with the transport's typed
// refusal.
func testOwnerMirrorRefused(t *testing.T, ctx context.Context, adapter IAMCommands, tenantID string, refused func(error) bool) {
	t.Helper()

	_, err := adapter.CreateUser(ctx, CreateUserOptions{
		TenantID: tenantID,
		Email:    GenerateTestEmail("owner-" + uuid.New().String()[:8]),
		Name:     "Tenant Owner",
		Roles:    []string{tenantOwnerRole},
	})
	if err == nil {
		t.Fatalf("a system-tenant caller created a user in tenant %s", tenantID)
	}
	if !refused(err) {
		t.Fatalf("creating a user in tenant %s: want the cross-tenant refusal, got %v", tenantID, err)
	}
}

// isCLIPermissionDenied reports whether platformctl printed the server's
// cross-tenant refusal (ErrIAMTenantForbidden, pkg/api/daemon).
func isCLIPermissionDenied(err error) bool {
	var cliErr *CLIAdapterError
	return errors.As(err, &cliErr) &&
		strings.Contains(cliErr.Output, "caller may not act on another tenant")
}

func isRESTForbidden(err error) bool {
	var restErr *RESTAdapterError
	return errors.As(err, &restErr) && restErr.StatusCode == http.StatusForbidden
}

func isGRPCPermissionDenied(err error) bool {
	return status.Code(err) == codes.PermissionDenied
}

func isQUICPermissionDenied(err error) bool {
	var quicErr ErrQUICStatus
	return errors.As(err, &quicErr) && quicErr.Status == quicwire.StatusPermissionDenied
}

func isMCPPermissionDenied(err error) bool {
	var mcpErr *MCPAdapterError
	return errors.As(err, &mcpErr) && mcpErr.Code == mcpwire.PermissionDenied
}

// testOwnerMirrorSucceeds creates an admin-role user in tenantID, the caller's
// own tenant, as the registration mirror does, and reads it back by its ID: the
// answer carries the ID, the address and the admin role it was created with. It
// then asserts the tenant's IAM user list answers with at least one user. It
// does not look for the new user there: the list is one page, the tenant is
// shared by the whole harness and holds more users than a page, and the
// harness's embedded IAM ignores the e-mail filter.
func testOwnerMirrorSucceeds(t *testing.T, ctx context.Context, adapter IAMCommands, tenantID string) {
	t.Helper()

	email := GenerateTestEmail("owner-" + uuid.New().String()[:8])

	created, err := adapter.CreateUser(ctx, CreateUserOptions{
		TenantID: tenantID,
		Email:    email,
		Name:     "Tenant Owner",
		Roles:    []string{tenantOwnerRole},
	})
	if err != nil {
		t.Fatalf("CreateUser with role %q in the caller's own tenant failed (default roles missing?): %v", tenantOwnerRole, err)
	}
	if created.User == nil || created.User.ID == "" {
		t.Fatalf("creating user %s in tenant %s returned no user", email, tenantID)
	}

	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, err := adapter.DeleteUser(cleanupCtx, DeleteUserOptions{TenantID: tenantID, UserID: created.User.ID}); err != nil {
			t.Logf("deleting user %s failed: %v", created.User.ID, err)
		}
	})

	got, err := adapter.GetUser(ctx, GetUserOptions{TenantID: tenantID, UserID: created.User.ID})
	if err != nil {
		t.Fatalf("GetUser %s in tenant %s failed: %v", created.User.ID, tenantID, err)
	}
	if got.User == nil {
		t.Fatalf("reading user %s in tenant %s returned no user", created.User.ID, tenantID)
	}
	if got.User.ID != created.User.ID {
		t.Errorf("read user ID = %s, want %s", got.User.ID, created.User.ID)
	}
	if !strings.EqualFold(got.User.Email, email) {
		t.Errorf("user %s has the address %s, want %s", got.User.ID, got.User.Email, email)
	}
	requireRoleNamed(t, ctx, adapter, tenantID, got.User, tenantOwnerRole)

	listed, err := adapter.ListUsers(ctx, ListUsersOptions{TenantID: tenantID, Limit: 100})
	if err != nil {
		t.Fatalf("ListUsers failed: %v", err)
	}
	if len(listed.Users) == 0 {
		t.Fatalf("the IAM user list of tenant %s is empty, but it holds user %s", tenantID, created.User.ID)
	}
}

// requireRoleNamed asserts user holds the role named name. A user answer
// carries role IDs, which a create request may give by name, so each role is
// read by its ID and compared by name.
func requireRoleNamed(t *testing.T, ctx context.Context, adapter IAMCommands, tenantID string, user *User, name string) {
	t.Helper()

	held := make([]string, 0, len(user.Roles))
	for _, roleID := range user.Roles {
		got, err := adapter.GetRole(ctx, GetRoleOptions{TenantID: tenantID, RoleID: roleID})
		if err != nil {
			t.Fatalf("reading role %s of user %s in tenant %s: %v", roleID, user.ID, tenantID, err)
		}
		if got.Role == nil {
			t.Fatalf("reading role %s in tenant %s returned no role", roleID, tenantID)
		}
		if got.Role.Name == name {
			return
		}
		held = append(held, got.Role.Name)
	}
	t.Fatalf("user %s in tenant %s holds the roles %q, want %q among them", user.ID, tenantID, held, name)
}

// createPlatformTenant creates a tenant through the platform tenant API -
// the tenant.Manager path that provisions the default IAM roles - and deletes
// it when the test ends.
func createPlatformTenant(t *testing.T, ctx context.Context, adapter *RESTAdapter) string {
	t.Helper()

	request := map[string]string{"name": "iam-roles-" + uuid.New().String()[:8]}
	body, err := adapter.doRequest(ctx, http.MethodPost, "/api/v1/tenants", request)
	if err != nil {
		t.Fatalf("creating a platform tenant failed: %v", err)
	}

	var tenant struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &tenant); err != nil || tenant.ID == "" {
		t.Fatalf("unexpected create tenant response %q: %v", body, err)
	}

	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, err := adapter.doRequest(cleanupCtx, http.MethodDelete, "/api/v1/tenants/"+tenant.ID, nil); err != nil {
			t.Logf("deleting tenant %s failed: %v", tenant.ID, err)
		}
	})
	return tenant.ID
}
