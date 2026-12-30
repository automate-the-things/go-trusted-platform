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
// accepted and appears in the tenant's IAM user list. In a tenant created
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

// testOwnerMirrorSucceeds creates an admin-role user in tenantID, as the
// registration mirror does, and expects to find it in the IAM user list.
func testOwnerMirrorSucceeds(t *testing.T, ctx context.Context, adapter IAMCommands, tenantID string) {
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

	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, err := adapter.DeleteUser(cleanupCtx, DeleteUserOptions{TenantID: tenantID, UserID: created.User.ID}); err != nil {
			t.Logf("deleting user %s failed: %v", created.User.ID, err)
		}
	})

	listed, err := adapter.ListUsers(ctx, ListUsersOptions{TenantID: tenantID, Email: email, Limit: 100})
	if err != nil {
		t.Fatalf("ListUsers failed: %v", err)
	}
	for _, user := range listed.Users {
		if strings.EqualFold(user.Email, email) {
			if user.ID != created.User.ID {
				t.Errorf("listed user ID = %s, want %s", user.ID, created.User.ID)
			}
			return
		}
	}
	t.Fatalf("user %s is missing from the IAM users of tenant %s (%d listed)", email, tenantID, len(listed.Users))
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
