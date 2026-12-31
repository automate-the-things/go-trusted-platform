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
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/test/integration/helpers"
)

// tenantCaller is one transport's administrator of one tenant.
type tenantCaller struct {
	newAdapter func() IAMCommands
	// refused reports whether an error is the transport's typed cross-tenant
	// refusal.
	refused func(error) bool
}

// systemTenantCallers are the administrators of the system tenant: the local
// operator (CLI, Unix) and the harness admin credential.
func systemTenantCallers() map[string]tenantCaller {
	return map[string]tenantCaller{
		"CLI":  {func() IAMCommands { return NewCLIAdapter() }, isCLIPermissionDenied},
		"Unix": {func() IAMCommands { return NewUnixAdapter() }, isGRPCPermissionDenied},
		"REST": {func() IAMCommands { return NewRESTAdapter() }, isRESTForbidden},
		"gRPC": {func() IAMCommands { return NewGRPCAdapter() }, isGRPCPermissionDenied},
		"QUIC": {func() IAMCommands { return NewQUICAdapter() }, isQUICPermissionDenied},
		"MCP":  {func() IAMCommands { return NewMCPAdapter() }, isMCPPermissionDenied},
	}
}

// otherTenantCallers are the administrators of helpers.ForeignTenantID. The
// CLI and the Unix socket are the local operator, who acts in the system
// tenant, so they are not among them.
func otherTenantCallers() map[string]tenantCaller {
	return map[string]tenantCaller{
		"REST": {func() IAMCommands { return newTenantRESTAdapter() }, isRESTForbidden},
		"gRPC": {func() IAMCommands { return newTenantGRPCAdapter() }, isGRPCPermissionDenied},
		"QUIC": {func() IAMCommands { return newTenantQUICAdapter() }, isQUICPermissionDenied},
		"MCP":  {func() IAMCommands { return newTenantMCPAdapter() }, isMCPPermissionDenied},
	}
}

// newTenantRESTAdapter is NewRESTAdapter with the ForeignTenantID credential.
func newTenantRESTAdapter() *RESTAdapter {
	adapter := NewRESTAdapter()
	adapter.client = helpers.NewTenantHTTPClient(30 * time.Second)
	return adapter
}

// newTenantGRPCAdapter is NewGRPCAdapter with the ForeignTenantID credential.
func newTenantGRPCAdapter() *GRPCAdapter {
	adapter := NewGRPCAdapter()
	adapter.tlsConfig = helpers.TenantTLSConfig()
	return adapter
}

// newTenantQUICAdapter is NewQUICAdapter with the ForeignTenantID credential
// and no token, so the certificate alone names the caller's tenant.
func newTenantQUICAdapter() *QUICAdapter {
	adapter := NewQUICAdapter()
	adapter.tlsConfig = helpers.TenantQUICTLSConfig()
	adapter.token = ""
	return adapter
}

// newTenantMCPAdapter is NewMCPAdapter with the ForeignTenantID credential.
func newTenantMCPAdapter() *MCPAdapter {
	adapter := NewMCPAdapter()
	adapter.client = helpers.NewTenantHTTPClient(30 * time.Second)
	return adapter
}

// TestIAMTwoTenants_MultiProtocol asserts that a tenant's users and roles are
// administered from inside that tenant on every transport: an administrator of
// one tenant is served in it and refused in the other, in both directions, and
// a refused request changes nothing.
func TestIAMTwoTenants_MultiProtocol(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	ensureOtherTenant(t, ctx)

	systemAdmin := setUpCaller(t, ctx, "Unix", NewUnixAdapter())
	otherAdmin := setUpCaller(t, ctx, "gRPC", newTenantGRPCAdapter())

	directions := []struct {
		name        string
		callers     map[string]tenantCaller
		own, target string
		// targetAdmin administers target and reads what a refusal left.
		targetAdmin IAMCommands
	}{
		{"SystemTenant", systemTenantCallers(), helpers.HarnessTenantID, helpers.ForeignTenantID, otherAdmin},
		{"OtherTenant", otherTenantCallers(), helpers.ForeignTenantID, helpers.HarnessTenantID, systemAdmin},
	}
	for _, direction := range directions {
		for name, caller := range direction.callers {
			t.Run(direction.name+"/"+name, func(t *testing.T) {
				adapter := setUpCaller(t, ctx, name, caller.newAdapter())
				t.Run("ServedInItsOwnTenant", func(t *testing.T) {
					user := createTenantUser(t, ctx, adapter, direction.own)
					requireUserUnchanged(t, ctx, adapter, user)
				})
				t.Run("RefusedInAnotherTenant", func(t *testing.T) {
					user := createTenantUser(t, ctx, direction.targetAdmin, direction.target)
					refusedEmail := requireAccountsRefused(t, ctx, adapter, user, caller.refused)
					requireUserUnchanged(t, ctx, direction.targetAdmin, user)
					requireNoUser(t, ctx, direction.targetAdmin, direction.target, refusedEmail)
				})
			})
		}
	}
}

// ensureOtherTenant creates the IAM tenant helpers.ForeignTenantID as the local
// operator. A tenant left by an earlier run is reused; it is deleted again only
// when this run created it.
func ensureOtherTenant(t *testing.T, ctx context.Context) {
	t.Helper()

	operator := NewUnixAdapter()
	helpers.RequireAdapterSetup(t, "iam", "Unix", operator.Setup(ctx))
	t.Cleanup(func() { _ = operator.Teardown(context.Background()) })

	_, err := operator.client.CreateTenant(ctx, &pb.CreateIAMTenantRequest{
		Id: helpers.ForeignTenantID, Name: helpers.ForeignTenantID,
	})
	if status.Code(err) == codes.AlreadyExists {
		return
	}
	if err != nil {
		t.Fatalf("the operator creates tenant %s: %v", helpers.ForeignTenantID, err)
	}
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, err := operator.client.DeleteTenant(cleanupCtx, &pb.DeleteIAMTenantRequest{TenantId: helpers.ForeignTenantID}); err != nil {
			t.Errorf("the operator deletes tenant %s: %v", helpers.ForeignTenantID, err)
		}
	})
}

// setUpCaller connects adapter and disconnects it when the test ends.
func setUpCaller(t *testing.T, ctx context.Context, name string, adapter IAMCommands) IAMCommands {
	t.Helper()

	helpers.RequireAdapterSetup(t, "iam", name, adapter.Setup(ctx))
	t.Cleanup(func() { _ = adapter.Teardown(context.Background()) })
	return adapter
}

// createTenantUser creates a user in tenantID as admin, an administrator of
// that tenant, and deletes it when the test ends.
func createTenantUser(t *testing.T, ctx context.Context, admin IAMCommands, tenantID string) *User {
	t.Helper()

	created, err := admin.CreateUser(ctx, CreateUserOptions{
		TenantID: tenantID,
		Email:    GenerateTestEmail("two-tenants-" + uuid.New().String()[:8]),
		Name:     "Two Tenants User",
	})
	if err != nil {
		t.Fatalf("an administrator of tenant %s creates a user in it: %v", tenantID, err)
	}
	if created.User == nil || created.User.ID == "" {
		t.Fatalf("creating a user in tenant %s returned no user", tenantID)
	}
	user := *created.User
	user.TenantID = tenantID
	deleteTenantUserAtEnd(t, admin, tenantID, user.ID)
	return &user
}

// requireUserUnchanged asserts admin reads user as it was created.
func requireUserUnchanged(t *testing.T, ctx context.Context, admin IAMCommands, user *User) {
	t.Helper()

	got, err := admin.GetUser(ctx, GetUserOptions{TenantID: user.TenantID, UserID: user.ID})
	if err != nil {
		t.Fatalf("an administrator of tenant %s reads user %s: %v", user.TenantID, user.ID, err)
	}
	if got.User == nil {
		t.Fatalf("reading user %s in tenant %s returned no user", user.ID, user.TenantID)
	}
	if got.User.Email != user.Email || got.User.Name != user.Name {
		t.Fatalf("user %s in tenant %s = (%s, %s), want (%s, %s)",
			user.ID, user.TenantID, got.User.Email, got.User.Name, user.Email, user.Name)
	}
}

// requireAccountsRefused calls every user and role verb on the tenant of user
// as a caller of another tenant and asserts each gives the transport's typed
// refusal. It returns the address of the user it asked to create.
func requireAccountsRefused(t *testing.T, ctx context.Context, caller IAMCommands, user *User, refused func(error) bool) string {
	t.Helper()

	refusedEmail := GenerateTestEmail("refused-" + uuid.New().String()[:8])
	tenantID := user.TenantID
	roleID := GenerateTestRoleID("two-tenants-" + uuid.New().String()[:8])
	verbs := []struct {
		name string
		call func() error
	}{
		{"CreateUser", func() error {
			_, err := caller.CreateUser(ctx, CreateUserOptions{
				TenantID: tenantID, Email: refusedEmail, Name: "Refused User",
			})
			return err
		}},
		{"GetUser", func() error {
			_, err := caller.GetUser(ctx, GetUserOptions{TenantID: tenantID, UserID: user.ID})
			return err
		}},
		{"UpdateUser", func() error {
			_, err := caller.UpdateUser(ctx, UpdateUserOptions{TenantID: tenantID, UserID: user.ID, Name: "Refused Name"})
			return err
		}},
		{"ListUsers", func() error {
			_, err := caller.ListUsers(ctx, ListUsersOptions{TenantID: tenantID, Limit: 10})
			return err
		}},
		{"DeleteUser", func() error {
			_, err := caller.DeleteUser(ctx, DeleteUserOptions{TenantID: tenantID, UserID: user.ID})
			return err
		}},
		{"AssignRole", func() error {
			_, err := caller.AssignRole(ctx, AssignRoleOptions{TenantID: tenantID, UserID: user.ID, RoleID: tenantOwnerRole})
			return err
		}},
		{"RevokeRole", func() error {
			_, err := caller.RevokeRole(ctx, RevokeRoleOptions{TenantID: tenantID, UserID: user.ID, RoleID: tenantOwnerRole})
			return err
		}},
		{"CreateRole", func() error {
			_, err := caller.CreateRole(ctx, CreateRoleOptions{
				TenantID: tenantID, ID: roleID, Name: "Refused Role", Permissions: []string{permSecretsRead},
			})
			return err
		}},
		{"GetRole", func() error {
			_, err := caller.GetRole(ctx, GetRoleOptions{TenantID: tenantID, RoleID: roleID})
			return err
		}},
		{"UpdateRole", func() error {
			_, err := caller.UpdateRole(ctx, UpdateRoleOptions{
				TenantID: tenantID, RoleID: roleID, Name: "Refused Role", Permissions: []string{permSecretsRead},
			})
			return err
		}},
		{"ListRoles", func() error {
			_, err := caller.ListRoles(ctx, ListRolesOptions{TenantID: tenantID, Limit: 10})
			return err
		}},
		{"DeleteRole", func() error {
			_, err := caller.DeleteRole(ctx, DeleteRoleOptions{TenantID: tenantID, RoleID: roleID})
			return err
		}},
	}
	for _, verb := range verbs {
		err := verb.call()
		if err == nil {
			t.Errorf("%s on tenant %s was served to a caller of another tenant", verb.name, tenantID)
			continue
		}
		if !refused(err) {
			t.Errorf("%s on tenant %s: want the cross-tenant refusal, got %v", verb.name, tenantID, err)
		}
	}
	return refusedEmail
}

// requireNoUser asserts tenantID holds no user with the address email. The user
// list alone cannot show that: it is one page, the system tenant holds more
// users than a page, and the harness's embedded IAM ignores the e-mail filter.
// An address is unique within a tenant, so admin, an administrator of tenantID,
// creates a user with it, which succeeds only while no user has it. A second
// create of the same user must be refused: that shows the first one would have
// been refused too, had the address been taken.
func requireNoUser(t *testing.T, ctx context.Context, admin IAMCommands, tenantID, email string) {
	t.Helper()

	listed, err := admin.ListUsers(ctx, ListUsersOptions{TenantID: tenantID, Email: email, Limit: 100})
	if err != nil {
		t.Fatalf("an administrator of tenant %s lists its users: %v", tenantID, err)
	}
	for _, user := range listed.Users {
		if strings.EqualFold(user.Email, email) {
			t.Fatalf("a refused create left user %s in tenant %s", email, tenantID)
		}
	}

	claim := CreateUserOptions{TenantID: tenantID, Email: email, Name: "Address Claim"}
	claimed, err := admin.CreateUser(ctx, claim)
	if err != nil {
		t.Fatalf("the address %s is not free in tenant %s after a refused create: %v", email, tenantID, err)
	}
	if claimed.User == nil || claimed.User.ID == "" {
		t.Fatalf("creating user %s in tenant %s returned no user", email, tenantID)
	}
	deleteTenantUserAtEnd(t, admin, tenantID, claimed.User.ID)

	if again, err := admin.CreateUser(ctx, claim); err == nil {
		if again.User != nil {
			deleteTenantUserAtEnd(t, admin, tenantID, again.User.ID)
		}
		t.Fatalf("tenant %s accepted the address %s twice, so a create does not show whether it is free", tenantID, email)
	}
}

// deleteTenantUserAtEnd deletes a user of tenantID as admin when the test ends.
func deleteTenantUserAtEnd(t *testing.T, admin IAMCommands, tenantID, userID string) {
	t.Helper()

	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, err := admin.DeleteUser(cleanupCtx, DeleteUserOptions{TenantID: tenantID, UserID: userID}); err != nil {
			t.Logf("deleting user %s in tenant %s failed: %v", userID, tenantID, err)
		}
	})
}
