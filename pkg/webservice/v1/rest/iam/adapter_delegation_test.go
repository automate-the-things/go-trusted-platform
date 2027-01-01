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
	"testing"
	"time"

	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// cov964PEP records the check request and answers with resp.
type cov964PEP struct {
	iamsdk.PEPClient
	checked *iamsdk.CheckRequest
	resp    *iamsdk.CheckResponse
}

func (p *cov964PEP) Check(_ context.Context, req *iamsdk.CheckRequest) (*iamsdk.CheckResponse, error) {
	p.checked = req
	return p.resp, nil
}

// TestCov964Adapter_DelegatesUserGroupRoleApp checks that every pass-through
// adapter call reaches the matching SDK client and returns its result, and
// that the SDK's typed not-found error reaches the caller unchanged.
func TestCov964Adapter_DelegatesUserGroupRoleApp(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name   string
		call   func(a *QuicBaaSIAMAdapter, c *cov964Client) (any, error)
		want   func(c *cov964Client) any
		kind   string
		absent func(a *QuicBaaSIAMAdapter) error
	}{
		{
			name: "GetUser",
			call: func(a *QuicBaaSIAMAdapter, _ *cov964Client) (any, error) { return a.GetUser(ctx, "tenant-a", "user-1") },
			want: func(c *cov964Client) any { return c.users.users["user-1"] },
			kind: "user",
			absent: func(a *QuicBaaSIAMAdapter) error {
				_, err := a.GetUser(ctx, "tenant-a", "missing")
				return err
			},
		},
		{
			name: "GetUserByEmail",
			call: func(a *QuicBaaSIAMAdapter, _ *cov964Client) (any, error) {
				return a.GetUserByEmail(ctx, "tenant-a", "ada@example.com")
			},
			want: func(c *cov964Client) any { return c.users.users["user-1"] },
			kind: "user",
			absent: func(a *QuicBaaSIAMAdapter) error {
				_, err := a.GetUserByEmail(ctx, "tenant-a", "missing")
				return err
			},
		},
		{
			name: "UpdateUser",
			call: func(a *QuicBaaSIAMAdapter, _ *cov964Client) (any, error) {
				return a.UpdateUser(ctx, "tenant-a", "user-1", &iamsdk.UpdateUserRequest{})
			},
			want: func(c *cov964Client) any { return c.users.users["user-1"] },
			kind: "user",
			absent: func(a *QuicBaaSIAMAdapter) error {
				_, err := a.UpdateUser(ctx, "tenant-a", "missing", &iamsdk.UpdateUserRequest{})
				return err
			},
		},
		{
			name: "GetGroup",
			call: func(a *QuicBaaSIAMAdapter, _ *cov964Client) (any, error) {
				return a.GetGroup(ctx, "tenant-a", "group-1")
			},
			want: func(c *cov964Client) any { return c.groups.groups["group-1"] },
			kind: "group",
			absent: func(a *QuicBaaSIAMAdapter) error {
				_, err := a.GetGroup(ctx, "tenant-a", "missing")
				return err
			},
		},
		{
			name: "UpdateGroup",
			call: func(a *QuicBaaSIAMAdapter, _ *cov964Client) (any, error) {
				return a.UpdateGroup(ctx, "tenant-a", "group-1", &iamsdk.UpdateGroupRequest{})
			},
			want: func(c *cov964Client) any { return c.groups.groups["group-1"] },
			kind: "group",
			absent: func(a *QuicBaaSIAMAdapter) error {
				_, err := a.UpdateGroup(ctx, "tenant-a", "missing", &iamsdk.UpdateGroupRequest{})
				return err
			},
		},
		{
			name: "GetRole",
			call: func(a *QuicBaaSIAMAdapter, _ *cov964Client) (any, error) { return a.GetRole(ctx, "tenant-a", "role-1") },
			want: func(c *cov964Client) any { return c.roles.roles["role-1"] },
			kind: "role",
			absent: func(a *QuicBaaSIAMAdapter) error {
				_, err := a.GetRole(ctx, "tenant-a", "missing")
				return err
			},
		},
		{
			name: "UpdateRole",
			call: func(a *QuicBaaSIAMAdapter, _ *cov964Client) (any, error) {
				return a.UpdateRole(ctx, "tenant-a", "role-1", &iamsdk.UpdateRoleRequest{})
			},
			want: func(c *cov964Client) any { return c.roles.roles["role-1"] },
			kind: "role",
			absent: func(a *QuicBaaSIAMAdapter) error {
				_, err := a.UpdateRole(ctx, "tenant-a", "missing", &iamsdk.UpdateRoleRequest{})
				return err
			},
		},
		{
			name: "GetApp",
			call: func(a *QuicBaaSIAMAdapter, _ *cov964Client) (any, error) {
				return a.GetApp(ctx, "tenant-a", "client-1")
			},
			want: func(c *cov964Client) any { return c.apps.apps["client-1"] },
			kind: "app",
			absent: func(a *QuicBaaSIAMAdapter) error {
				_, err := a.GetApp(ctx, "tenant-a", "missing")
				return err
			},
		},
		{
			name: "UpdateApp",
			call: func(a *QuicBaaSIAMAdapter, _ *cov964Client) (any, error) {
				return a.UpdateApp(ctx, "tenant-a", "client-1", &iamsdk.UpdateAppRequest{})
			},
			want: func(c *cov964Client) any { return c.apps.apps["client-1"] },
			kind: "app",
			absent: func(a *QuicBaaSIAMAdapter) error {
				_, err := a.UpdateApp(ctx, "tenant-a", "missing", &iamsdk.UpdateAppRequest{})
				return err
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := cov964NewClient()
			adapter := NewQuicBaaSIAMAdapter(client)

			got, err := tt.call(adapter, client)
			require.NoError(t, err)
			assert.Same(t, tt.want(client), got)

			if tt.kind == "app" {
				// An ID the tenant does not list and the Get misses answers
				// the adapter's own miss (#3404, #3416).
				cov964RequireAppNotFound(t, tt.absent(adapter), "missing")
			} else {
				cov964RequireNotFound(t, tt.absent(adapter), tt.kind, "missing")
			}
		})
	}
}

// TestCov964Adapter_CreatesListsAndDeletes checks the create, list and
// delete pass-through calls change the SDK store and report what it holds.
func TestCov964Adapter_CreatesListsAndDeletes(t *testing.T) {
	ctx := context.Background()
	client := cov964NewClient()
	adapter := NewQuicBaaSIAMAdapter(client)

	listReq := &iamsdk.ListUsersRequest{}
	users, err := adapter.ListUsers(ctx, "tenant-a", listReq)
	require.NoError(t, err)
	assert.Same(t, listReq, client.users.listed)
	require.Len(t, users.Users, 1)
	assert.Equal(t, "user-1", users.Users[0].ID)
	require.NoError(t, adapter.DeleteUser(ctx, "tenant-a", "user-1"))
	cov964RequireNotFound(t, adapter.DeleteUser(ctx, "tenant-a", "user-1"), "user", "user-1")

	group, err := adapter.CreateGroup(ctx, "tenant-a", &iamsdk.CreateGroupRequest{})
	require.NoError(t, err)
	assert.Equal(t, "tenant-a", group.TenantID)
	groups, err := adapter.ListGroups(ctx, "tenant-a", &iamsdk.ListGroupsRequest{})
	require.NoError(t, err)
	assert.Len(t, groups.Groups, 2)
	require.NoError(t, adapter.AddGroupMember(ctx, "tenant-a", "group-1", "user-9"))
	assert.Equal(t, []string{"user-9"}, client.groups.members["group-1"])
	cov964RequireNotFound(t, adapter.AddGroupMember(ctx, "tenant-a", "missing", "user-9"), "group", "missing")
	require.NoError(t, adapter.RemoveGroupMember(ctx, "tenant-a", "group-1", "user-9"))
	assert.Empty(t, client.groups.members["group-1"])
	cov964RequireNotFound(t, adapter.RemoveGroupMember(ctx, "tenant-a", "group-1", "user-9"), "member", "user-9")
	require.NoError(t, adapter.DeleteGroup(ctx, "tenant-a", "group-1"))
	cov964RequireNotFound(t, adapter.DeleteGroup(ctx, "tenant-a", "group-1"), "group", "group-1")

	role, err := adapter.CreateRole(ctx, "tenant-a", &iamsdk.CreateRoleRequest{})
	require.NoError(t, err)
	assert.Equal(t, "role-new", role.ID)
	roles, err := adapter.ListRoles(ctx, "tenant-a", &iamsdk.ListRolesRequest{})
	require.NoError(t, err)
	assert.Len(t, roles.Roles, 2)
	require.NoError(t, adapter.DeleteRole(ctx, "tenant-a", "role-1"))
	cov964RequireNotFound(t, adapter.DeleteRole(ctx, "tenant-a", "role-1"), "role", "role-1")

	app, err := adapter.RegisterApp(ctx, "tenant-a", &iamsdk.RegisterAppRequest{})
	require.NoError(t, err)
	assert.Equal(t, "client-new", app.ClientID)
	require.NoError(t, adapter.DeleteApp(ctx, "tenant-a", "client-new"))
	cov964RequireAppNotFound(t, adapter.DeleteApp(ctx, "tenant-a", "client-new"), "client-new")
}

func TestCov964Adapter_ListApps(t *testing.T) {
	client := cov964NewClient()
	adapter := NewQuicBaaSIAMAdapter(client)

	resp, err := adapter.ListApps(context.Background(), "tenant-a", 0, 0)

	require.NoError(t, err)
	require.Len(t, resp.Apps, 1)
	app := resp.Apps[0]
	assert.Equal(t, "client-1", app.ClientID)
	assert.Equal(t, "tenant-a", app.TenantID)
	assert.Equal(t, "portal", app.Name)
	assert.Equal(t, []string{"https://portal.example.com/cb"}, app.RedirectURIs)
	assert.Equal(t, []string{"client_credentials"}, app.GrantTypes)
	require.NotNil(t, app.CreatedAt)
	require.NotNil(t, app.UpdatedAt)
	assert.Equal(t, time.Unix(1700000100, 0).UTC(), *app.UpdatedAt)

	client.apps.err = cov964Unavailable{}
	_, err = adapter.ListApps(context.Background(), "tenant-a", 0, 0)
	assert.ErrorIs(t, err, cov964Unavailable{})
}

func TestCov964Adapter_RotateAppSecret(t *testing.T) {
	ctx := context.Background()
	client := cov964NewClient()
	adapter := NewQuicBaaSIAMAdapter(client)

	resp, err := adapter.RotateAppSecret(ctx, "tenant-a", "client-1")
	require.NoError(t, err)
	assert.Equal(t, &RotateSecretResponse{ClientID: "client-1", Name: "portal", ClientSecret: "rotated-secret"}, resp)

	_, err = adapter.RotateAppSecret(ctx, "tenant-a", "missing")
	cov964RequireAppNotFound(t, err, "missing")
}

func TestCov964PEPAdapter_Check(t *testing.T) {
	pep := &cov964PEP{resp: &iamsdk.CheckResponse{Allowed: true, MatchedPolicy: "read-only"}}
	req := &iamsdk.CheckRequest{Action: "iam:get"}

	resp, err := NewQuicBaaSPEPAdapter(pep).Check(context.Background(), req)

	require.NoError(t, err)
	assert.Same(t, req, pep.checked)
	assert.Same(t, pep.resp, resp)
}
