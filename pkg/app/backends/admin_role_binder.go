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

package backends

import (
	"context"
	"fmt"
	"slices"

	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"

	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
	restiam "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/iam"
)

// iamAdminRoleBinder binds the admin role to a user through the QuicBaaS
// IAM SDK, creating the user when it does not exist yet.
type iamAdminRoleBinder struct {
	iam iamsdk.Client
	// email is the configured firstboot admin email (app AdminEmail). It
	// is sent when the binder has to create the user: the pinned SDK gRPC
	// transport refuses a User Create without an email.
	email string
}

// BindAdminRole makes username in tenantID hold the tenant's admin role. It
// is idempotent: a user already holding the role is left unchanged.
func (b *iamAdminRoleBinder) BindAdminRole(ctx context.Context, tenantID, username string) error {
	roleID, err := restiam.ResolveRoleID(ctx, b.iam.Role(), tenantID, common.ROLE_ADMIN)
	if err != nil {
		return fmt.Errorf("resolve the %q role in tenant %q: %w", common.ROLE_ADMIN, tenantID, err)
	}
	user, err := b.findUser(ctx, tenantID, username)
	if err != nil {
		return fmt.Errorf("find user %q in tenant %q: %w", username, tenantID, err)
	}
	if user == nil {
		req := &iamsdk.CreateUserRequest{Username: username, Email: b.email, Roles: []string{roleID}}
		if _, err := b.iam.User().Create(ctx, tenantID, req); err != nil {
			return fmt.Errorf("create user %q in tenant %q with role %q: %w", username, tenantID, roleID, err)
		}
		return nil
	}
	if slices.Contains(user.Roles, roleID) {
		return nil
	}
	if err := b.iam.User().AssignRole(ctx, tenantID, user.ID, roleID); err != nil {
		return fmt.Errorf("assign role %q to user %q in tenant %q: %w", roleID, username, tenantID, err)
	}
	return nil
}

// adminBinderUserPageSize is the page size findUser asks User().List for.
const adminBinderUserPageSize = 100

// findUser returns the tenant's user named username, or nil when the tenant
// has none. It scans User().List page by page and stops at the first match:
// the pinned go-quicbaas gRPC transport dispatches List but not
// FindByUsername, and the remote backend reaches IAM over that transport.
// A failing page returns its error, and a full page with no next-page
// token fails closed: the listing may hide the user, and creating it again
// would be a duplicate.
func (b *iamAdminRoleBinder) findUser(ctx context.Context, tenantID, username string) (*iamsdk.User, error) {
	req := &iamsdk.ListUsersRequest{PageSize: adminBinderUserPageSize}
	seen := map[string]bool{}
	for {
		resp, err := b.iam.User().List(ctx, tenantID, req)
		if err != nil {
			return nil, err
		}
		if resp == nil {
			return nil, nil
		}
		for i := range resp.Users {
			if resp.Users[i].Username == username {
				return &resp.Users[i], nil
			}
		}
		next := resp.Pagination.NextPageToken
		if next == "" && len(resp.Users) >= adminBinderUserPageSize {
			return nil, sdkerrors.NewUnavailable("iam.User.List",
				"the user listing of tenant "+tenantID+" was truncated at a full page with no next-page token; cannot tell whether user "+username+" exists")
		}
		if next == "" || seen[next] {
			return nil, nil
		}
		seen[next] = true
		req = &iamsdk.ListUsersRequest{PageSize: adminBinderUserPageSize, PageToken: next}
	}
}
