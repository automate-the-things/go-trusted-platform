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
}

// BindAdminRole makes username in tenantID hold the tenant's admin role. It
// is idempotent: a user already holding the role is left unchanged.
func (b *iamAdminRoleBinder) BindAdminRole(ctx context.Context, tenantID, username string) error {
	roleID, err := restiam.ResolveRoleID(ctx, b.iam.Role(), tenantID, common.ROLE_ADMIN)
	if err != nil {
		return fmt.Errorf("resolve the %q role in tenant %q: %w", common.ROLE_ADMIN, tenantID, err)
	}
	user, err := b.iam.User().FindByUsername(ctx, tenantID, username)
	if err != nil && !sdkerrors.IsNotFound(err) {
		return fmt.Errorf("find user %q in tenant %q: %w", username, tenantID, err)
	}
	if err != nil || user == nil {
		req := &iamsdk.CreateUserRequest{Username: username, Roles: []string{roleID}}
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
