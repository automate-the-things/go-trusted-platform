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
	"fmt"
	"strings"

	qberrors "github.com/jeremyhahn/go-quicbaas/pkg/errors"
	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"

	"github.com/jeremyhahn/go-trusted-platform/pkg/auth/iamuser"
)

// WorkspaceRoleResolver answers which roles a principal holds in a tenant
// by reading that tenant's go-quicbaas IAM user through the SDK. The login
// driver uses it to give a session landed in a workspace the workspace's
// roles, never the operating tenant's (#662).
//
// The principal is named by email, as the backbone names it and as the
// user mirror writes it. IAM stores the user's roles as canonical role IDs
// (built-in roles carry tenant-specific UUIDs), while the session guards
// check role names ("admin" for a workspace owner), so the resolver maps
// every stored reference to its role name through the tenant's role listing
// and refuses one the listing does not hold.
type WorkspaceRoleResolver struct {
	client IAMClient
}

// NewWorkspaceRoleResolver returns a resolver over the IAM client the IAM
// router and the user mirror use, so all three read the same tenant store.
func NewWorkspaceRoleResolver(client IAMClient) (*WorkspaceRoleResolver, error) {
	if client == nil {
		return nil, ErrRoleResolverClientMissing{}
	}
	return &WorkspaceRoleResolver{client: client}, nil
}

// Roles returns the role names subject holds in tenantID.
//
// A principal the IAM tenant does not hold has no roles there: that is an
// empty answer, not an error, because an invited member is mirrored only by
// the startup reconcile and must still be able to sign in as a member. A
// principal the tenant holds as an inactive account is refused with
// ErrWorkspaceAccountInactive, as Principal refuses it at refresh (#646).
// Any other failure is returned, so the caller refuses rather than guesses.
//
// Each stored role ID is named with GetRole (see roleNames); a transport
// that does not route GetRole is named from the tenant's role list instead.
//
// Only an active account is admitted (iamuser.RefusedLifecycle, the rule of
// go-quicbaas User.CanAuthenticate): a pending, suspended, locked, disabled
// or deleting account, an unknown lifecycle, and an account IAM reports with
// no lifecycle (whatever its status says) are refused before any role is
// named.
func (r *WorkspaceRoleResolver) Roles(ctx context.Context, tenantID, subject string) ([]string, error) {
	user, refused, err := r.workspaceUser(ctx, tenantID, subject)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, nil
	}
	if refused != "" {
		return nil, ErrWorkspaceAccountInactive{TenantID: tenantID, Subject: subject, Lifecycle: refused}
	}
	if len(user.Roles) == 0 {
		return nil, nil
	}
	return r.roleNames(ctx, tenantID, user.Roles)
}

// roleNames maps the role references IAM stores on a user to the role
// names the session guards check. Every reference resolves against the
// tenant's roles: it is looked up with GetRole (the role listing answers
// only its first page) and named by the role it finds; a reference GetRole
// does not find must be a role name the tenant's listing holds, and is
// otherwise refused, never guessed. A user with no roles costs no lookup. A
// transport that does not route GetRole answers with an unknown-method
// error; the references are then named from the tenant's role list, with
// the same refusals.
func (r *WorkspaceRoleResolver) roleNames(ctx context.Context, tenantID string, refs []string) ([]string, error) {
	out := make([]string, 0, len(refs))
	var listing *tenantRoleListing
	for _, ref := range refs {
		// Every reference is resolved against the tenant's roles, whatever
		// its shape: a role whose id is "admin" publishes its own name, not
		// "admin" (#1906 review).
		role, err := r.client.GetRole(ctx, tenantID, ref)
		switch {
		case err != nil && isUnknownMethod(err):
			return r.namesFromRoleList(ctx, tenantID, refs)
		case err == nil && role != nil:
			if strings.TrimSpace(role.Name) == "" {
				return nil, fmt.Errorf("iam: tenant %q role %q has no name", tenantID, ref)
			}
			out = append(out, role.Name)
		case isRoleNotFound(err) || (err == nil && role == nil):
			// Not a role id: the reference must name a role the tenant holds.
			if listing == nil {
				if listing, err = r.listTenantRoles(ctx, tenantID); err != nil {
					return nil, err
				}
			}
			if _, ok := listing.names[ref]; !ok {
				return nil, fmt.Errorf("iam: tenant %q holds no role %q", tenantID, ref)
			}
			out = append(out, ref)
		default:
			return nil, err
		}
	}
	return out, nil
}

// Principal returns the roles subject holds in tenantID's IAM tenant, and
// whether that tenant admits subject's account. Unlike Roles it tells a
// user IAM no longer admits from one with no roles, so a session refresh
// fails closed on the first (#646): a user IAM no longer holds, or holds in
// any lifecycle but active (pending, suspended, locked, disabled, deleting,
// unknown or none), is not found. It admits exactly whom Roles admits
// (refusedLifecycle), so a login and its refresh never disagree.
func (r *WorkspaceRoleResolver) Principal(ctx context.Context, tenantID, subject string) ([]string, bool, error) {
	user, refused, err := r.workspaceUser(ctx, tenantID, subject)
	if err != nil {
		return nil, false, err
	}
	if user == nil || refused != "" {
		return nil, false, nil
	}
	roles, err := r.roleNames(ctx, tenantID, user.Roles)
	if err != nil {
		return nil, false, err
	}
	return roles, true, nil
}

// workspaceUser reads subject's user in tenantID and the lifecycle that
// refuses it ("" when the account is admitted). It is the one lifecycle
// check Roles and Principal share. A user the tenant does not hold is a nil
// user, not an error; any other lookup failure is returned.
func (r *WorkspaceRoleResolver) workspaceUser(ctx context.Context, tenantID, subject string) (*iamsdk.User, string, error) {
	user, err := r.userByEmail(ctx, tenantID, subject)
	if sdkerrors.IsNotFound(err) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	if user == nil {
		return nil, "", nil
	}
	return user, refusedLifecycle(user), nil
}

// refusedLifecycle names the state that refuses user its workspace roles,
// or "" when the account is admitted. It is iamuser.RefusedLifecycle, the
// one rule login, refresh and mTLS share: only lifecycle "active" is
// admitted; pending and an empty lifecycle are refused.
func refusedLifecycle(user *iamsdk.User) string {
	return iamuser.RefusedLifecycle(user)
}

// userByEmail reads the tenant's user named by email. The pinned SDK's
// embedded transport has no User/GetByEmail, so on it the lookup falls back
// to the tenant's user listing (see iamuser.Find).
func (r *WorkspaceRoleResolver) userByEmail(ctx context.Context, tenantID, email string) (*iamsdk.User, error) {
	return iamuser.Find(ctx,
		func(ctx context.Context) (*iamsdk.User, error) {
			return r.client.GetUserByEmail(ctx, tenantID, email)
		},
		func(ctx context.Context, req *iamsdk.ListUsersRequest) (*iamsdk.ListUsersResponse, error) {
			return r.client.ListUsers(ctx, tenantID, req)
		},
		iamuser.ByEmail(email))
}

// isRoleNotFound reports whether a GetRole error means the role does not
// exist. The SDK transports answer a missing role with the SDK not-found
// error; the embedded transport passes the server's iam.ErrRoleNotFound (a
// go-quicbaas pkg/errors QBError with code ErrNotFound) through unchanged.
func isRoleNotFound(err error) bool {
	return sdkerrors.IsNotFound(err) || qberrors.IsNotFound(err)
}

// namesFromRoleList names refs from the tenant's role list for a transport
// without GetRole. Every reference resolves against that list: a role ID is
// named by its role, a role name must be one the tenant holds, and anything
// else is refused, as roleNames refuses it.
func (r *WorkspaceRoleResolver) namesFromRoleList(ctx context.Context, tenantID string, refs []string) ([]string, error) {
	listing, err := r.listTenantRoles(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(refs))
	for _, ref := range refs {
		if name, ok := listing.namesByID[ref]; ok {
			if strings.TrimSpace(name) == "" {
				return nil, fmt.Errorf("iam: tenant %q role %q has no name", tenantID, ref)
			}
			out = append(out, name)
			continue
		}
		if _, ok := listing.names[ref]; ok {
			out = append(out, ref)
			continue
		}
		return nil, fmt.Errorf("iam: tenant %q holds no role %q", tenantID, ref)
	}
	return out, nil
}

// listTenantRoles reads every role tenantID holds, system roles included, and
// maps each role's ID to its name. It pages the way tenantRoleIDs does.
func (r *WorkspaceRoleResolver) listTenantRoles(ctx context.Context, tenantID string) (*tenantRoleListing, error) {
	listing := &tenantRoleListing{namesByID: make(map[string]string), names: make(map[string]struct{})}
	req := &iamsdk.ListRolesRequest{PageSize: rolesPageSize, IncludeSystem: true}
	for {
		resp, err := r.client.ListRoles(ctx, tenantID, req)
		if err != nil {
			return nil, err
		}
		if resp == nil {
			return listing, nil
		}
		for _, role := range resp.Roles {
			listing.namesByID[role.ID] = role.Name
			if strings.TrimSpace(role.Name) != "" {
				listing.names[role.Name] = struct{}{}
			}
		}
		next := resp.Pagination.NextPageToken
		if !resp.Pagination.HasMore || next == "" || next == req.PageToken {
			return listing, nil
		}
		req.PageToken = next
	}
}

// tenantRoleListing is a tenant's full role listing: each role's name by id, and
// the set of role names.
type tenantRoleListing struct {
	namesByID map[string]string
	names     map[string]struct{}
}
