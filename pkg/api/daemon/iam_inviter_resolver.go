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

package daemon

import (
	"context"
	"fmt"
	"strconv"

	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"

	platformservice "github.com/jeremyhahn/go-trusted-platform/pkg/platform/service"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
)

// ErrInviterIDNotUsable reports an IAM user whose canonical id is not a
// positive decimal, so it cannot be recorded as an invitation's inviter.
type ErrInviterIDNotUsable struct {
	ID string
}

func (e ErrInviterIDNotUsable) Error() string {
	return fmt.Sprintf("the inviter's IAM user id %q is not a positive decimal and cannot be recorded as the inviter", e.ID)
}

// inviterIAMLookup is the IAM surface the inviter resolver reads: a login
// email or a tenant-scoped username to its IAM user. It is declared here, at
// its one consumer, so the REST handlers' IAMClient contract stays as it is;
// restiam.QuicBaaSIAMAdapter satisfies it.
type inviterIAMLookup interface {
	GetUserByEmail(ctx context.Context, tenantID, email string) (*iamsdk.User, error)
	FindUserByUsername(ctx context.Context, tenantID, username string) (*iamsdk.User, error)
}

// iamInviterResolver reads IAM, not the platform-local user store, so the unclaimed /init admin and IAM-only system administrators resolve (#2362).
type iamInviterResolver struct {
	client   inviterIAMLookup
	tenantID string
	// callerTenant looks the inviter up in the caller's bound tenant when
	// there is one, with tenantID as the fallback.
	callerTenant bool
}

func newIAMInviterResolver(client inviterIAMLookup, tenantID string) *iamInviterResolver {
	return &iamInviterResolver{client: client, tenantID: tenantID}
}

// newCallerTenantInviterResolver resolves the inviter in the caller's own
// tenant, so a workspace administrator who exists only in that tenant
// resolves; an unbound caller (the Unix operator) is looked up in
// fallbackTenantID.
func newCallerTenantInviterResolver(client inviterIAMLookup, fallbackTenantID string) *iamInviterResolver {
	return &iamInviterResolver{client: client, tenantID: fallbackTenantID, callerTenant: true}
}

// GetByEmail looks the login email up in the resolver's IAM tenant (the
// caller's bound tenant for a caller-tenant resolver). An IAM
// not-found answers platformservice.ErrUserNotFound so the caller tries the
// next name; an id that is not a positive decimal answers
// ErrInviterIDNotUsable.
func (r *iamInviterResolver) GetByEmail(ctx context.Context, email string) (*entities.User, error) {
	return r.resolve(ctx, email, platformservice.ErrUserNotFound{Email: email}, r.client.GetUserByEmail)
}

// GetByUsername resolves a tenant-scoped username (the system admin's
// certificate subject is the bare username) to its IAM user through the
// SDK's User.FindByUsername.
func (r *iamInviterResolver) GetByUsername(ctx context.Context, username string) (*entities.User, error) {
	return r.resolve(ctx, username, platformservice.ErrUserNotFound{}, r.client.FindUserByUsername)
}

func (r *iamInviterResolver) resolve(
	ctx context.Context,
	key string,
	notFound platformservice.ErrUserNotFound,
	lookup func(ctx context.Context, tenantID, key string) (*iamsdk.User, error),
) (*entities.User, error) {
	tenantID := r.tenantID
	if r.callerTenant {
		if bound, ok := callerTenant(ctx); ok && bound != "" {
			tenantID = bound
		}
	}
	user, err := lookup(ctx, tenantID, key)
	if err != nil {
		if sdkerrors.IsNotFound(err) {
			return nil, notFound
		}
		return nil, fmt.Errorf("resolve the inviter in IAM: %w", err)
	}
	if user == nil {
		return nil, notFound
	}
	id, parseErr := strconv.ParseUint(user.ID, 10, 64)
	if parseErr != nil || id == 0 {
		return nil, ErrInviterIDNotUsable{ID: user.ID}
	}
	return &entities.User{ID: id, Email: user.Email}, nil
}
