// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package service

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
)

// An owner redemption whose Accept fails holds neither the tenant ownership
// nor the admin role: both are granted only once the redemption completes,
// and the IAM mirror before it carries no admin role (#3359).
func TestRegisterInvitedUser_NoOwnershipBeforeTheRedemptionCompletes(t *testing.T) {
	ctx := context.Background()
	invitation, err := entities.NewInitialAdminInvitation(
		"tenant-a", "owner@example.test", DefaultTenantOwnerRole, 999, 7*24*time.Hour, time.Now())
	require.NoError(t, err)
	mirror := &fakeIAMMirror{}
	svc, userService, invitationService := newMirroredInvitedRegistration(t, mirror, invitation)
	var saved []entities.User
	userService.ExpectedCalls = nil
	userService.On("GetByEmail", ctx, invitation.Email).Return(nil, ErrUserNotFound{Email: invitation.Email})
	userService.On("Save", ctx, mock.AnythingOfType("*entities.User")).
		Run(func(a mock.Arguments) { saved = append(saved, *a.Get(1).(*entities.User)) }).Return(nil)
	invitationService.On("Accept", ctx, invitation.Token, mock.AnythingOfType("uint64")).
		Return(ErrInvitationAlreadyAccepted{Token: invitation.Token})

	_, err = svc.RegisterInvitedUser(ctx, newTestUser(invitation.Email), invitation.Token)
	require.Error(t, err)

	require.Len(t, saved, 1)
	assert.False(t, saved[0].IsTenantOwner, "a half-finished redemption owns the tenant")
	assert.False(t, saved[0].HasRole(DefaultTenantOwnerRole), "a half-finished redemption holds the admin role")
	require.Len(t, mirror.calls, 1)
	assert.Empty(t, mirror.calls[0].Roles, "IAM got a role before the redemption completed")
}

// completionFixture is a tenant user service whose invitation 42 is pending
// or accepted by user 7, owner-flagged, and whose user 8 is a member.
func completionFixture(t *testing.T, status entities.InvitationStatus) (*TenantUserService, map[uint64]*entities.User) {
	t.Helper()
	ctx := context.Background()
	users := map[uint64]*entities.User{
		7: {ID: 7, Email: "a@x", TenantID: "t", IsTenantOwner: true, InvitationID: 42, InvitationIssuanceID: "now"},
		8: {ID: 8, Email: "b@x", TenantID: "t"},
	}
	userService := new(MockUserServicer)
	for id, u := range users {
		userService.On("Get", ctx, id).Return(u, nil)
	}
	userService.On("Save", ctx, mock.AnythingOfType("*entities.User")).Return(nil)
	invitations := new(MockInvitationServicer)
	invitations.On("GetByID", ctx, uint64(42)).Return(&entities.Invitation{
		ID: 42, Email: "a@x", TenantID: "t", IssuanceID: "now", InitialAdmin: true,
		Status: status, AcceptedByID: 7,
	}, nil)
	svc := NewTenantUserService(&TenantUserServiceConfig{
		Logger:            newTestLogger(),
		UserService:       userService,
		InvitationService: invitations,
		TenantManager:     new(MockTenantManager),
	}).(*TenantUserService)
	return svc, users
}

// IsTenantOwner and TransferOwnership read the completed state: an
// owner-flagged user whose redemption is not complete owns nothing and
// cannot hand the tenant over, nor take it over (#3359).
func TestTenantUserService_OwnershipNeedsACompletedRedemption(t *testing.T) {
	ctx := context.Background()

	svc, users := completionFixture(t, entities.InvitationStatusPending)
	owner, err := svc.IsTenantOwner(ctx, 7)
	require.NoError(t, err)
	assert.False(t, owner, "a half-finished redemption owns the tenant")
	require.ErrorAs(t, svc.TransferOwnership(ctx, 7, 8), new(ErrNotTenantOwner))
	assert.True(t, users[7].IsTenantOwner)
	assert.False(t, users[8].IsTenantOwner)

	svc, users = completionFixture(t, entities.InvitationStatusPending)
	users[8].IsTenantOwner = true
	users[7].IsTenantOwner = false
	require.ErrorAs(t, svc.TransferOwnership(ctx, 8, 7), new(ErrRedemptionUnfinished),
		"a half-finished redemption took the tenant over")

	svc, users = completionFixture(t, entities.InvitationStatusAccepted)
	owner, err = svc.IsTenantOwner(ctx, 7)
	require.NoError(t, err)
	assert.True(t, owner)
	require.NoError(t, svc.TransferOwnership(ctx, 7, 8))
	assert.False(t, users[7].IsTenantOwner)
	assert.True(t, users[8].IsTenantOwner)
}

// The IAM reconciliation mirrors an owner-flagged invited user with the
// owner's role only once its redemption is complete (#3359).
func TestIAMReconcile_OwnerRoleNeedsACompletedRedemption(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		status entities.InvitationStatus
		roles  []string
	}{
		"pending":  {status: entities.InvitationStatusPending, roles: nil},
		"accepted": {status: entities.InvitationStatusAccepted, roles: []string{DefaultTenantOwnerRole}},
	} {
		t.Run(name, func(t *testing.T) {
			user := reconcileUser(7, "t", "a@x", true)
			user.InvitationID, user.InvitationIssuanceID = 42, "now"
			invitations := new(MockInvitationServicer)
			invitations.On("GetByID", ctx, uint64(42)).Return(&entities.Invitation{
				ID: 42, Email: "a@x", TenantID: "t", IssuanceID: "now", Status: tc.status, AcceptedByID: 7,
			}, nil)
			f := newReconcileFixture(user)
			config := f.config()
			config.Invitations = invitations
			reconciler, err := NewIAMUserReconciler(config)
			require.NoError(t, err)

			_, err = reconciler.Reconcile(ctx)
			require.NoError(t, err)
			require.Len(t, f.mirror.calls, 1)
			assert.Equal(t, tc.roles, f.mirror.calls[0].Roles)
		})
	}
}
