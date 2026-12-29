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

package service

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant"
)

// mirroredUser records one MirrorUser call.
type mirroredUser struct {
	TenantID string
	Email    string
	Roles    []string
}

// fakeIAMMirror records MirrorUser calls and fails for the emails in failFor.
type fakeIAMMirror struct {
	mu      sync.Mutex
	calls   []mirroredUser
	failFor map[string]error
	undone  []string
}

// MirrorInvitedUser records the call like MirrorUser and returns an undo
// that records the email it undid.
func (f *fakeIAMMirror) MirrorInvitedUser(
	_ context.Context, tenantID, email, _ string, roles []string,
) (func(context.Context) error, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, mirroredUser{TenantID: tenantID, Email: email, Roles: roles})
	if err := f.failFor[email]; err != nil {
		return nil, err
	}
	return func(context.Context) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.undone = append(f.undone, email)
		return nil
	}, nil
}

func (f *fakeIAMMirror) MirrorUser(_ context.Context, tenantID, email, _ string, roles []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, mirroredUser{TenantID: tenantID, Email: email, Roles: roles})
	return f.failFor[email]
}

// newMirroredRegistration wires a real TenantUserService over mocks with the
// given mirror, and primes the mocks for a registration that reaches the
// mirror step.
func newMirroredRegistration(
	t *testing.T,
	mirror IAMUserMirror,
	user *entities.User,
	tenantID string,
) (*TenantUserService, *MockUserServicer, *MockTenantManager) {
	t.Helper()
	ctx := context.Background()
	userService := new(MockUserServicer)
	tenantManager := new(MockTenantManager)

	svc := NewTenantUserService(&TenantUserServiceConfig{
		Logger:            newTestLogger(),
		UserService:       userService,
		InvitationService: new(MockInvitationServicer),
		TenantManager:     tenantManager,
		TokenIssuer:       new(MockTokenIssuer),
		IAMMirror:         mirror,
	}).(*TenantUserService)

	userService.On("GetByEmail", ctx, user.Email).Return(nil, ErrUserNotFound{Email: user.Email})
	tenantManager.On("CreateTenant", ctx, mock.AnythingOfType("*tenant.CreateTenantRequest")).
		Return(&tenant.TenantEntity{ID: tenantID, Name: tenantID}, nil)
	userService.On("Save", ctx, mock.AnythingOfType("*entities.User")).Return(nil)

	return svc, userService, tenantManager
}

func TestRegisterNewUser_MirrorsOwnerWithOwnerRole(t *testing.T) {
	mirror := &fakeIAMMirror{}
	user := newTestUser("owner@example.com")
	svc, userService, tenantManager := newMirroredRegistration(t, mirror, user, "tenant-1")

	result, err := svc.RegisterNewUser(context.Background(), user)
	require.NoError(t, err)

	assert.Equal(t, "tenant-1", result.Tenant.ID)
	require.Len(t, mirror.calls, 1)
	assert.Equal(t, mirroredUser{TenantID: "tenant-1", Email: user.Email, Roles: []string{DefaultTenantOwnerRole}}, mirror.calls[0])
	userService.AssertNotCalled(t, "Delete", mock.Anything, mock.Anything)
	tenantManager.AssertNotCalled(t, "DeleteTenant", mock.Anything, mock.Anything)
}

func TestRegisterNewUser_MirrorFailureRollsBackRegistration(t *testing.T) {
	ctx := context.Background()
	user := newTestUser("owner@example.com")
	mirrorErr := errors.New("iam.role: not_found")
	mirror := &fakeIAMMirror{failFor: map[string]error{user.Email: mirrorErr}}
	svc, userService, tenantManager := newMirroredRegistration(t, mirror, user, "tenant-1")
	userService.On("Delete", mock.Anything, user.ID).Return(nil)
	tenantManager.On("DeleteTenant", mock.Anything, "tenant-1").Return(nil)

	result, err := svc.RegisterNewUser(ctx, user)

	assert.Nil(t, result)
	var mirrorFailed ErrIAMMirrorFailed
	require.ErrorAs(t, err, &mirrorFailed)
	assert.Equal(t, "tenant-1", mirrorFailed.TenantID)
	assert.ErrorIs(t, err, mirrorErr)
	userService.AssertCalled(t, "Delete", mock.Anything, user.ID)
	tenantManager.AssertCalled(t, "DeleteTenant", mock.Anything, "tenant-1")
}

// TestRegistration_UserScanFailureWritesNothing: only ErrUserNotFound means
// the email is free. Both registration paths return any other user-scan error
// before they create a tenant, save a user, mirror it or accept an invitation
// (#3770).
func TestRegistration_UserScanFailureWritesNothing(t *testing.T) {
	scanErr := errors.New("user scan failed")
	cases := []struct {
		name     string
		register func(ctx context.Context, svc TenantUserServicer, user *entities.User) (*RegisterResult, error)
	}{
		{"self-registration", func(ctx context.Context, svc TenantUserServicer, user *entities.User) (*RegisterResult, error) {
			return svc.RegisterNewUser(ctx, user)
		}},
		{"invited registration", func(ctx context.Context, svc TenantUserServicer, user *entities.User) (*RegisterResult, error) {
			return svc.RegisterInvitedUser(ctx, user, "inv-3770")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// The mocks prime only the scan: any later call panics.
			ctx := context.Background()
			user := newTestUser("scan@example.com")
			userService := new(MockUserServicer)
			userService.On("GetByEmail", ctx, user.Email).Return(nil, scanErr).Once()
			mirror := &fakeIAMMirror{}
			svc := NewTenantUserService(&TenantUserServiceConfig{
				Logger:            newTestLogger(),
				UserService:       userService,
				InvitationService: new(MockInvitationServicer),
				TenantManager:     new(MockTenantManager),
				TokenIssuer:       new(MockTokenIssuer),
				IAMMirror:         mirror,
			})

			result, err := tc.register(ctx, svc, user)

			require.ErrorIs(t, err, scanErr)
			assert.Nil(t, result)
			userService.AssertExpectations(t)
			assert.Empty(t, mirror.calls)
		})
	}
}

func TestRegisterNewUser_MirrorFailureCleanupErrorsKeepTypedError(t *testing.T) {
	ctx := context.Background()
	user := newTestUser("owner@example.com")
	mirror := &fakeIAMMirror{failFor: map[string]error{user.Email: errors.New("iam unavailable")}}
	svc, userService, tenantManager := newMirroredRegistration(t, mirror, user, "tenant-1")
	userService.On("Delete", mock.Anything, user.ID).Return(errors.New("store unavailable"))
	tenantManager.On("DeleteTenant", mock.Anything, "tenant-1").Return(errors.New("iam unavailable"))

	_, err := svc.RegisterNewUser(ctx, user)

	var mirrorFailed ErrIAMMirrorFailed
	assert.ErrorAs(t, err, &mirrorFailed, "a failed cleanup must not mask the mirror failure")
}

// racingIAMMirror stands in for two platformd daemons over one IAM: its
// first call (daemon A's) runs another redemption to completion and only
// then fails, so A's mirror error arrives after B committed (#2362).
type racingIAMMirror struct {
	mu      sync.Mutex
	calls   int
	onFirst func()
	failErr error
}

func (r *racingIAMMirror) MirrorUser(context.Context, string, string, string, []string) error {
	return nil
}

func (r *racingIAMMirror) MirrorInvitedUser(
	_ context.Context, _, _, _ string, _ []string,
) (func(context.Context) error, error) {
	r.mu.Lock()
	r.calls++
	first := r.calls == 1
	r.mu.Unlock()
	if first {
		r.onFirst()
		return nil, r.failErr
	}
	return func(context.Context) error { return nil }, nil
}

func TestRegisterInvitedUser_MirrorFailureKeepsUserAnotherRedemptionCommitted(t *testing.T) {
	ctx := context.Background()
	invitation, err := entities.NewInvitation(
		"tenant-a", "member@example.test", "viewer", 999, 7*24*time.Hour, time.Now())
	require.NoError(t, err)

	// One user store and one invitation store shared by both daemons: Save
	// writes the stored user, Get reads it, Accept marks the invitation.
	userService := new(MockUserServicer)
	invitationService := new(MockInvitationServicer)
	tenantManager := new(MockTenantManager)
	stored := &entities.User{}
	userService.On("GetByEmail", mock.Anything, invitation.Email).
		Return(nil, ErrUserNotFound{Email: invitation.Email})
	userService.On("Save", mock.Anything, mock.AnythingOfType("*entities.User")).
		Run(func(args mock.Arguments) { *stored = *args.Get(1).(*entities.User) }).Return(nil)
	userService.On("Get", mock.Anything, mock.AnythingOfType("uint64")).Return(stored, nil)
	userService.On("Delete", mock.Anything, mock.Anything).Return(nil)
	invitationService.On("GetByToken", mock.Anything, invitation.Token).Return(invitation, nil)
	invitationService.On("Accept", mock.Anything, invitation.Token, mock.AnythingOfType("uint64")).
		Run(func(mock.Arguments) { invitation.Status = entities.InvitationStatusAccepted }).Return(nil)
	tenantManager.On("GetTenant", mock.Anything, invitation.TenantID).
		Return(&tenant.TenantEntity{ID: invitation.TenantID, Name: invitation.TenantID}, nil)

	mirror := &racingIAMMirror{failErr: context.DeadlineExceeded}
	newService := func() TenantUserServicer {
		return NewTenantUserService(&TenantUserServiceConfig{
			Logger:            newTestLogger(),
			UserService:       userService,
			InvitationService: invitationService,
			TenantManager:     tenantManager,
			TokenIssuer:       new(MockTokenIssuer),
			IAMMirror:         mirror,
		})
	}
	svcA, svcB := newService(), newService()

	var resultB *RegisterResult
	var errB error
	mirror.onFirst = func() {
		resultB, errB = svcB.RegisterInvitedUser(ctx, newTestUser(invitation.Email), invitation.Token)
	}

	_, err = svcA.RegisterInvitedUser(ctx, newTestUser(invitation.Email), invitation.Token)

	require.NoError(t, errB, "B commits while A's mirror call is outstanding")
	require.NotNil(t, resultB)
	var mirrorFailed ErrIAMMirrorFailed
	require.ErrorAs(t, err, &mirrorFailed)
	userService.AssertNotCalled(t, "Delete", mock.Anything, mock.Anything)
	assert.Equal(t, resultB.User.ID, stored.ID, "the store still holds B's user")
	assert.True(t, resultB.User.CreatedAt.Equal(stored.CreatedAt), "the store still holds B's user")
	assert.Equal(t, entities.InvitationStatusAccepted, invitation.Status)
}

func TestRegisterInvitedUser_MirrorFailureKeepsUserWhenTheReReadFails(t *testing.T) {
	invitation, err := entities.NewInvitation(
		"tenant-a", "member@example.test", "viewer", 999, 7*24*time.Hour, time.Now())
	require.NoError(t, err)
	mirror := &fakeIAMMirror{failFor: map[string]error{invitation.Email: context.Canceled}}
	svc, userService, invitationService := newMirroredInvitedRegistration(t, mirror, invitation)
	user := newTestUser(invitation.Email)
	invitationService.On("GetByToken", mock.Anything, invitation.Token).Return(invitation, nil)
	userService.On("Get", mock.Anything, user.ID).Return(nil, errors.New("store unavailable"))
	userService.On("Delete", mock.Anything, mock.Anything).Return(nil)

	_, err = svc.RegisterInvitedUser(context.Background(), user, invitation.Token)

	var mirrorFailed ErrIAMMirrorFailed
	require.ErrorAs(t, err, &mirrorFailed)
	userService.AssertNotCalled(t, "Delete", mock.Anything, mock.Anything)
}

func TestRegisterInvitedUser_MirrorFailureDeletesItsOwnUser(t *testing.T) {
	invitation, err := entities.NewInvitation(
		"tenant-a", "member@example.test", "viewer", 999, 7*24*time.Hour, time.Now())
	require.NoError(t, err)
	mirror := &fakeIAMMirror{failFor: map[string]error{invitation.Email: assert.AnError}}
	svc, userService, invitationService := newMirroredInvitedRegistration(t, mirror, invitation)
	user := newTestUser(invitation.Email)
	invitationService.On("GetByToken", mock.Anything, invitation.Token).Return(invitation, nil)
	// The saved record itself: same invitation, same CreatedAt stamp.
	userService.On("Get", mock.Anything, user.ID).Return(user, nil)
	userService.On("Delete", mock.Anything, user.ID).Return(nil)

	_, err = svc.RegisterInvitedUser(context.Background(), user, invitation.Token)

	var mirrorFailed ErrIAMMirrorFailed
	require.ErrorAs(t, err, &mirrorFailed)
	userService.AssertNumberOfCalls(t, "Delete", 1)
	userService.AssertCalled(t, "Delete", mock.Anything, user.ID)
}

func TestIAMMirrorRoles(t *testing.T) {
	assert.Equal(t, []string{DefaultTenantOwnerRole}, iamMirrorRoles(&entities.User{IsTenantOwner: true}))
	assert.Nil(t, iamMirrorRoles(&entities.User{IsTenantOwner: false}))
}

func TestErrIAMMirrorFailed(t *testing.T) {
	cause := errors.New("role not found")
	err := ErrIAMMirrorFailed{Email: "a@example.com", TenantID: "t1", Cause: cause}

	assert.Equal(t, "failed to mirror user a@example.com into IAM tenant t1: role not found", err.Error())
	assert.Equal(t, cause, err.Unwrap())
}

// cancelingOwnerMirror cancels the request during the owner's IAM write and
// fails it, as a client that disconnects does.
type cancelingOwnerMirror struct {
	fakeIAMMirror
	cancel context.CancelFunc
}

func (c *cancelingOwnerMirror) MirrorUser(context.Context, string, string, string, []string) error {
	c.cancel()
	return context.Canceled
}

// TestRegisterNewUser_RollbackSurvivesCanceledRequest checks that the cleanup
// of a failed registration does not run on the request's canceled context,
// which would leave the tenant and the user behind.
func TestRegisterNewUser_RollbackSurvivesCanceledRequest(t *testing.T) {
	for _, saveFails := range []bool{true, false} {
		name := "mirror fails"
		if saveFails {
			name = "save fails"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			user := newTestUser("owner@example.com")
			userService := new(MockUserServicer)
			tenantManager := new(MockTenantManager)
			svc := NewTenantUserService(&TenantUserServiceConfig{
				Logger:            newTestLogger(),
				UserService:       userService,
				InvitationService: new(MockInvitationServicer),
				TenantManager:     tenantManager,
				TokenIssuer:       new(MockTokenIssuer),
				IAMMirror:         &cancelingOwnerMirror{cancel: cancel},
			})
			userService.On("GetByEmail", mock.Anything, user.Email).
				Return(nil, ErrUserNotFound{Email: user.Email})
			tenantManager.On("CreateTenant", mock.Anything, mock.AnythingOfType("*tenant.CreateTenantRequest")).
				Return(&tenant.TenantEntity{ID: "tenant-1", Name: "tenant-1"}, nil)
			save := userService.On("Save", mock.Anything, mock.AnythingOfType("*entities.User"))
			if saveFails {
				save.Run(func(mock.Arguments) { cancel() }).Return(context.Canceled)
			} else {
				save.Return(nil)
			}
			cleanups := 0
			checkContext := func(args mock.Arguments) {
				cleanups++
				cleanupCtx := args.Get(0).(context.Context)
				assert.NoError(t, cleanupCtx.Err(), "the cleanup runs on a context the request's cancel does not reach")
				_, bounded := cleanupCtx.Deadline()
				assert.True(t, bounded, "the cleanup context is bounded")
			}
			userService.On("Delete", mock.Anything, user.ID).Run(checkContext).Return(nil)
			tenantManager.On("DeleteTenant", mock.Anything, "tenant-1").Run(checkContext).Return(nil)

			_, err := svc.RegisterNewUser(ctx, user)

			require.Error(t, err)
			want := 2
			if saveFails {
				want = 1
			}
			assert.Equal(t, want, cleanups)
		})
	}
}
