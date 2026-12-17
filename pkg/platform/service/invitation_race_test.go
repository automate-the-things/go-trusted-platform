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
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/internal/invitationtx"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant"
)

// racingInvitationDAO is the quicbaas invitation DAO on a mock store with a
// hook that runs once right after a read, standing in for another daemon
// that changes the record between a service's read and its write (#3359).
type racingInvitationDAO struct {
	*quicbaas.InvitationDAO
	afterPending func()
	afterGet     func()
	beforePage   func()
}

func once(hook *func()) {
	if h := *hook; h != nil {
		*hook = nil
		h()
	}
}

func (r *racingInvitationDAO) SaveIf(ctx context.Context, inv *entities.Invitation, cond invitationtx.Condition) error {
	return invitationtx.SaveIf(ctx, r.InvitationDAO, inv, cond)
}

func (r *racingInvitationDAO) DeleteIf(ctx context.Context, inv *entities.Invitation, cond invitationtx.Condition) error {
	return invitationtx.DeleteIf(ctx, r.InvitationDAO, inv, cond)
}

func (r *racingInvitationDAO) GetPendingByTenant(ctx context.Context, tenantID string) ([]*entities.Invitation, error) {
	out, err := r.InvitationDAO.GetPendingByTenant(ctx, tenantID)
	once(&r.afterPending)
	return out, err
}

func (r *racingInvitationDAO) Get(ctx context.Context, id uint64) (*entities.Invitation, error) {
	out, err := r.InvitationDAO.Get(ctx, id)
	once(&r.afterGet)
	return out, err
}

func (r *racingInvitationDAO) ForEachPage(ctx context.Context, q datastore.PageQuery, fn datastore.PagerFunc[*entities.Invitation]) error {
	return r.InvitationDAO.ForEachPage(ctx, q, func(res datastore.PageResult[*entities.Invitation]) error {
		once(&r.beforePage)
		return fn(res)
	})
}

type racingInvitations struct {
	dao     *racingInvitationDAO
	users   *quicbaas.UserDAO
	service *InvitationService
}

func newRacingInvitations(t *testing.T) *racingInvitations {
	t.Helper()
	storage := quicbaas.NewMockStorage()
	require.NoError(t, storage.Start(context.Background()))
	logger := logging.DefaultLogger()
	dao := &racingInvitationDAO{InvitationDAO: quicbaas.NewInvitationDAO(storage, logger)}
	users := quicbaas.NewUserDAO(storage, logger)
	return &racingInvitations{dao: dao, users: users, service: NewInvitationService(logger, dao, users)}
}

// acceptStored accepts the stored record by a plain write, as the winning
// redemption on another daemon does.
func (f *racingInvitations) acceptStored(t *testing.T, id uint64) {
	t.Helper()
	ctx := context.Background()
	inv, err := f.dao.InvitationDAO.Get(ctx, id)
	require.NoError(t, err)
	inv.Accept(time.Now())
	require.NoError(t, f.dao.InvitationDAO.Save(ctx, inv))
}

func (f *racingInvitations) status(t *testing.T, id uint64) entities.InvitationStatus {
	t.Helper()
	inv, err := f.dao.InvitationDAO.Get(context.Background(), id)
	require.NoError(t, err)
	return inv.Status
}

func TestCreateInitialAdmin_LegacyOwnerAcceptedMidRetireStaysAccepted(t *testing.T) {
	ctx := context.Background()
	f := newRacingInvitations(t)
	legacy, err := entities.NewInvitation("tenant-r", "old-owner@example.com", "admin", 1, time.Hour, time.Now())
	require.NoError(t, err)
	legacy.InitialAdmin = true
	require.NoError(t, f.dao.InvitationDAO.Save(ctx, legacy))

	f.dao.afterPending = func() { f.acceptStored(t, legacy.ID) }
	_, err = f.service.CreateInitialAdmin(ctx, &CreateInvitationRequest{
		TenantID: "tenant-r", Email: "new-owner@example.com", Role: "admin", InvitedByID: 1,
	})
	require.Error(t, err, "the tenant has an owner once the legacy record is accepted")
	assert.Equal(t, entities.InvitationStatusAccepted, f.status(t, legacy.ID),
		"the redemption that won keeps its accepted record")
}

// pendingStored saves a pending ordinary invitation and returns it.
func (f *racingInvitations) pendingStored(t *testing.T, email string) *entities.Invitation {
	t.Helper()
	inv, err := entities.NewInvitation("tenant-r", email, "viewer", 1, time.Hour, time.Now())
	require.NoError(t, err)
	require.NoError(t, f.dao.InvitationDAO.Save(context.Background(), inv))
	return inv
}

// A record accepted between the read and the write of Revoke, Delete or
// CleanupExpired stays accepted and present (#3359).
func TestInvitationService_AcceptBetweenReadAndWriteWins(t *testing.T) {
	ctx := context.Background()

	t.Run("revoke", func(t *testing.T) {
		f := newRacingInvitations(t)
		inv := f.pendingStored(t, "member@example.com")
		f.dao.afterGet = func() { f.acceptStored(t, inv.ID) }
		err := f.service.Revoke(ctx, inv.ID, 1)
		var already ErrInvitationAlreadyAccepted
		require.ErrorAs(t, err, &already)
		assert.Equal(t, entities.InvitationStatusAccepted, f.status(t, inv.ID))
	})

	t.Run("delete", func(t *testing.T) {
		f := newRacingInvitations(t)
		inv := f.pendingStored(t, "member@example.com")
		f.dao.afterGet = func() { f.acceptStored(t, inv.ID) }
		err := f.service.Delete(ctx, inv.ID)
		var already ErrInvitationAlreadyAccepted
		require.ErrorAs(t, err, &already)
		assert.Equal(t, entities.InvitationStatusAccepted, f.status(t, inv.ID), "the accepted record is still there")
	})

	t.Run("cleanup expired", func(t *testing.T) {
		f := newRacingInvitations(t)
		inv := f.pendingStored(t, "member@example.com")
		f.service.clk = fixedInvitationClock{now: time.Now().Add(2 * time.Hour)}
		f.dao.beforePage = func() { f.acceptStored(t, inv.ID) }
		n, err := f.service.CleanupExpired(ctx)
		require.NoError(t, err)
		assert.Zero(t, n)
		assert.Equal(t, entities.InvitationStatusAccepted, f.status(t, inv.ID))
	})
}

// saveUser stores a registered user of the tenant against an invitation.
func (f *racingInvitations) saveUser(t *testing.T, id uint64, email string, inv *entities.Invitation) *entities.User {
	t.Helper()
	user := &entities.User{ID: id, Email: email, TenantID: inv.TenantID, InvitationID: inv.ID,
		IsTenantOwner: inv.InitialAdmin, CreatedAt: time.Now().UTC()}
	require.NoError(t, f.users.Save(context.Background(), user))
	return user
}

func (f *racingInvitations) issueOwner(t *testing.T, email string) *entities.Invitation {
	t.Helper()
	inv, err := f.service.CreateInitialAdmin(context.Background(), &CreateInvitationRequest{
		TenantID: "tenant-r", Email: email, Role: "admin", InvitedByID: 1,
	})
	require.NoError(t, err)
	return inv
}

// The recipient of a superseded owner invitation does not complete the
// reissue another user accepted, even under a case-folded email (#3359).
func TestWorkspace_StaleUserOfAReissueAcceptedByAnotherIsUnfinished(t *testing.T) {
	ctx := context.Background()
	f := newRacingInvitations(t)
	first := f.issueOwner(t, "a@x")
	stale := f.saveUser(t, 7, "a@x", first)

	reissued := f.issueOwner(t, "A@x")
	winner := f.saveUser(t, 8, "A@x", reissued)
	require.NoError(t, f.service.Accept(ctx, reissued.Token, winner.ID))

	users := new(MockUserServicer)
	users.On("GetByEmail", ctx, "a@x").Return(stale, nil)
	tenantUsers := NewTenantUserService(&TenantUserServiceConfig{
		Logger:            newTestLogger(),
		UserService:       users,
		InvitationService: f.service,
		TenantManager:     new(MockTenantManager),
	})
	_, err := tenantUsers.Workspace(ctx, "a@x")
	var unfinished ErrRedemptionUnfinished
	require.ErrorAs(t, err, &unfinished)
}

func TestTenantHasOwner_LegacyAcceptedRecordCompletesForItsExactEmailUser(t *testing.T) {
	ctx := context.Background()
	f := newRacingInvitations(t)
	inv := f.issueOwner(t, "a@x")
	f.saveUser(t, 7, "a@x", inv)
	f.acceptStored(t, inv.ID) // accepted before AcceptedByID existed

	owned, err := f.service.TenantHasOwner(ctx, inv.TenantID)
	require.NoError(t, err)
	assert.True(t, owned)
}

func TestTenantHasOwner_LegacyAcceptedRecordDoesNotCompleteForACaseVariantUser(t *testing.T) {
	ctx := context.Background()
	f := newRacingInvitations(t)
	inv := f.issueOwner(t, "a@x")
	f.saveUser(t, 7, "A@x", inv)
	f.acceptStored(t, inv.ID) // accepted before AcceptedByID existed

	owned, err := f.service.TenantHasOwner(ctx, inv.TenantID)
	require.NoError(t, err)
	assert.False(t, owned)
}

func TestCreateInitialAdmin_AcceptedOwnerRecordNoUserCompletesFreesTheSlot(t *testing.T) {
	ctx := context.Background()
	f := newRacingInvitations(t)
	inv := f.issueOwner(t, "a@x")
	require.NoError(t, f.service.Accept(ctx, inv.Token, 999))

	reissued, err := f.service.CreateInitialAdmin(ctx, &CreateInvitationRequest{
		TenantID: "tenant-r", Email: "a@x", Role: "admin", InvitedByID: 1,
	})
	require.NoError(t, err, "an acceptance no user completes does not own the tenant")
	assert.Equal(t, entities.InvitationStatusPending, f.status(t, reissued.ID))
}

func TestInvitationService_AcceptRegistered_NeedsTheUserOfTheInvitation(t *testing.T) {
	ctx := context.Background()
	f := newRacingInvitations(t)
	inv := f.issueOwner(t, "a@x")

	var invalid ErrInvalidInvitation
	require.ErrorAs(t, f.service.AcceptRegistered(ctx, inv.Token, 999), &invalid, "no such user")
	other := &entities.Invitation{ID: inv.ID + 1, TenantID: inv.TenantID}
	f.saveUser(t, 5, "a@x", other)
	require.ErrorAs(t, f.service.AcceptRegistered(ctx, inv.Token, 5), &invalid, "user of another invitation")
	f.saveUser(t, 6, "c@x", inv)
	require.ErrorAs(t, f.service.AcceptRegistered(ctx, inv.Token, 6), &invalid, "another email")
	assert.Equal(t, entities.InvitationStatusPending, f.status(t, inv.ID))

	f.saveUser(t, 7, "a@x", inv)
	require.NoError(t, f.service.AcceptRegistered(ctx, inv.Token, 7))
	assert.Equal(t, entities.InvitationStatusAccepted, f.status(t, inv.ID))
}

func TestCreateInitialAdmin_ReissueTakesOverAStaleRegistration(t *testing.T) {
	ctx := context.Background()
	f := newRacingInvitations(t)
	first := f.issueOwner(t, "a@x")
	stale := f.saveUser(t, 7, "a@x", first) // registered, never accepted

	reissued := f.issueOwner(t, "a@x")

	tenants := new(MockTenantManager)
	tenants.On("GetTenant", ctx, "tenant-r").Return(&tenant.TenantEntity{ID: "tenant-r", Name: "tenant-r"}, nil)
	tenantUsers := NewTenantUserService(&TenantUserServiceConfig{
		Logger:            newTestLogger(),
		UserService:       NewUserService(logging.DefaultLogger(), f.users, nil),
		InvitationService: f.service,
		TenantManager:     tenants,
	})
	reg, err := tenantUsers.RegisterInvitedUser(ctx, &entities.User{ID: 70, Email: "a@x"}, reissued.Token)
	require.NoError(t, err, "redeeming the reissued token takes over the stale registration")
	assert.Equal(t, stale.ID, reg.User.ID)

	stored, err := f.dao.InvitationDAO.Get(ctx, reissued.ID)
	require.NoError(t, err)
	assert.Equal(t, entities.InvitationStatusAccepted, stored.Status)
	assert.Equal(t, stale.ID, stored.AcceptedByID)
	owned, err := f.service.TenantHasOwner(ctx, "tenant-r")
	require.NoError(t, err)
	assert.True(t, owned)
}
