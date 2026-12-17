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
