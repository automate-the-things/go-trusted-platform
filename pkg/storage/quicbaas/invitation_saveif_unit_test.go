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

package quicbaas

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/internal/invitationtx"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
)

// pendingWithToken admits a write only over a pending record holding token.
func pendingWithToken(token string) func(*entities.Invitation) bool {
	return func(current *entities.Invitation) bool {
		return current != nil && current.Status == entities.InvitationStatusPending && current.Token == token
	}
}

func TestInvitationDAO_SaveIf_AbsentRecordReachesTheConditionAsNil(t *testing.T) {
	dao, mock := setupMockInvitationDAO(t)
	defer mock.Stop(context.Background())

	inv := createTestInvitation(t, 4101, "tenant-a", "owner@example.com", "tok-1", entities.InvitationStatusPending)
	var seen *entities.Invitation
	called := false
	err := dao.saveIf(context.Background(), inv, func(current *entities.Invitation) bool {
		called, seen = true, current
		return current == nil
	})
	require.NoError(t, err)
	assert.True(t, called)
	assert.Nil(t, seen)
	got, err := dao.Get(context.Background(), inv.ID)
	require.NoError(t, err)
	assert.Equal(t, "tok-1", got.Token)
}

func TestInvitationDAO_SaveIf_RefusedConditionWritesNothing(t *testing.T) {
	dao, mock := setupMockInvitationDAO(t)
	defer mock.Stop(context.Background())
	ctx := context.Background()

	accepted := createTestInvitation(t, 4102, "tenant-a", "owner@example.com", "tok-1", entities.InvitationStatusAccepted)
	require.NoError(t, dao.Save(ctx, accepted))

	reissue := createTestInvitation(t, 4102, "tenant-a", "owner@example.com", "tok-2", entities.InvitationStatusPending)
	err := dao.saveIf(ctx, reissue, func(current *entities.Invitation) bool {
		return current == nil || current.Status != entities.InvitationStatusAccepted
	})
	require.ErrorIs(t, err, invitationtx.ErrConditionFailed)

	got, err := dao.Get(ctx, accepted.ID)
	require.NoError(t, err)
	assert.Equal(t, entities.InvitationStatusAccepted, got.Status)
	assert.Equal(t, "tok-1", got.Token)
}

func TestInvitationDAO_SaveIf_ReleasesTheClusterGuard(t *testing.T) {
	dao, mock := setupMockInvitationDAO(t)
	defer mock.Stop(context.Background())
	ctx := context.Background()

	inv := createTestInvitation(t, 4103, "tenant-a", "owner@example.com", "tok-1", entities.InvitationStatusPending)
	require.NoError(t, dao.saveIf(ctx, inv, func(*entities.Invitation) bool { return true }))

	claimed, err := mock.PutIfAbsent(ctx, invitationTransitionKey(inv.ID), []byte("x"))
	require.NoError(t, err)
	assert.True(t, claimed, "the transition guard is still held after SaveIf returned")
}

func TestInvitationDAO_SaveIf_WaitsForAnotherProcessTransition(t *testing.T) {
	dao, mock := setupMockInvitationDAO(t)
	defer mock.Stop(context.Background())
	ctx := context.Background()

	key := invitationTransitionKey(4104)
	claimed, err := mock.PutIfAbsent(ctx, key, []byte("other process"))
	require.NoError(t, err)
	require.True(t, claimed)
	go func() {
		time.Sleep(100 * time.Millisecond)
		_ = mock.ReleaseGuarded(context.Background(), key)
	}()

	inv := createTestInvitation(t, 4104, "tenant-a", "owner@example.com", "tok-1", entities.InvitationStatusPending)
	require.NoError(t, dao.saveIf(ctx, inv, func(*entities.Invitation) bool { return true }))
	_, err = dao.Get(ctx, inv.ID)
	require.NoError(t, err)
}

func TestInvitationDAO_SaveIf_GivesUpWhenTheGuardIsNeverReleased(t *testing.T) {
	dao, mock := setupMockInvitationDAO(t)
	defer mock.Stop(context.Background())

	claimed, err := mock.PutIfAbsent(context.Background(), invitationTransitionKey(4105), []byte("other process"))
	require.NoError(t, err)
	require.True(t, claimed)

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	inv := createTestInvitation(t, 4105, "tenant-a", "owner@example.com", "tok-1", entities.InvitationStatusPending)
	err = dao.saveIf(ctx, inv, func(*entities.Invitation) bool { return true })
	require.Error(t, err)
	assert.True(t, errors.Is(err, context.DeadlineExceeded), "got %v", err)
	_, err = dao.Get(context.Background(), inv.ID)
	assert.ErrorIs(t, err, datastore.ErrRecordNotFound, "nothing is written while another process holds the record")
}

// Two DAOs on one storage are two processes on one store: of transitions
// that all start from the same pending record, exactly one applies.
func TestInvitationDAO_SaveIf_OneTransitionFromOneState(t *testing.T) {
	dao, mock := setupMockInvitationDAO(t)
	defer mock.Stop(context.Background())
	ctx := context.Background()
	other := NewInvitationDAO(mock, dao.logger, WithRequestTimeout(5*time.Second))

	base := createTestInvitation(t, 4106, "tenant-a", "owner@example.com", "tok-0", entities.InvitationStatusPending)
	require.NoError(t, dao.Save(ctx, base))

	const n = 8
	var wg sync.WaitGroup
	results := make([]error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			d := dao
			if i%2 == 1 {
				d = other
			}
			next := createTestInvitation(t, 4106, "tenant-a", "owner@example.com", fmt.Sprintf("tok-%d", i+1), entities.InvitationStatusPending)
			results[i] = d.saveIf(ctx, next, pendingWithToken("tok-0"))
		}(i)
	}
	wg.Wait()

	applied := 0
	for _, err := range results {
		if err == nil {
			applied++
			continue
		}
		require.ErrorIs(t, err, invitationtx.ErrConditionFailed)
	}
	assert.Equal(t, 1, applied)
}

func TestErrNotFound_IsTheDatastoreNotFound(t *testing.T) {
	var err error = ErrNotFound{EntityType: entityTypeInvitation, ID: 1}
	assert.ErrorIs(t, err, datastore.ErrRecordNotFound)
	assert.NotErrorIs(t, err, invitationtx.ErrConditionFailed)
}
