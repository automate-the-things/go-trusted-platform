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
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
)

// pendingWithToken admits a write only over a pending record holding token.
func pendingWithToken(token string) invitationtx.Condition {
	return func(current *entities.Invitation) bool {
		return current != nil && current.Status == entities.InvitationStatusPending && current.Token == token
	}
}

// ownerSlotOpen admits a write while no accepted record is stored.
func ownerSlotOpen(current *entities.Invitation) bool {
	return current == nil || current.Status != entities.InvitationStatusAccepted
}

// embeddedInvitationDAO is the InvitationDAO the factory hands out on the
// default embedded backend.
func embeddedInvitationDAO(t *testing.T) any {
	t.Helper()
	factory, err := NewFactory(TestConfig(t), logging.DefaultLogger(), nil)
	require.NoError(t, err)
	require.NoError(t, factory.Start(context.Background()))
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = factory.Stop(ctx)
	})
	dao, err := factory.InvitationDAO()
	require.NoError(t, err)
	return dao
}

// The factory's DAO on the embedded backend issues an owner invitation,
// accepts it from the pending record it read, and then refuses a reissue
// over the accepted record and a second accept, all through the KV
// transaction (#3359).
func TestInvitationDAO_FactoryEmbedded_IssueAndAccept(t *testing.T) {
	ctx := context.Background()
	dao := embeddedInvitationDAO(t)
	getter := dao.(interface {
		Get(context.Context, uint64) (*entities.Invitation, error)
	})

	inv := createTestInvitation(t, 5101, "tenant-a", "owner@example.com", "tok-1", entities.InvitationStatusPending)
	require.NoError(t, invitationtx.SaveIf(ctx, dao, inv, ownerSlotOpen), "issue over no record")

	accepted := *inv
	accepted.Accept(time.Now())
	require.NoError(t, invitationtx.SaveIf(ctx, dao, &accepted, pendingWithToken("tok-1")), "accept from pending")

	got, err := getter.Get(ctx, inv.ID)
	require.NoError(t, err)
	assert.Equal(t, entities.InvitationStatusAccepted, got.Status)

	reissue := createTestInvitation(t, 5101, "tenant-a", "other@example.com", "tok-2", entities.InvitationStatusPending)
	err = invitationtx.SaveIf(ctx, dao, reissue, ownerSlotOpen)
	require.ErrorIs(t, err, invitationtx.ErrConditionFailed, "a reissue over the accepted record")

	again := accepted
	err = invitationtx.SaveIf(ctx, dao, &again, pendingWithToken("tok-1"))
	require.ErrorIs(t, err, invitationtx.ErrConditionFailed, "a second accept")

	got, err = getter.Get(ctx, inv.ID)
	require.NoError(t, err)
	assert.Equal(t, "tok-1", got.Token, "the refused writes changed nothing")
	assert.Equal(t, "owner@example.com", got.Email)
}

// On the embedded backend the swap compares the stored bytes: one whose
// expected bytes are stale writes nothing.
func TestInvitationDAO_FactoryEmbedded_StaleSwapWritesNothing(t *testing.T) {
	ctx := context.Background()
	dao := embeddedInvitationDAO(t).(*InvitationDAO)
	swapper, ok := dao.storage.(recordSwapper)
	require.True(t, ok, "the factory's embedded storage swaps records")

	inv := createTestInvitation(t, 5102, "tenant-a", "owner@example.com", "tok-1", entities.InvitationStatusPending)
	require.NoError(t, dao.Save(ctx, inv))

	swapped, err := swapper.swapRecord(ctx, dao.entityType, inv.ID, dao.shardID, nil, []byte(`{"id":5102}`))
	require.NoError(t, err)
	assert.False(t, swapped, "an absent-only swap over a stored record")

	swapped, err = swapper.swapRecord(ctx, dao.entityType, inv.ID, dao.shardID, []byte(`{"stale":true}`), []byte(`{"id":5102}`))
	require.NoError(t, err)
	assert.False(t, swapped, "a swap from stale bytes")

	got, err := dao.Get(ctx, inv.ID)
	require.NoError(t, err)
	assert.Equal(t, "tok-1", got.Token)
}


// DeleteIf removes the record only while its condition holds, on the
// embedded service and on the mock store alike (#3359).
func TestInvitationDAO_DeleteIf_DeletesOnlyUnderItsCondition(t *testing.T) {
	mock := NewMockStorage()
	require.NoError(t, mock.Start(context.Background()))
	daos := map[string]*InvitationDAO{
		"embedded": embeddedInvitationDAO(t).(*InvitationDAO),
		"mock":     NewInvitationDAO(mock, logging.DefaultLogger()),
	}
	for name, dao := range daos {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			inv := createTestInvitation(t, 5104, "tenant-a", "owner@example.com", "tok-1", entities.InvitationStatusAccepted)
			require.NoError(t, dao.Save(ctx, inv))

			err := invitationtx.DeleteIf(ctx, dao, inv, pendingWithToken("tok-1"))
			require.ErrorIs(t, err, invitationtx.ErrConditionFailed)
			_, err = dao.Get(ctx, inv.ID)
			require.NoError(t, err, "a refused delete leaves the record")

			inv.Status = entities.InvitationStatusPending
			require.NoError(t, dao.Save(ctx, inv))
			require.NoError(t, invitationtx.DeleteIf(ctx, dao, inv, pendingWithToken("tok-1")))
			_, err = dao.Get(ctx, inv.ID)
			require.Error(t, err, "the delete applied")
		})
	}
}

// Concurrent accepts of one pending record on the embedded backend: exactly
// one applies, the rest are refused.
func TestInvitationDAO_FactoryEmbedded_OneTransitionFromOneState(t *testing.T) {
	ctx := context.Background()
	dao := embeddedInvitationDAO(t)
	inv := createTestInvitation(t, 5103, "tenant-a", "owner@example.com", "tok-0", entities.InvitationStatusPending)
	require.NoError(t, invitationtx.SaveIf(ctx, dao, inv, ownerSlotOpen))

	const writers = 6
	results := make([]error, writers)
	var wg sync.WaitGroup
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			next := *inv
			next.Token = fmt.Sprintf("tok-%d", i+1)
			results[i] = invitationtx.SaveIf(ctx, dao, &next, pendingWithToken("tok-0"))
		}(i)
	}
	wg.Wait()

	won := 0
	for _, err := range results {
		if err == nil {
			won++
			continue
		}
		require.ErrorIs(t, err, invitationtx.ErrConditionFailed)
	}
	assert.Equal(t, 1, won, "one transition from one state")
}

func TestInvitationDAO_SaveIf_AbsentRecordReachesTheConditionAsNil(t *testing.T) {
	dao, mock := setupMockInvitationDAO(t)
	defer mock.Stop(context.Background())

	inv := createTestInvitation(t, 5104, "tenant-a", "owner@example.com", "tok-1", entities.InvitationStatusPending)
	var seen *entities.Invitation
	called := false
	err := dao.saveIf(context.Background(), inv, func(current *entities.Invitation) bool {
		called, seen = true, current
		return current == nil
	})
	require.NoError(t, err)
	assert.True(t, called)
	assert.Nil(t, seen)
}

// swaplessStorage hides the mock's swap: a storage without the capability.
type swaplessStorage struct{ Storage }

// A storage with no atomic swap refuses the conditional write rather than
// degrading to a read and a plain write.
func TestInvitationDAO_SaveIf_RefusesStorageWithoutSwap(t *testing.T) {
	mock := NewMockStorage()
	require.NoError(t, mock.Start(context.Background()))
	dao := NewInvitationDAO(swaplessStorage{mock}, logging.DefaultLogger())

	inv := createTestInvitation(t, 5105, "tenant-a", "owner@example.com", "tok-1", entities.InvitationStatusPending)
	err := invitationtx.SaveIf(context.Background(), dao, inv, ownerSlotOpen)
	require.ErrorIs(t, err, invitationtx.ErrUnsupported)
	_, found, _ := mock.Get(context.Background(), dao.entityType, inv.ID, 0)
	assert.False(t, found, "nothing is written")
}

// An SDK storage with no SDK client has no transport to send the KV
// transaction through: it refuses.
func TestInvitationDAO_SaveIf_RefusesRemoteSDKStorage(t *testing.T) {
	sdkStorage := &SDKStorage{}
	sdkStorage.started.Store(true)
	dao := NewInvitationDAO(sdkStorage, logging.DefaultLogger())
	swapped, err := sdkStorage.swapRecord(context.Background(), dao.entityType, 1, 0, nil, []byte("{}"))
	assert.False(t, swapped)
	require.ErrorIs(t, err, errRecordSwapUnsupported)
}

// TestNotFound_OnlyTheInvitationMissIsARecordNotFound: a quicbaas miss is
// not datastore.ErrRecordNotFound by its type; the invitation DAO joins it
// into its own miss, which the invitation service tests for (#3359).
func TestNotFound_OnlyTheInvitationMissIsARecordNotFound(t *testing.T) {
	assert.False(t, errors.Is(ErrNotFound{EntityType: "Device"}, datastore.ErrRecordNotFound))

	storage := NewMockStorage()
	require.NoError(t, storage.Start(context.Background()))
	dao := NewInvitationDAO(storage, logging.DefaultLogger())
	_, err := dao.Get(context.Background(), 12345)
	require.Error(t, err)
	assert.True(t, errors.Is(err, datastore.ErrRecordNotFound), "invitation miss: %v", err)
	assert.True(t, errors.As(err, new(ErrNotFound)), "invitation miss keeps its type: %v", err)
}
