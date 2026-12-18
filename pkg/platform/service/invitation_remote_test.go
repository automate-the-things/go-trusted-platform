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
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
)

// sdkInvitationService is an invitation service on its own SDK client of
// server, as another daemon's is: the storage holds only the SDK client, so
// every conditional write goes through the SDK transport.
func sdkInvitationService(t *testing.T, cfg *quicbaas.Config, server *quicbaas.EmbeddedServer) (*InvitationService, *quicbaas.InvitationDAO, *quicbaas.UserDAO) {
	t.Helper()
	sdk, err := quicbaas.NewSDKClientWithEmbeddedServer(cfg, server)
	require.NoError(t, err)
	t.Cleanup(func() { _ = sdk.Close() })
	storage, err := quicbaas.NewSDKStorage(sdk.Client())
	require.NoError(t, err)
	require.NoError(t, storage.Start(context.Background()))
	t.Cleanup(func() { _ = storage.Stop(context.Background()) })
	logger := logging.DefaultLogger()
	invitations := quicbaas.NewInvitationDAO(storage, logger)
	users := quicbaas.NewUserDAO(storage, logger)
	return mustInvitationService(t, logger, invitations, users), invitations, users
}

// Two independent SDK clients of one embedded server accept the same
// pending invitation at once, each for its own registered user: exactly one
// accept applies, and the stored record names that one winner (#3359).
func TestInvitationService_Accept_TwoSDKClientsOneWinner(t *testing.T) {
	ctx := context.Background()
	cfg := quicbaas.TestConfig(t)
	server, err := quicbaas.NewEmbeddedServer(cfg, logging.DefaultLogger())
	require.NoError(t, err)
	require.NoError(t, server.Start(context.Background()))
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = server.Stop(stopCtx)
	})

	svcA, invA, usersA := sdkInvitationService(t, cfg, server)
	svcB, invB, _ := sdkInvitationService(t, cfg, server)

	const rounds = 8
	for round := 0; round < rounds; round++ {
		now := time.Now()
		inv := &entities.Invitation{
			ID: uint64(7301 + round), Token: fmt.Sprintf("tok-remote-%d", round), IssuanceID: fmt.Sprintf("iss-remote-%d", round),
			TenantID: "tenant-a", Email: "member@example.com", Role: "member",
			Status: entities.InvitationStatusPending, CreatedAt: now, ExpiresAt: now.Add(time.Hour),
		}
		require.NoError(t, invA.Save(ctx, inv))
		contenders := []struct {
			svc  *InvitationService
			user uint64
		}{{svcA, uint64(4100 + 2*round)}, {svcB, uint64(4101 + 2*round)}}
		for _, c := range contenders {
			require.NoError(t, usersA.Save(ctx, &entities.User{
				ID: c.user, TenantID: inv.TenantID, Email: inv.Email, InvitationID: inv.ID, InvitationIssuanceID: inv.IssuanceID,
			}))
		}

		start := make(chan struct{})
		errs := make([]error, len(contenders))
		var wg sync.WaitGroup
		for i, c := range contenders {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				errs[i] = c.svc.Accept(ctx, inv.Token, c.user)
			}()
		}
		close(start)
		wg.Wait()

		var winners []uint64
		for i, err := range errs {
			if err == nil {
				winners = append(winners, contenders[i].user)
				continue
			}
			var already ErrInvitationAlreadyAccepted
			require.ErrorAs(t, err, &already, "round %d: the loser is told the invitation is taken", round)
		}
		require.Len(t, winners, 1, "round %d: exactly one accept applies", round)

		got, err := invB.Get(ctx, inv.ID)
		require.NoError(t, err)
		assert.Equal(t, entities.InvitationStatusAccepted, got.Status, "round %d", round)
		assert.Equal(t, winners[0], got.AcceptedByID, "round %d: the record names the one winner", round)
	}
}
