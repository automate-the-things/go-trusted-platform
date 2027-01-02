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
	"errors"
	"fmt"
	"log/slog"
	"os"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	lookupToken = "lookup-token"
	lookupID    = uint64(7)
)

// invitationLookups names every operation that starts by looking an
// invitation up.
var invitationLookups = map[string]func(context.Context, *InvitationService) error{
	"GetByToken": func(ctx context.Context, s *InvitationService) error {
		_, err := s.GetByToken(ctx, lookupToken)
		return err
	},
	"GetByID": func(ctx context.Context, s *InvitationService) error {
		_, err := s.GetByID(ctx, lookupID)
		return err
	},
	"Accept": func(ctx context.Context, s *InvitationService) error {
		return s.Accept(ctx, lookupToken, 42)
	},
	"Revoke": func(ctx context.Context, s *InvitationService) error {
		return s.Revoke(ctx, lookupID, 42)
	},
	"Delete": func(ctx context.Context, s *InvitationService) error {
		return s.Delete(ctx, lookupID)
	},
}

// lookupServiceFailing returns a service whose store answers every invitation
// lookup with err.
func lookupServiceFailing(ctx context.Context, t *testing.T, err error) *InvitationService {
	t.Helper()
	dao := new(MockInvitationDAO)
	dao.On("GetByToken", ctx, lookupToken).Return(nil, err)
	dao.On("Get", ctx, lookupID).Return(nil, err)
	return mustInvitationService(t, logging.NewLogger(slog.LevelError, os.Stderr), dao, new(MockUserDAO))
}

// TestInvitationLookup_StoreFailureIsNotNotFound: a store that cannot answer
// does not make the invitation a missing one. The caller gets the cause.
func TestInvitationLookup_StoreFailureIsNotNotFound(t *testing.T) {
	ctx := context.Background()
	storeDown := errors.New("store unavailable")

	for name, lookup := range invitationLookups {
		t.Run(name, func(t *testing.T) {
			err := lookup(ctx, lookupServiceFailing(ctx, t, storeDown))

			require.ErrorIs(t, err, storeDown)
			var notFound ErrInvitationNotFound
			assert.False(t, errors.As(err, &notFound), "got %v", err)
			assert.NotContains(t, err.Error(), lookupToken, "the token is a credential")
		})
	}
}

// TestInvitationLookup_AbsentIsNotFound: every form in which a store reports a
// missing record is still answered as a missing invitation.
func TestInvitationLookup_AbsentIsNotFound(t *testing.T) {
	ctx := context.Background()

	for form, absent := range map[string]error{
		"record":   datastore.ErrRecordNotFound,
		"id":       quicbaas.ErrNotFound{EntityType: "invitation", ID: lookupID},
		"index":    quicbaas.ErrNotFoundByIndex{EntityType: "invitation", IndexField: "token", Value: lookupToken},
		"wrapping": fmt.Errorf("load: %w", datastore.ErrRecordNotFound),
	} {
		for name, lookup := range invitationLookups {
			t.Run(form+"/"+name, func(t *testing.T) {
				err := lookup(ctx, lookupServiceFailing(ctx, t, absent))

				var notFound ErrInvitationNotFound
				assert.True(t, errors.As(err, &notFound), "got %v", err)
			})
		}
	}
}
