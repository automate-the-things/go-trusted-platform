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
)

// mustInvitationService is NewInvitationService for a DAO the test knows
// has the conditional write.
func mustInvitationService(t testing.TB, logger *logging.Logger, invitationDAO datastore.InvitationDAO, userDAO datastore.UserDAO) *InvitationService {
	t.Helper()
	svc, err := NewInvitationService(logger, invitationDAO, userDAO)
	require.NoError(t, err)
	return svc
}

// mustInvitationServiceWithExpiry is NewInvitationServiceWithExpiry for a DAO
// the test knows has the conditional write.
func mustInvitationServiceWithExpiry(t testing.TB, logger *logging.Logger, invitationDAO datastore.InvitationDAO, userDAO datastore.UserDAO, expiry time.Duration) *InvitationService {
	t.Helper()
	svc, err := NewInvitationServiceWithExpiry(logger, invitationDAO, userDAO, expiry)
	require.NoError(t, err)
	return svc
}

// unconditionalInvitationDAO is an invitation DAO with no conditional write:
// it embeds only the public contract.
type unconditionalInvitationDAO struct {
	datastore.InvitationDAO
}

// The constructors refuse an invitation DAO that cannot do the conditional
// write, and nil, instead of building a service whose every transition
// would be refused, or applied unconditionally (#3359).
func TestNewInvitationService_RefusesADAOWithoutTheConditionalWrite(t *testing.T) {
	logger := logging.DefaultLogger()
	storage := quicbaas.NewMockStorage()
	require.NoError(t, storage.Start(context.Background()))
	stored := quicbaas.NewInvitationDAO(storage, logger)

	for name, dao := range map[string]datastore.InvitationDAO{
		"no conditional write": unconditionalInvitationDAO{InvitationDAO: stored},
		"nil":                  nil,
	} {
		t.Run(name, func(t *testing.T) {
			svc, err := NewInvitationService(logger, dao, nil)
			var refused ErrInvitationStoreUnconditional
			require.ErrorAs(t, err, &refused)
			require.ErrorIs(t, err, invitationtx.ErrUnsupported)
			assert.Nil(t, svc)

			svc, err = NewInvitationServiceWithExpiry(logger, dao, nil, time.Hour)
			require.ErrorAs(t, err, &refused)
			assert.Nil(t, svc)
		})
	}

	for name, dao := range map[string]datastore.InvitationDAO{
		"quicbaas, through its resolver": stored,
		"a Conditional DAO":              new(MockInvitationDAO),
	} {
		t.Run(name, func(t *testing.T) {
			svc, err := NewInvitationService(logger, dao, nil)
			require.NoError(t, err)
			require.NotNil(t, svc)
		})
	}
}
