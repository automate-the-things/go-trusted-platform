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

package configdelivery

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestService_SessionsAreCopies checks that the sessions GetSession
// and ListSessions return are the caller's own: a later fulfilment does not
// change them, and changing them changes nothing stored.
func TestService_SessionsAreCopies(t *testing.T) {
	svc := testService(t, nil, nil)
	created := svc.CreateSession("ek-1", "02:00:00:00:38:61")
	got, err := svc.GetSession(created.ID)
	require.NoError(t, err)
	listed := svc.ListSessions()
	require.Len(t, listed, 1)

	require.NoError(t, svc.FulfillSession(context.Background(), created.ID, 7))
	assert.False(t, got.Fulfilled, "GetSession returned the stored session")
	assert.False(t, listed[0].Fulfilled, "ListSessions returned the stored session")

	got.EKSerial = "changed"
	again, err := svc.GetSession(created.ID)
	require.NoError(t, err)
	assert.Equal(t, "ek-1", again.EKSerial)
	assert.True(t, again.Fulfilled)
}
