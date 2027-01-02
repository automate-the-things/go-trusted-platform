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

package dns

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestProcessZone_IDOfAnotherZoneIsAConflict: a configured zone that was
// renamed but kept its ID does not replace the zone stored under that ID.
func TestProcessZone_IDOfAnotherZoneIsAConflict(t *testing.T) {
	ctx := context.Background()
	setupSerialPlugin(t)
	svc := newSerialService(t, 7)
	before := serialTestZone("before.example.", 7)
	before.ID = 42
	require.NoError(t, processZone(*before, svc.zoneDAO, "internal"))

	renamed := serialTestZone("after.example.", 7)
	renamed.ID = 42
	assert.ErrorIs(t, processZone(*renamed, svc.zoneDAO, "internal"), errZoneIDTaken)

	stored, err := svc.zoneDAO.Get(ctx, 42)
	require.NoError(t, err)
	assert.Equal(t, "before.example.", stored.Name)
	assert.Len(t, stored.RecordSet.ARecords, len(before.RecordSet.ARecords))
}

// TestDelete_ChecksTheStoredOwner: a zone object read before the zone changed
// hands does not delete the zone its new tenant holds.
func TestDelete_ChecksTheStoredOwner(t *testing.T) {
	ctx := context.Background()
	svc := newSerialService(t, serialStart, serialZone)
	read, err := svc.Zone(ctx, serialZone)
	require.NoError(t, err)

	other, err := svc.zoneDAO.Get(ctx, read.ID)
	require.NoError(t, err)
	other.TenantID = "other"
	require.NoError(t, svc.zoneDAO.Save(ctx, other))

	assert.ErrorIs(t, svc.Delete(ctx, read), ErrUnauthorizedZoneAccess)
	stored, err := svc.zoneDAO.Get(ctx, read.ID)
	require.NoError(t, err, "the zone of the other tenant is deleted")
	assert.Equal(t, "other", stored.TenantID)
}

// TestDelete_MissingZone: a delete by name of a zone that is not stored any
// more is ErrZoneNotFound, and one by object has nothing to do.
func TestDelete_MissingZone(t *testing.T) {
	ctx := context.Background()
	svc := newSerialService(t, serialStart, serialZone)
	read, err := svc.Zone(ctx, serialZone)
	require.NoError(t, err)
	require.NoError(t, svc.DeleteZone(ctx, serialZone))

	assert.NoError(t, svc.Delete(ctx, read))
	assert.ErrorIs(t, svc.DeleteZone(ctx, serialZone), ErrZoneNotFound)
}
