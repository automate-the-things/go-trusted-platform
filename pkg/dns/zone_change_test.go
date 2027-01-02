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
	"errors"
	"sync"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/dao"
	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/entities"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// meetingZoneDAO lets two readers of a zone meet before either goes on, when
// they read it without the service's lock.
type meetingZoneDAO struct {
	dao.ZoneDAO
	svc   *Service
	mu    sync.Mutex
	first chan struct{}
}

func (d *meetingZoneDAO) Get(ctx context.Context, id uint64) (*entities.Zone, error) {
	zone, err := d.ZoneDAO.Get(ctx, id)
	d.mu.Lock()
	if !d.svc.recordMu.TryLock() {
		d.mu.Unlock()
		return zone, err
	}
	d.svc.recordMu.Unlock()
	if d.first == nil {
		d.first = make(chan struct{})
		other := d.first
		d.mu.Unlock()
		<-other
		return zone, err
	}
	close(d.first)
	d.first = nil
	d.mu.Unlock()
	return zone, err
}

// TestChangeZone_KeepsParallelChanges: two changes of one zone made at the
// same time are both stored, and each raises the serial.
func TestChangeZone_KeepsParallelChanges(t *testing.T) {
	ctx := context.Background()
	svc := newSerialService(t, serialStart, serialZone)
	stored := svc.zoneDAO
	svc.zoneDAO = &meetingZoneDAO{ZoneDAO: stored, svc: svc}

	done := make(chan error, 2)
	for _, name := range []string{"one", "two"} {
		go func() {
			done <- svc.ChangeZone(ctx, serialZone, func(zone *entities.Zone) error {
				zone.AddTXTRecord(&entities.TXTRecord{Name: name, Value: name, TTL: 300})
				return nil
			})
		}()
	}
	require.NoError(t, <-done)
	require.NoError(t, <-done)

	svc.zoneDAO = stored
	zone, err := svc.Zone(ctx, serialZone)
	require.NoError(t, err)
	assert.Len(t, zone.RecordSet.TXTRecords, 2)
	assert.Equal(t, serialStart+2, zone.RecordSet.SOARecord.Serial)
}

// TestChangeZone_RefusedChangeIsNotSaved: the error of the change comes back
// as it is, and the stored zone stays as it was.
func TestChangeZone_RefusedChangeIsNotSaved(t *testing.T) {
	ctx := context.Background()
	svc := newSerialService(t, serialStart, serialZone)
	refused := errors.New("refused")

	err := svc.ChangeZone(ctx, serialZone, func(zone *entities.Zone) error {
		zone.Description = "changed"
		zone.AddTXTRecord(&entities.TXTRecord{Name: "one", Value: "one", TTL: 300})
		return refused
	})
	assert.Equal(t, refused, err)
	zone, err := svc.Zone(ctx, serialZone)
	require.NoError(t, err)
	assert.Empty(t, zone.RecordSet.TXTRecords)
	assert.NotEqual(t, "changed", zone.Description)
	assert.Equal(t, serialStart, zone.RecordSet.SOARecord.Serial)
}

// TestChangeZone_UnreadableZoneIsNotChanged: a zone that is not stored, or that
// another tenant owns, is an error and the change does not run.
func TestChangeZone_UnreadableZoneIsNotChanged(t *testing.T) {
	ctx := context.Background()
	svc := newSerialService(t, serialStart, serialZone)
	change := func(*entities.Zone) error {
		t.Error("the change ran")
		return nil
	}
	assert.True(t, isNotFoundError(svc.ChangeZone(ctx, "missing.internal.", change)))

	svc.params.TenantID = "another-tenant"
	assert.ErrorIs(t, svc.ChangeZone(ctx, serialZone, change), ErrUnauthorizedZoneAccess)
}
