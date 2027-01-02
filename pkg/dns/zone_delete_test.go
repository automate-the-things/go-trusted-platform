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
	"sync"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/dao"
	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// deleteRaceZoneDAO starts change inside a zone delete. A delete that does not
// hold the service's lock goes on once change has read the stored zone itself,
// not a name it found no zone under, and change saves it once the zone is gone.
type deleteRaceZoneDAO struct {
	dao.ZoneDAO
	svc     *Service
	change  func()
	read    chan struct{}
	deleted chan struct{}
	once    sync.Once
}

func (d *deleteRaceZoneDAO) Get(ctx context.Context, id uint64) (*entities.Zone, error) {
	zone, err := d.ZoneDAO.Get(ctx, id)
	if err == nil && id == util.NewID([]byte(serialZone)) {
		d.once.Do(func() { close(d.read) })
	}
	return zone, err
}

func (d *deleteRaceZoneDAO) Save(ctx context.Context, zone *entities.Zone) error {
	<-d.deleted
	return d.ZoneDAO.Save(ctx, zone)
}

func (d *deleteRaceZoneDAO) Delete(ctx context.Context, zone *entities.Zone) error {
	defer close(d.deleted)
	unlocked := d.svc.recordMu.TryLock()
	if unlocked {
		d.svc.recordMu.Unlock()
	}
	d.once = sync.Once{}
	d.read = make(chan struct{})
	go d.change()
	if unlocked {
		<-d.read
	}
	return d.ZoneDAO.Delete(ctx, zone)
}

// TestDelete_ParallelRecordChangeDoesNotStoreTheZoneAgain: a record change that
// runs beside a zone delete finds no zone, and the zone stays deleted.
func TestDelete_ParallelRecordChangeDoesNotStoreTheZoneAgain(t *testing.T) {
	ctx := context.Background()
	deletes := map[string]func(*testing.T, *Service) error{
		"Delete": func(t *testing.T, svc *Service) error {
			zone, err := svc.Zone(ctx, serialZone)
			require.NoError(t, err)
			return svc.Delete(ctx, zone)
		},
		"DeleteZone": func(_ *testing.T, svc *Service) error { return svc.DeleteZone(ctx, serialZone) },
	}
	for name, del := range deletes {
		t.Run(name, func(t *testing.T) {
			svc := newSerialService(t, serialStart, serialZone)
			stored := svc.zoneDAO
			changed := make(chan error, 1)
			svc.zoneDAO = &deleteRaceZoneDAO{
				ZoneDAO: stored, svc: svc, read: make(chan struct{}), deleted: make(chan struct{}),
				change: func() { changed <- svc.AddRecord(ctx, "www.example.internal.", "A", "192.0.2.1", 300) },
			}

			require.NoError(t, del(t, svc))
			assert.ErrorIs(t, <-changed, ErrZoneNotFound)
			_, err := svc.Zone(ctx, serialZone)
			assert.True(t, isNotFoundError(err), "the zone is stored again: %v", err)
		})
	}
}
