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

	"github.com/jeremyhahn/go-trusted-platform/internal/storagelookup"
	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/dao"
	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

// zoneChangeMu is held from the read of a zone to its save by everything that
// changes a stored zone: the service's calls and the plugin's. A save writes
// the whole zone, so without it one of two parallel changes would undo the
// other, and both would save the same SOA serial. The plugin and every service
// of the process write to one store, so they share one lock.
var zoneChangeMu sync.Mutex

// readStoredZone reads the zone stored under id for a caller that saves it
// again. A save replaces the whole zone, so the read must not answer with an
// older copy: the QuicBaaS store is read with linearizable consistency,
// whatever level the client is configured with. A zone that is not stored is a
// quicbaas.ErrNotFound (see isConfirmedMiss); any other error is a failed
// read, which says nothing about the zone. Any other store has one kind of
// read, its Get.
func readStoredZone(ctx context.Context, zones dao.ZoneDAO, id uint64) (*entities.Zone, error) {
	if _, ok := zones.(*quicbaas.ZoneDAO); !ok {
		return zones.Get(ctx, id)
	}
	zone, found, err := storagelookup.Lookup[*entities.Zone](ctx, zones, id)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, quicbaas.ErrNotFound{EntityType: "Zone", ID: id}
	}
	return zone, nil
}

// errZoneIDTaken is the answer for a zone that is not stored and whose ID
// holds a zone of another name: a save under that ID would replace it.
var errZoneIDTaken = errors.New("dns: the zone's ID already holds a zone of another name")

// findStoredZone reads the named zone as readStoredZone does, under id, the ID
// it would be stored under now, or under the ID the store finds the name by: a
// configured zone keeps the explicit ID its configuration gives it. The zone
// is nil when none of the name is stored and id is free. When id holds a zone
// of another name, the error is errZoneIDTaken. The caller holds zoneChangeMu.
func findStoredZone(ctx context.Context, zones dao.ZoneDAO, name string, id uint64) (*entities.Zone, error) {
	ids := []uint64{id}
	indexed, err := zones.GetByName(ctx, name)
	var missing quicbaas.ErrNotFoundByIndex
	if err != nil && !errors.As(err, &missing) {
		return nil, err
	}
	if err == nil && indexed != nil && indexed.ID != id {
		ids = append(ids, indexed.ID)
	}
	taken := false
	for _, candidate := range ids {
		zone, err := readStoredZone(ctx, zones, candidate)
		if isConfirmedMiss(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if equalNames(zone.Name, name) {
			return zone, nil
		}
		taken = taken || candidate == id
	}
	if taken {
		return nil, errZoneIDTaken
	}
	return nil, nil
}
