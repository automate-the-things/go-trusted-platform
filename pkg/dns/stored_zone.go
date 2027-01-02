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
	"time"

	"github.com/jeremyhahn/go-trusted-platform/internal/storagelookup"
	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/dao"
	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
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

// zoneScanPageSize is the page size of the scan in zoneIDs.
const zoneScanPageSize = 1000

// zoneIDs scans the whole zone table, whoever holds the zones, and returns the
// IDs the named zones are stored under, by zoneNameKey. Names compare absolute
// and without regard to letter case. A name no zone has is left out. A list
// reports a missing shard or route as an error, which a read by ID may answer
// as a missing row, so a scan that succeeds shows that a name is free.
func zoneIDs(ctx context.Context, zones dao.ZoneDAO, names ...string) (map[string]uint64, error) {
	wanted := make(map[string]struct{}, len(names))
	for _, name := range names {
		wanted[zoneNameKey(name)] = struct{}{}
	}
	ids := make(map[string]uint64, len(wanted))
	err := zones.ForEachPage(ctx, datastore.PageQuery{Page: 1, PageSize: zoneScanPageSize},
		func(page datastore.PageResult[*entities.Zone]) error {
			for _, zone := range page.Entities {
				key := zoneNameKey(zone.Name)
				if _, ok := wanted[key]; !ok {
					continue
				}
				if _, seen := ids[key]; !seen {
					ids[key] = zone.ID
				}
				if len(ids) == len(wanted) {
					return datastore.ErrStopIteration
				}
			}
			return nil
		})
	if err != nil {
		return nil, err
	}
	return ids, nil
}

// zoneRead reads the zone stored under an ID. A zone that is not stored is a
// quicbaas.ErrNotFound.
type zoneRead func(ctx context.Context, id uint64) (*entities.Zone, error)

// lookUpZone is the one way a zone is found by its name. It reads the zone
// under id, the ID the name would be stored under now, and, when that is not
// the zone, under the ID scan finds the name by: a configured zone keeps the
// explicit ID its configuration gives it, and a name may be stored in another
// letter case. The zone is nil when none of the name is stored and id is free.
// When id holds a zone of another name, the error is errZoneIDTaken. The
// tenant is not checked.
func lookUpZone(
	ctx context.Context, name string, id uint64, read zoneRead,
	scan func() (map[string]uint64, error)) (*entities.Zone, error) {

	key := zoneNameKey(name)
	zone, err := read(ctx, id)
	if err != nil && !isConfirmedMiss(err) {
		return nil, err
	}
	taken := err == nil
	if taken && zoneNameKey(zone.Name) == key {
		return zone, nil
	}

	ids, err := scan()
	if err != nil {
		return nil, err
	}
	if other, ok := ids[key]; ok && other != id {
		zone, err = read(ctx, other)
		if err != nil && !isConfirmedMiss(err) {
			return nil, err
		}
		if err == nil && zoneNameKey(zone.Name) == key {
			return zone, nil
		}
	}
	if taken {
		return nil, errZoneIDTaken
	}
	return nil, nil
}

// findStoredZone is lookUpZone for a caller that saves the zone again, or
// creates it when there is none: it reads as readStoredZone does. The caller
// holds zoneChangeMu.
func findStoredZone(ctx context.Context, zones dao.ZoneDAO, name string, id uint64) (*entities.Zone, error) {
	zone, err := lookUpZone(ctx, name, id,
		func(ctx context.Context, id uint64) (*entities.Zone, error) { return readStoredZone(ctx, zones, id) },
		func() (map[string]uint64, error) { return zoneIDs(ctx, zones, name) })
	if err != nil || zone != nil {
		return zone, err
	}
	// The scan leaves out a row it cannot decode, whose name is unknown. The
	// read by name reports such a row, so the name does not pass for free.
	var missing quicbaas.ErrNotFoundByIndex
	if _, err := zones.GetByName(ctx, name); err != nil && !errors.As(err, &missing) {
		return nil, err
	}
	return nil, nil
}

// checkZoneFree returns nil when no zone of the name is stored, whoever holds
// it, and id is free. A name or an ID that is taken is ErrZoneAlreadyExists.
func checkZoneFree(ctx context.Context, zones dao.ZoneDAO, name string, id uint64) error {
	stored, err := findStoredZone(ctx, zones, name, id)
	switch {
	case errors.Is(err, errZoneIDTaken):
		return &SentinelCauseError{Sentinel: ErrZoneAlreadyExists, Cause: err}
	case err != nil:
		return &ZoneError{Op: "look up", Zone: name, Err: err}
	case stored != nil:
		return ErrZoneAlreadyExists
	}
	return nil
}

// stampCreation marks zone as created now. The mark tells two zones apart that
// were stored under one name, and so under one ID, one after the other.
func stampCreation(zone *entities.Zone) {
	zone.CreatedAt = time.Now().UTC().Round(0)
}

// replacedZone reads the zone a save of zone replaces: the one stored under
// its ID now. It is ErrZoneNotFound when there is none, when the ID holds a
// zone of another name, and when the zone was deleted and created again since
// zone was read. The caller holds zoneChangeMu.
func replacedZone(ctx context.Context, zones dao.ZoneDAO, zone *entities.Zone) (*entities.Zone, error) {
	stored, err := readStoredZone(ctx, zones, zone.ID)
	if err != nil && !isConfirmedMiss(err) {
		return nil, &ZoneError{Op: "look up", Zone: zone.Name, Err: err}
	}
	if err != nil || !isSameCreation(stored, zone) {
		return nil, &ZoneError{Op: "save", Zone: zone.Name, Err: ErrZoneNotFound}
	}
	return stored, nil
}

// isSameCreation reports whether stored, read under the ID of zone, is the zone
// that zone was read from, and not another one created under the ID since. Zones
// stored before they were marked have no mark and count as one creation.
func isSameCreation(stored, zone *entities.Zone) bool {
	return zoneNameKey(stored.Name) == zoneNameKey(zone.Name) && stored.CreatedAt.Equal(zone.CreatedAt)
}
