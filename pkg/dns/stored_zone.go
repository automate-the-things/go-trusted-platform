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

	"github.com/jeremyhahn/go-trusted-platform/internal/storagelookup"
	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/dao"
	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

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
