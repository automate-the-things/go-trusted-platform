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

package dao

import (
	"context"

	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
)

type ZoneDAO interface {
	datastore.GenericDAO[*entities.Zone]
	GetByName(ctx context.Context, name string) (*entities.Zone, error)
	// ForEach calls fn with every stored zone and leaves none out: a zone
	// that does not decode is an error, and a zone deleted meanwhile hides
	// no other. datastore.ErrStopIteration from fn ends it without an error.
	ForEach(ctx context.Context, fn func(*entities.Zone) error) error
}
