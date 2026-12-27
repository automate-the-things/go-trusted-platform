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

	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/mocks"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestResolveName_UnreadableZoneIsAnError: when the zone that holds the name
// cannot be read, its parent zone does not answer in its place.
func TestResolveName_UnreadableZoneIsAnError(t *testing.T) {
	svc, dao := createServiceWithMockDAO(t, "tenant-1")
	addResolveTestZones(dao)
	parent, err := dao.GetByName(context.Background(), "example.com.")
	require.NoError(t, err)

	dao.GetFunc = func(_ context.Context, id uint64) (*entities.Zone, error) {
		switch id {
		case util.NewID([]byte("sub.example.com.")):
			return nil, mocks.ErrMockGet
		case parent.ID:
			return parent, nil
		default:
			return nil, mocks.ErrZoneNotFound
		}
	}

	resolution, err := ResolveName(context.Background(), svc, "host.sub.example.com.", "A")
	require.ErrorIs(t, err, mocks.ErrMockGet)
	assert.Nil(t, resolution)
}
