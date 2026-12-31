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

package dhcp

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
)

// errZoneListing964 is the failure the stub allocator returns from
// ListPoolsByZone.
type errZoneListing964 struct{}

func (errZoneListing964) Error() string { return "zone listing unavailable" }

// zoneListFailAllocator fails ListPoolsByZone; ResolvePoolForZone calls no
// other Allocator method on the zone path, so the embedded nil interface is
// never reached.
type zoneListFailAllocator struct {
	ipam.Allocator
}

func (zoneListFailAllocator) ListPoolsByZone(context.Context, string) ([]*ipam.Pool, error) {
	return nil, errZoneListing964{}
}

func TestResolvePoolForZone_ListError_Propagates(t *testing.T) {
	poolID, res, err := ResolvePoolForZone(context.Background(), zoneListFailAllocator{}, "", "provisioning")

	var target errZoneListing964
	require.ErrorAs(t, err, &target)
	assert.Empty(t, poolID)
	assert.Equal(t, PoolResolution(0), res)
}

func TestZonePoolErrors_Messages(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{
			name: "no pool for zone",
			err:  ErrNoPoolForZone{Zone: "storage"},
			want: `dhcp: no ipam pool found for zone "storage"`,
		},
		{
			name: "ambiguous zone pool",
			err:  ErrAmbiguousZonePool{Zone: "provisioning", Count: 3},
			want: `dhcp: zone "provisioning" matches 3 ipam pools; set an explicit pool binding to resolve ambiguity`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.err.Error())
		})
	}
}
