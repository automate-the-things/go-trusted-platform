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

package daemon

import (
	"context"
	"fmt"
	"math"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/zone"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// offsetRecorder is a zone service that records the offsets it is given.
type offsetRecorder struct {
	gateway.ZoneService
	offsets []zone.Offset
}

func (r *offsetRecorder) Create(_ context.Context, cfg zone.ZoneConfig) (*gateway.ZoneRecord, bool, error) {
	r.offsets = append(r.offsets, cfg.Offset)
	return &gateway.ZoneRecord{Config: cfg}, false, nil
}

func (r *offsetRecorder) Update(_ context.Context, _ zone.Zone, cfg zone.ZoneConfig) (*gateway.ZoneRecord, bool, error) {
	r.offsets = append(r.offsets, cfg.Offset)
	return &gateway.ZoneRecord{Config: cfg}, false, nil
}

// TestSDNServiceZones_OffsetOutsideBlock refuses an offset above an
// environment block as given, before the zone service sees it, and passes on
// the highest offset inside the block.
func TestSDNServiceZones_OffsetOutsideBlock(t *testing.T) {
	ctx := context.Background()
	calls := map[string]func(*SDNService, uint32) error{
		"create": func(s *SDNService, offset uint32) error {
			cfg := labProto()
			cfg.Offset = offset
			_, err := s.CreateNetworkZone(ctx, &platformv1.CreateNetworkZoneRequest{Config: cfg})
			return err
		},
		"update": func(s *SDNService, offset uint32) error {
			cfg := labProto()
			cfg.Offset = offset
			_, err := s.UpdateNetworkZone(ctx, &platformv1.UpdateNetworkZoneRequest{Name: "lab", Config: cfg})
			return err
		},
	}
	for name, call := range calls {
		for _, offset := range []uint32{100, 256, 265, math.MaxUint32} {
			t.Run(fmt.Sprintf("%s refuses %d", name, offset), func(t *testing.T) {
				rec := &offsetRecorder{}
				s := &SDNService{}
				s.WithZoneService(rec)

				err := call(s, offset)

				assert.Equal(t, codes.InvalidArgument, status.Code(err))
				assert.ErrorContains(t, err, fmt.Sprintf("zone offset must be between 0 and 99, got %d", offset))
				assert.Empty(t, rec.offsets, "the zone service is not called")
			})
		}
		t.Run(name+" passes on 99", func(t *testing.T) {
			rec := &offsetRecorder{}
			s := &SDNService{}
			s.WithZoneService(rec)

			require.NoError(t, call(s, uint32(zone.MaxOffset)))

			assert.Equal(t, []zone.Offset{99}, rec.offsets)
		})
	}
}
