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

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/quic"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/zone"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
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

// zoneQUICService is what both QUIC adapters offer for zones.
type zoneQUICService interface {
	CreateNetworkZone(context.Context, *quic.CreateNetworkZoneOptions) (*quic.NetworkZoneInfo, error)
	UpdateNetworkZone(context.Context, string, *quic.UpdateNetworkZoneOptions) (*quic.NetworkZoneInfo, error)
}

// TestQUICZoneRequests_OffsetOutsideBlock decodes a zone request as the QUIC
// handler does and hands it to each adapter: an offset above the block is
// refused as given and the zone service is not called, and 99 is passed on.
func TestQUICZoneRequests_OffsetOutsideBlock(t *testing.T) {
	ctx := context.Background()
	payload := func(t *testing.T, offset any) []byte {
		t.Helper()
		// The wire keys are the Go field names of the request.
		data, err := quicwire.EncodePayload(map[string]any{
			"Name": "lab",
			"Opts": map[string]any{"Name": "lab", "Offset": offset},
		})
		require.NoError(t, err)
		return data
	}
	adapters := map[string]func(gateway.ZoneService) zoneQUICService{
		"zone adapter": func(z gateway.ZoneService) zoneQUICService { return &zoneGatewayAdapter{zoneSvc: z} },
		"full adapter": func(z gateway.ZoneService) zoneQUICService { return &fullGatewayQUICAdapter{zoneSvc: z} },
	}
	calls := map[string]func(*testing.T, zoneQUICService, any) error{
		"create": func(t *testing.T, a zoneQUICService, offset any) error {
			var req quic.GatewayCreateNetworkZoneRequest
			require.NoError(t, quicwire.DecodePayload(payload(t, offset), &req))
			_, err := a.CreateNetworkZone(ctx, req.Opts)
			return err
		},
		"update": func(t *testing.T, a zoneQUICService, offset any) error {
			var req quic.GatewayUpdateNetworkZoneRequest
			require.NoError(t, quicwire.DecodePayload(payload(t, offset), &req))
			_, err := a.UpdateNetworkZone(ctx, req.Name, req.Opts)
			return err
		},
	}
	outside := []any{uint64(100), uint64(256), uint64(265), uint64(math.MaxUint32) + 10, uint64(math.MaxUint64), int64(-1)}
	for adapterName, adapter := range adapters {
		for name, call := range calls {
			for _, offset := range outside {
				t.Run(fmt.Sprintf("%s %s refuses %d", adapterName, name, offset), func(t *testing.T) {
					rec := &offsetRecorder{}

					err := call(t, adapter(rec), offset)

					assert.ErrorIs(t, err, quic.ErrGatewayZoneInvalid)
					assert.ErrorContains(t, err, "zone offset must be between 0 and 99, got ")
					if n, ok := offset.(uint64); ok {
						assert.ErrorContains(t, err, fmt.Sprintf("got %d", n))
					}
					assert.Empty(t, rec.offsets, "the zone service is not called")
				})
			}
			t.Run(adapterName+" "+name+" passes on 99", func(t *testing.T) {
				rec := &offsetRecorder{}

				require.NoError(t, call(t, adapter(rec), uint64(zone.MaxOffset)))

				assert.Equal(t, []zone.Offset{99}, rec.offsets)
			})
		}
	}
}
