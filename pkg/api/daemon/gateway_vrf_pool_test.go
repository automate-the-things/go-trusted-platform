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
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/quic"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
	ipamBackends "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam/backends"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// TestGatewayAllocate_PoolOfVRFRefused verifies that no gateway service takes
// an address of a pool with a VRF, which it could not release by address, and
// that each still allocates and releases in the platform's scope.
func TestGatewayAllocate_PoolOfVRFRefused(t *testing.T) {
	ctx := context.Background()
	alloc := ipamBackends.NewMemoryBackend()
	t.Cleanup(func() { _ = alloc.Close() })
	cidr := netip.MustParsePrefix("198.18.0.0/24")
	require.NoError(t, alloc.CreatePool(ctx, &ipam.Pool{ID: "platform", Name: "platform", CIDR: cidr}))
	require.NoError(t, alloc.CreatePool(ctx, &ipam.Pool{ID: "tenant", Name: "tenant", VRF: "tenant-a", CIDR: cidr}))

	grpcService := NewGatewayService()
	grpcService.SetIPAMAllocator(alloc)
	restService := newGatewayRESTService(alloc, nil)
	quicAdapter := newFullGatewayQUICAdapter(alloc, nil, nil, nil, nil, nil)
	var tools gatewayIPAMTools
	tools.SetIPAMAllocator(alloc)

	const addr = "198.18.0.10"
	for _, tc := range []struct {
		name     string
		allocate func(poolID string) error
		refused  func(t *testing.T, err error)
	}{
		{
			name: "gRPC",
			allocate: func(poolID string) error {
				_, err := grpcService.AllocateIP(ctx, &platformv1.AllocateIPRequest{PoolId: poolID, DeviceId: "dev"})
				return err
			},
			refused: func(t *testing.T, err error) { assert.Equal(t, codes.NotFound, status.Code(err)) },
		},
		{
			name: "REST",
			allocate: func(poolID string) error {
				_, err := restService.AllocateIP(ctx, poolID, "dev", "")
				return err
			},
			refused: func(t *testing.T, err error) { assert.ErrorIs(t, err, rest.ErrIPAMPoolNotFound{}) },
		},
		{
			name: "MCP",
			allocate: func(poolID string) error {
				_, err := tools.GatewayIPAMAllocate(ctx, poolID, "dev", "")
				return err
			},
			refused: func(t *testing.T, err error) { assert.ErrorIs(t, err, ipam.ErrPoolNotFound) },
		},
		{
			name: "QUIC",
			allocate: func(poolID string) error {
				_, err := quicAdapter.AllocateIP(ctx, poolID, &quic.AllocateIPOptions{Owner: "dev"})
				return err
			},
			refused: func(t *testing.T, err error) { assert.ErrorIs(t, err, quic.ErrGatewayPoolNotFound) },
		},
		{
			name: "QUIC address",
			allocate: func(poolID string) error {
				_, err := quicAdapter.AllocateIP(ctx, poolID, &quic.AllocateIPOptions{Owner: "dev", IPAddress: addr})
				return err
			},
			refused: func(t *testing.T, err error) { assert.ErrorIs(t, err, quic.ErrGatewayPoolNotFound) },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.allocate("tenant")
			require.Error(t, err)
			tc.refused(t, err)
			held, err := alloc.GetAllocationsByPool(ctx, "tenant")
			require.NoError(t, err)
			assert.Empty(t, held)

			require.NoError(t, tc.allocate("platform"))
			active, err := activeAllocations(ctx, alloc, "platform")
			require.NoError(t, err)
			require.Len(t, active, 1)
			require.NoError(t, restService.ReleaseIP(ctx, active[0].IP.String()))
		})
	}
}
