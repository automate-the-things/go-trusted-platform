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
	"io"
	"log/slog"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/mcp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/quic"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam/backends"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// planPoolID is the one pool planPoolAllocator holds read-only.
const planPoolID = "plan"

// planPoolAllocator returns an allocator holding one pool of the network
// plan, guarded as platformd guards it.
func planPoolAllocator(t *testing.T) ipam.Allocator {
	t.Helper()
	backend := backends.NewMemoryBackend()
	require.NoError(t, backend.CreatePool(context.Background(), &ipam.Pool{
		ID: planPoolID, Name: planPoolID, CIDR: netip.MustParsePrefix(windowCIDR),
	}))
	return ipam.WithReadOnlyPools(backend, []string{planPoolID})
}

// TestIPAMPlanPool_ReadOnly drives an update and a delete of a network plan
// pool through each server-side implementation: each refuses both with its
// own precondition class, and the pool stays as it was.
func TestIPAMPlanPool_ReadOnly(t *testing.T) {
	ctx := context.Background()
	renamed := "renamed"

	tests := []struct {
		name    string
		update  func(ipam.Allocator) error
		remove  func(ipam.Allocator) error
		refused func(*testing.T, error)
	}{
		{
			name: "gRPC",
			update: func(a ipam.Allocator) error {
				_, err := NewGatewayService(WithIPAMAllocator(a)).UpdateIPAMPool(ctx, &platformv1.UpdateIPAMPoolRequest{
					Id: planPoolID, Name: renamed, DefaultLeaseDurationNanos: -1, InactivityTimeoutNanos: -1,
				})
				return err
			},
			remove: func(a ipam.Allocator) error {
				_, err := NewGatewayService(WithIPAMAllocator(a)).DeleteIPAMPool(ctx, &platformv1.DeleteIPAMPoolRequest{Id: planPoolID})
				return err
			},
			refused: func(t *testing.T, err error) {
				assert.Equal(t, codes.FailedPrecondition, status.Code(err), "%v", err)
			},
		},
		{
			name: "REST",
			update: func(a ipam.Allocator) error {
				_, err := newGatewayRESTService(a, slog.New(slog.NewTextHandler(io.Discard, nil))).
					UpdateIPAMPool(ctx, planPoolID, &rest.UpdateIPAMPoolRequest{Name: renamed})
				return err
			},
			remove: func(a ipam.Allocator) error {
				return newGatewayRESTService(a, slog.New(slog.NewTextHandler(io.Discard, nil))).DeleteIPAMPool(ctx, planPoolID)
			},
			refused: func(t *testing.T, err error) {
				var target rest.ErrIPAMPoolReadOnly
				if assert.ErrorAs(t, err, &target) {
					assert.Contains(t, target.Reason, planPoolID)
				}
			},
		},
		{
			name: "QUIC",
			update: func(a ipam.Allocator) error {
				_, err := newFullGatewayQUICAdapter(a, nil, nil, nil, nil, nil).
					UpdateIPAMPool(ctx, planPoolID, &quic.UpdateIPAMPoolOptions{Name: renamed})
				return err
			},
			remove: func(a ipam.Allocator) error {
				return newFullGatewayQUICAdapter(a, nil, nil, nil, nil, nil).DeleteIPAMPool(ctx, planPoolID)
			},
			refused: func(t *testing.T, err error) {
				assert.ErrorIs(t, err, quic.ErrGatewayPreconditionFailed)
			},
		},
		{
			name: "MCP",
			update: func(a ipam.Allocator) error {
				_, err := NewMCPServiceProvider(&MCPServiceProviderConfig{IPAMService: a}).
					GatewayIPAMPoolUpdate(ctx, planPoolID, &mcp.IPAMPoolUpdateRequest{Name: renamed})
				return err
			},
			remove: func(a ipam.Allocator) error {
				return NewMCPServiceProvider(&MCPServiceProviderConfig{IPAMService: a}).GatewayIPAMPoolDelete(ctx, planPoolID)
			},
			refused: func(t *testing.T, err error) {
				assert.ErrorIs(t, err, ipam.ErrPoolReadOnly)
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			alloc := planPoolAllocator(t)
			tt.refused(t, tt.update(alloc))
			tt.refused(t, tt.remove(alloc))

			pool, err := alloc.GetPool(ctx, planPoolID)
			require.NoError(t, err, "the pool is still there")
			assert.Equal(t, planPoolID, pool.Name)
		})
	}
}
