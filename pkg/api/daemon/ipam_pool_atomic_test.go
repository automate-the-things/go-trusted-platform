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
	restgateway "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/gateway"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// racingAllocator renames the pool just before every pool write reaches the
// backend: the other client's update that lands between a read and a write.
type racingAllocator struct {
	ipam.Allocator
}

func (a racingAllocator) race(ctx context.Context, poolID string) error {
	_, err := a.Allocator.ModifyPool(ctx, poolID, func(p *ipam.Pool) error {
		p.Name = "renamed-meanwhile"
		return nil
	})
	return err
}

func (a racingAllocator) UpdatePool(ctx context.Context, pool *ipam.Pool) error {
	if err := a.race(ctx, pool.ID); err != nil {
		return err
	}
	return a.Allocator.UpdatePool(ctx, pool)
}

func (a racingAllocator) ModifyPool(ctx context.Context, poolID string, change func(*ipam.Pool) error) (*ipam.Pool, error) {
	if err := a.race(ctx, poolID); err != nil {
		return nil, err
	}
	return a.Allocator.ModifyPool(ctx, poolID, change)
}

// TestIPAMPoolUpdate_KeepsConcurrentChange updates the description through
// every transport's server side while another client renames the pool: both
// changes hold.
func TestIPAMPoolUpdate_KeepsConcurrentChange(t *testing.T) {
	ctx := context.Background()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	for name, update := range map[string]func(ipam.Allocator) error{
		"grpc": func(a ipam.Allocator) error {
			_, err := NewGatewayService(WithIPAMAllocator(a)).UpdateIPAMPool(ctx, &platformv1.UpdateIPAMPoolRequest{Id: "prov", Description: "edge"})
			return err
		},
		"webservice": func(a ipam.Allocator) error {
			_, err := NewGatewayService(WithIPAMAllocator(a)).PatchIPAMPool(ctx, "prov", &restgateway.IPAMPoolRequest{Description: "edge"})
			return err
		},
		"rest": func(a ipam.Allocator) error {
			_, err := newGatewayRESTService(a, logger).UpdateIPAMPool(ctx, "prov", &rest.UpdateIPAMPoolRequest{Description: "edge"})
			return err
		},
		"quic": func(a ipam.Allocator) error {
			_, err := newFullGatewayQUICAdapter(a, nil, nil, nil, nil, nil).UpdateIPAMPool(ctx, "prov", &quic.UpdateIPAMPoolOptions{Description: "edge"})
			return err
		},
		"mcp": func(a ipam.Allocator) error {
			_, err := NewMCPServiceProvider(&MCPServiceProviderConfig{IPAMService: a}).GatewayIPAMPoolUpdate(ctx, "prov", &mcp.IPAMPoolUpdateRequest{Description: "edge"})
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			backend := backends.NewMemoryBackend()
			require.NoError(t, backend.CreatePool(ctx, &ipam.Pool{ID: "prov", Name: "prov", CIDR: netip.MustParsePrefix(windowCIDR)}))
			require.NoError(t, update(racingAllocator{backend}))
			got, err := backend.GetPool(ctx, "prov")
			require.NoError(t, err)
			assert.Equal(t, "edge", got.Description)
			assert.Equal(t, "renamed-meanwhile", got.Name, "a concurrent update was lost")
		})
	}
}

// TestIPAMPoolUpdate_InvalidGateway verifies each transport still names a
// malformed gateway as the caller's error, and stores nothing.
func TestIPAMPoolUpdate_InvalidGateway(t *testing.T) {
	ctx := context.Background()
	backend := backends.NewMemoryBackend()
	require.NoError(t, backend.CreatePool(ctx, &ipam.Pool{ID: "prov", Name: "prov", CIDR: netip.MustParsePrefix(windowCIDR)}))
	svc := NewGatewayService(WithIPAMAllocator(backend))

	_, err := svc.UpdateIPAMPool(ctx, &platformv1.UpdateIPAMPoolRequest{Id: "prov", Name: "x", Gateway: "nope"})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	_, err = svc.PatchIPAMPool(ctx, "prov", &restgateway.IPAMPoolRequest{Name: "x", Gateway: "nope"})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	_, err = newFullGatewayQUICAdapter(backend, nil, nil, nil, nil, nil).UpdateIPAMPool(ctx, "prov", &quic.UpdateIPAMPoolOptions{Name: "x", Gateway: "nope"})
	assert.ErrorIs(t, err, quic.ErrGatewayInvalidIPAddress)

	_, err = svc.PatchIPAMPool(ctx, "", &restgateway.IPAMPoolRequest{})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	_, err = svc.PatchIPAMPool(ctx, "missing", &restgateway.IPAMPoolRequest{})
	assert.Equal(t, codes.NotFound, status.Code(err))
	_, err = NewGatewayService().PatchIPAMPool(ctx, "prov", &restgateway.IPAMPoolRequest{})
	assert.Error(t, err, "no allocator configured")

	got, err := backend.GetPool(ctx, "prov")
	require.NoError(t, err)
	assert.Equal(t, "prov", got.Name)
}
