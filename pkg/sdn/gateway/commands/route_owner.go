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

package commands

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/bgp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/ipc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/process"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/rib"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/tunnel"
)

// ribSocketFor returns the rib process's control socket for a child that
// hosts the tunnels or the BGP speaker, or "" for one that does not need it.
// The supervisor binds every child's socket in one directory, named after its
// process.
func ribSocketFor(hosted []string, ownSocket string) string {
	produces := slices.Contains(hosted, gateway.ServiceTunnels) || slices.Contains(hosted, gateway.ServiceTransit)
	if !produces || slices.Contains(hosted, gateway.ServiceRIB) {
		return ""
	}
	return filepath.Join(filepath.Dir(ownSocket), process.RIBProcess+".sock")
}

// connectRIB gives the host runtime of a child that hosts the tunnels or the
// BGP speaker its way to the rib process. rib knows a producer by its process,
// so no child hosts both. The host runtime's Close ends the connection.
func connectRIB(cfg *gateway.GatewayConfig, hosted []string, ownSocket string) error {
	socket := ribSocketFor(hosted, ownSocket)
	if socket == "" {
		return nil
	}
	owner, err := dialRIB(socket)
	if err != nil {
		return err
	}
	if cfg.Host == nil {
		cfg.Host = &gateway.HostRuntime{}
	}
	if slices.Contains(hosted, gateway.ServiceTransit) {
		cfg.Host.BGPRouteOwner = owner
		return nil
	}
	cfg.Host.RouteOwner = owner
	return nil
}

// ribClient is a producer's way to the rib process.
type ribClient struct{ client *ipc.Client }

var (
	_ tunnel.RouteOwner = ribClient{}
	_ bgp.RouteOwner    = ribClient{}
)

// dialRIB returns the route owner behind socket. The connection is made at
// the first call and made again whenever the rib process is replaced.
func dialRIB(socket string) (ribClient, error) {
	client, err := ipc.Dial(socket)
	if err != nil {
		return ribClient{}, err
	}
	return ribClient{client: client}, nil
}

// Close implements io.Closer.
func (c ribClient) Close() error { return c.client.Close() }

// WaitSession implements tunnel.RouteOwner and bgp.RouteOwner: the rib
// process forgets a producer with its connection, so every connection is a
// session.
func (c ribClient) WaitSession(ctx context.Context, after uint64) (uint64, error) {
	return c.client.WaitPeerConnection(ctx, after)
}

func (c ribClient) Register(ctx context.Context) error {
	return ribError(c.client.RegisterRoutes(ctx))
}

func (c ribClient) SyncRoutes(ctx context.Context, table int, routes []rib.Route, rules []rib.Rule) ([]rib.RouteStatus, error) {
	missing, err := c.client.SyncRoutes(ctx, table, routes, rules)
	return missing, ribError(err)
}

func (c ribClient) AddRoutes(ctx context.Context, routes []rib.Route, rules []rib.Rule) ([]rib.RouteStatus, error) {
	missing, err := c.client.AddRoutes(ctx, routes, rules)
	return missing, ribError(err)
}

func (c ribClient) WithdrawRoutes(ctx context.Context, keys []rib.RouteKey, rules []rib.Rule) error {
	return ribError(c.client.WithdrawRoutes(ctx, keys, rules))
}

func (c ribClient) EndOfSync(ctx context.Context) error {
	return ribError(c.client.EndOfSync(ctx))
}

// WatchInstalled implements bgp.RouteOwner.
func (c ribClient) WatchInstalled(ctx context.Context, each func(rib.FeedEvent) error) error {
	return ribError(c.client.WatchInstalled(ctx, each))
}

// ribError marks the refusals that end by themselves: the rib process is
// away, it does not know this process yet (the supervisor names it once both
// run), or it has lost the registration with the earlier connection.
func ribError(err error) error {
	switch status.Code(err) {
	case codes.Unavailable, codes.PermissionDenied, codes.Unauthenticated, codes.FailedPrecondition:
		return fmt.Errorf("%w: %w", tunnel.ErrRouteOwnerUnavailable, err)
	default:
		return err
	}
}
