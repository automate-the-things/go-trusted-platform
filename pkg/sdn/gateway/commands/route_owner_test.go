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
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/ipc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/process"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/rib"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/tunnel"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util/peercred"
)

// recordedRoutes is a route owner that records the calls of its producers.
type recordedRoutes struct {
	mu      sync.Mutex
	calls   []string
	missing []rib.RouteStatus
}

func (r *recordedRoutes) record(call string, p rib.Producer) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, call+" "+string(p))
}

func (r *recordedRoutes) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.calls...)
}

func (r *recordedRoutes) Lost(p rib.Producer) error { r.record("lost", p); return nil }

func (r *recordedRoutes) StartSession(p rib.Producer) (rib.Session, error) {
	r.record("register", p)
	return rib.Session{}, nil
}

func (r *recordedRoutes) EndOfSyncOriginating(p rib.Producer, _ []netip.Prefix) error {
	r.record("end originating", p)
	return nil
}

func (r *recordedRoutes) SyncRoutes(p rib.Producer, _ int, _ []rib.Route, _ []rib.Rule) ([]rib.RouteStatus, error) {
	r.record("sync", p)
	return r.missing, nil
}

func (r *recordedRoutes) AddRoutes(p rib.Producer, _ []rib.Route, _ []rib.Rule) ([]rib.RouteStatus, error) {
	r.record("add", p)
	return r.missing, nil
}

func (r *recordedRoutes) WithdrawRoutes(p rib.Producer, _ []rib.RouteKey, _ []rib.Rule) error {
	r.record("withdraw", p)
	return nil
}

func (r *recordedRoutes) EndOfSync(p rib.Producer) error         { r.record("end", p); return nil }
func (r *recordedRoutes) ListRoutes() ([]rib.RouteStatus, error) { return nil, nil }

func (r *recordedRoutes) WatchInstalled(ctx context.Context, p rib.Producer, send func(rib.FeedEvent) error) error {
	r.record("watch", p)
	if err := send(rib.FeedEvent{Sequence: 1, SnapshotEnd: true}); err != nil {
		return err
	}
	<-ctx.Done()
	return ctx.Err()
}

// serveRIB serves owner on the rib process's socket in dir, with this test
// process registered there as the named process.
func serveRIB(t *testing.T, dir string, owner ipc.RouteOwner, as string) {
	t.Helper()
	fd, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		t.Skipf("pidfd_open: %v", err)
	}
	defer unix.Close(fd)
	self, err := peercred.PidfdIdentityOf(fd)
	if err != nil {
		t.Skipf("kernel without pidfs: %v", err)
	}
	identity, err := ipc.NewIdentity(nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = identity.Close() })
	require.NoError(t, identity.SetPeers(map[string]peercred.PidfdIdentity{as: self}))

	def, err := process.DefinitionByName(process.RIBProcess)
	require.NoError(t, err)
	gw, err := gateway.NewGateway(&gateway.GatewayConfig{Enabled: true, ID: "gw-test"})
	require.NoError(t, err)
	server := ipc.NewServer(gw, withIdentity(servicePolicy(def, serviceOptions{}, nil), def, identity))
	server.SetServices(ipc.Services{Routes: func() (ipc.RouteOwner, error) { return owner, nil }})
	require.NoError(t, server.Listen(filepath.Join(dir, process.RIBProcess+".sock"), 0o600, -1))
	served := make(chan error, 1)
	go func() { served <- server.Serve() }()
	t.Cleanup(func() {
		server.Stop()
		assert.NoError(t, <-served)
	})
}

// Only a child that hosts a route producer without rib reaches rib over its
// socket, which lies next to the child's own. The BGP speaker and the tunnels
// each get their own way there.
func TestConnectRIB_OnlyForProducersWithoutRib(t *testing.T) {
	own := "/run/gatewayd/datapath.sock"
	assert.Equal(t, "/run/gatewayd/rib.sock", ribSocketFor([]string{gateway.ServiceFirewall, gateway.ServiceTunnels}, own))
	assert.Equal(t, "/run/gatewayd/rib.sock", ribSocketFor([]string{gateway.ServiceTransit}, "/run/gatewayd/bgp.sock"))
	assert.Empty(t, ribSocketFor([]string{gateway.ServiceProxy}, own))
	assert.Empty(t, ribSocketFor([]string{gateway.ServiceTransit, gateway.ServiceRIB}, own))
	assert.Empty(t, ribSocketFor([]string{gateway.ServiceTunnels, gateway.ServiceRIB}, own))

	cfg := &gateway.GatewayConfig{}
	require.NoError(t, connectRIB(cfg, []string{gateway.ServiceProxy}, own))
	assert.Nil(t, cfg.Host)

	require.NoError(t, connectRIB(cfg, []string{gateway.ServiceTransit}, own))
	assert.NotNil(t, cfg.Host.BGPRouteOwner)
	assert.Nil(t, cfg.Host.RouteOwner)
	require.NoError(t, cfg.Host.Close())
}

// The calls of the BGP speaker reach the rib process as the BGP producer, its
// feed comes back, and closing the host runtime ends the connection.
func TestConnectRIB_TheSpeakerReachesTheRibProcess(t *testing.T) {
	dir := shortSocketDir(t)
	owner := &recordedRoutes{}
	serveRIB(t, dir, owner, "bgp")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cfg := &gateway.GatewayConfig{}
	require.NoError(t, connectRIB(cfg, []string{gateway.ServiceTransit}, filepath.Join(dir, "bgp.sock")))
	routes := cfg.Host.BGPRouteOwner
	require.NotNil(t, routes)
	require.NoError(t, routes.Register(ctx))

	enough := errors.New("enough")
	var got rib.FeedEvent
	err := routes.WatchInstalled(ctx, func(event rib.FeedEvent) error {
		got = event
		return enough
	})
	require.ErrorIs(t, err, enough)
	assert.Equal(t, rib.FeedEvent{Sequence: 1, SnapshotEnd: true}, got)
	assert.Equal(t, []string{"register bgp", "watch bgp"}, owner.snapshot())

	require.NoError(t, cfg.Host.Close())
	assert.Nil(t, cfg.Host.BGPRouteOwner)
	require.Error(t, routes.Register(ctx), "the connection has ended")
}

// The calls of the tunnels producer reach the rib process as the producer of
// the datapath process, and closing the host runtime ends the connection,
// which rib is told as the loss of the producer.
func TestConnectRIB_ReachesTheRibProcessUntilTheRuntimeCloses(t *testing.T) {
	dir := shortSocketDir(t)
	route := rib.Route{Table: 101, Prefix: netip.MustParsePrefix("0.0.0.0/0"),
		NextHops: []rib.NextHop{{Gateway: netip.MustParseAddr("192.0.2.1"), Interface: "eth0"}}}
	owner := &recordedRoutes{missing: []rib.RouteStatus{{Producer: rib.Tunnels, Route: route, Reason: "no such device"}}}
	serveRIB(t, dir, owner, "datapath")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cfg := &gateway.GatewayConfig{}
	require.NoError(t, connectRIB(cfg, []string{gateway.ServiceTunnels}, filepath.Join(dir, "datapath.sock")))
	routes := cfg.Host.RouteOwner
	require.NotNil(t, routes)

	require.NoError(t, routes.Register(ctx))
	session, err := routes.WaitSession(ctx, 0)
	require.NoError(t, err)
	assert.NotZero(t, session)
	missing, err := routes.SyncRoutes(ctx, 101, []rib.Route{route}, nil)
	require.NoError(t, err)
	require.Len(t, missing, 1)
	assert.Equal(t, "no such device", missing[0].Reason)
	_, err = routes.AddRoutes(ctx, []rib.Route{route}, nil)
	require.NoError(t, err)
	require.NoError(t, routes.WithdrawRoutes(ctx, []rib.RouteKey{{Table: 101, Prefix: route.Prefix}}, nil))
	require.NoError(t, routes.EndOfSync(ctx))
	want := []string{"register tunnels", "sync tunnels", "add tunnels", "withdraw tunnels", "end tunnels"}
	assert.Equal(t, want, owner.snapshot())

	require.NoError(t, cfg.Host.Close())
	assert.Nil(t, cfg.Host.RouteOwner)
	assert.Eventually(t, func() bool {
		calls := owner.snapshot()
		return calls[len(calls)-1] == "lost tunnels"
	}, 10*time.Second, 10*time.Millisecond, "the end of the connection is the loss of the producer")
}

// A rib process that is away is an absent route owner, which the producer
// waits for; any other error is its answer.
func TestRibClient_AnAbsentRibIsAnAbsentRouteOwner(t *testing.T) {
	routes, err := dialRIB(filepath.Join(shortSocketDir(t), "rib.sock"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = routes.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.ErrorIs(t, routes.Register(ctx), tunnel.ErrRouteOwnerUnavailable)

	require.NoError(t, ribError(nil))
	for _, code := range []codes.Code{codes.Unavailable, codes.PermissionDenied, codes.Unauthenticated, codes.FailedPrecondition} {
		require.ErrorIs(t, ribError(status.Error(code, "refused")), tunnel.ErrRouteOwnerUnavailable, code.String())
	}
	invalid := status.Error(codes.InvalidArgument, "bad route")
	require.ErrorIs(t, ribError(invalid), invalid)
	assert.False(t, errors.Is(ribError(invalid), tunnel.ErrRouteOwnerUnavailable))
}
