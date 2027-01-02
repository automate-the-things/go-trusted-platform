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

package gateway

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	api "github.com/osrg/gobgp/v4/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/bgp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/rib"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/tunnel"
)

// routedUplinks is an uplink manager whose routes go to a route owner.
type routedUplinks struct {
	*fakeUplinkManager
	endErr, routesErr, closeErr error
}

func (r *routedUplinks) EndOfSync(context.Context) error {
	r.log.add("end-of-sync")
	return r.endErr
}

func (r *routedUplinks) RoutesErr() error { return r.routesErr }

func (r *routedUplinks) Close(ctx context.Context) error {
	return errors.Join(r.fakeUplinkManager.Close(ctx), r.closeErr)
}

func routedBackend(uplinks *routedUplinks, manager *fakeTunnelManager) *tunnelsBackend {
	return &tunnelsBackend{
		manager:       &recordingTunnels{fakeTunnelManager: manager, log: uplinks.log},
		uplinks:       uplinks,
		uplinkConfigs: []tunnel.UplinkConfig{{Name: "isp-a"}},
		configs:       []tunnel.TunnelConfig{{Name: "gre1"}},
	}
}

// The synchronization ends after every uplink and every tunnel's pin is in
// place, or the route owner would remove what is still to come.
func TestTunnelsBackend_EndsTheSyncAfterUplinksAndTunnels(t *testing.T) {
	uplinks := &routedUplinks{fakeUplinkManager: &fakeUplinkManager{log: &eventLog{}}}
	backend := routedBackend(uplinks, &fakeTunnelManager{})
	require.NoError(t, backend.Start(context.Background()))
	assert.Equal(t, []string{"uplink:isp-a", "tunnel:gre1", "end-of-sync"}, uplinks.log.snapshot())
}

// The route owner's errors reach the caller of Start, and a failed start's
// cleanup reports what it left behind.
func TestTunnelsBackend_RouteOwnerErrorsReachTheCaller(t *testing.T) {
	refused, left := errors.New("rib refused"), errors.New("a rule stays")

	uplinks := &routedUplinks{fakeUplinkManager: &fakeUplinkManager{log: &eventLog{}}, endErr: refused}
	backend := routedBackend(uplinks, &fakeTunnelManager{})
	require.ErrorIs(t, backend.Start(context.Background()), refused)
	assert.False(t, backend.Active())
	assert.Zero(t, uplinks.closed, "the configured tunnels stay")

	uplinks = &routedUplinks{fakeUplinkManager: &fakeUplinkManager{log: &eventLog{}, ensureErr: refused}, closeErr: left}
	err := routedBackend(uplinks, &fakeTunnelManager{}).Start(context.Background())
	require.ErrorIs(t, err, refused)
	require.ErrorIs(t, err, left)

	uplinks = &routedUplinks{fakeUplinkManager: &fakeUplinkManager{log: &eventLog{}}, closeErr: left}
	err = routedBackend(uplinks, &fakeTunnelManager{ensureErr: map[string]error{"gre1": refused}}).Start(context.Background())
	require.ErrorIs(t, err, refused)
	require.ErrorIs(t, err, left)
}

// The service is unhealthy while the route owner lacks a route of an uplink.
func TestTunnelsBackend_UnhealthyWhileRoutesAreMissing(t *testing.T) {
	uplinks := &routedUplinks{fakeUplinkManager: &fakeUplinkManager{log: &eventLog{}}}
	backend := routedBackend(uplinks, &fakeTunnelManager{statuses: map[string]tunnel.TunnelStatus{
		"gre1": {Name: "gre1", State: tunnel.TunnelStateUp},
	}})
	require.NoError(t, backend.Start(context.Background()))
	assert.True(t, backend.Healthy())
	uplinks.routesErr = errors.New("no such device")
	assert.False(t, backend.Healthy())
	uplinks.routesErr = nil
	assert.True(t, backend.Healthy())
}

// ribGateway runs a gateway whose rib service admits the tunnels producer.
func ribGateway(t *testing.T) *Gateway {
	t.Helper()
	cfg := baseGatewayConfig("hosted-routes")
	cfg.Tunnels = []TunnelConfig{{Name: "gre1", Type: "gre", Local: "192.0.2.1", Remote: "198.51.100.1", TunnelIP: "203.0.113.1/30"}}
	cfg.Host = &HostRuntime{TunnelManager: &fakeTunnelManager{}}
	gw := startGateway(t, cfg)
	t.Cleanup(func() { _ = gw.Stop(context.Background()) })
	return gw
}

// Every start of the rib service in the same process is a new session, on
// which the producer has to register again.
func TestHostedRoutes_EveryStartOfRibIsASession(t *testing.T) {
	gw := ribGateway(t)
	routes := &hostedRoutes{gateway: gw, producer: rib.Tunnels}
	ctx, stop := context.WithTimeout(context.Background(), 10*time.Second)
	defer stop()

	first, err := routes.WaitSession(ctx, 0)
	require.NoError(t, err)
	require.NoError(t, routes.Register(ctx))
	again, err := routes.WaitSession(ctx, 0)
	require.NoError(t, err)
	assert.Equal(t, first, again)
	short, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	_, err = routes.WaitSession(short, first)
	require.ErrorIs(t, err, context.DeadlineExceeded)

	service, ok := gw.backend(ServiceRIB)
	require.True(t, ok)
	require.NoError(t, service.Stop(ctx))
	_, err = routes.WaitSession(ctx, 0)
	var inactive *ErrServiceNotActive
	require.ErrorAs(t, err, &inactive)
	require.ErrorIs(t, routes.Register(ctx), rib.ErrNotStarted)

	require.NoError(t, service.Start(ctx))
	second, err := routes.WaitSession(ctx, first)
	require.NoError(t, err)
	assert.Greater(t, second, first)
	require.NoError(t, routes.Register(ctx))
}

// Without a route owner from the daemon, the uplinks hand their routes to the
// rib service of the same gateway; a planned stop ends the registration.
func TestBuildTunnels_UplinksUseTheRibServiceOfTheGateway(t *testing.T) {
	gw := ribGateway(t)
	owner, err := gw.RouteOwner()
	require.NoError(t, err)
	require.Error(t, owner.EndOfSync(rib.Tunnels), "no producer has registered")

	gw.config.Host = &HostRuntime{}
	service, err := buildTunnels(gw)
	require.NoError(t, err)
	uplinks, ok := service.(*tunnelsBackend).uplinks.(routeSource)
	require.True(t, ok, "the uplinks have a route owner")
	require.NoError(t, uplinks.EndOfSync(context.Background()))
	require.NoError(t, owner.EndOfSync(rib.Tunnels), "the uplinks registered the producer")

	require.NoError(t, service.(*tunnelsBackend).closeUplinks(t.Context()))
	require.Error(t, owner.EndOfSync(rib.Tunnels), "the planned stop ended the registration")
}

// refusingOwner is a route owner that refuses every registration.
type refusingOwner struct {
	tunnel.RouteOwner
	err error
}

func (r refusingOwner) WaitSession(context.Context, uint64) (uint64, error) { return 1, nil }
func (r refusingOwner) Register(context.Context) error                      { return r.err }

// The daemon's route owner is the one the uplinks use, and its refusal is the
// caller's error.
func TestBuildTunnels_UplinksUseTheRouteOwnerOfTheDaemon(t *testing.T) {
	refused := errors.New("refused by the daemon's owner")
	service, err := buildTunnels(&Gateway{config: &GatewayConfig{Host: &HostRuntime{RouteOwner: refusingOwner{err: refused}}}})
	require.NoError(t, err)
	uplinks := service.(*tunnelsBackend).uplinks.(routeSource)
	require.ErrorIs(t, uplinks.EndOfSync(context.Background()), refused)
}

// The transit service's speaker registers with the rib service of the same
// gateway as the BGP producer, and follows that producer's feed.
func TestBuildTransit_SpeakerUsesTheRibServiceOfTheGateway(t *testing.T) {
	gw := startGateway(t, transitGatewayConfig(&fakeBGPServer{}))
	t.Cleanup(func() { _ = gw.Stop(context.Background()) })
	owner, err := gw.RouteOwner()
	require.NoError(t, err)
	require.Eventually(t, func() bool { return owner.EndOfSync(rib.BGP) == nil }, 10*time.Second, 10*time.Millisecond,
		"the speaker never registered")

	enough := errors.New("enough")
	var first rib.FeedEvent
	err = (&hostedRoutes{gateway: gw, producer: rib.BGP}).WatchInstalled(t.Context(), func(event rib.FeedEvent) error {
		first = event
		return enough
	})
	require.ErrorIs(t, err, enough)
	assert.Equal(t, rib.FeedEvent{Sequence: 1, SnapshotEnd: true}, first)
}

// learnedRoutesOwner is a route owner that reports its first registration.
type learnedRoutesOwner struct {
	bgp.RouteOwner
	registered chan struct{}
}

func (o learnedRoutesOwner) WaitSession(context.Context, uint64) (uint64, error) { return 1, nil }

func (o learnedRoutesOwner) Register(ctx context.Context) error {
	select {
	case o.registered <- struct{}{}:
	default:
	}
	<-ctx.Done()
	return ctx.Err()
}

// The daemon's route owner is the one the speaker uses, and the export policy
// is gated before the speaker has a peer.
func TestBuildTransit_SpeakerUsesTheRouteOwnerOfTheDaemon(t *testing.T) {
	server := &gatedBeforePeers{fakeBGPServer: &fakeBGPServer{}}
	cfg := transitGatewayConfig(server)
	owner := learnedRoutesOwner{registered: make(chan struct{}, 1)}
	cfg.Host.BGPRouteOwner = owner
	service, err := buildTransit(&Gateway{config: cfg})
	require.NoError(t, err)
	require.NoError(t, service.Start(t.Context()))
	select {
	case <-owner.registered:
	case <-time.After(10 * time.Second):
		t.Fatal("the speaker never registered")
	}
	require.NoError(t, service.Stop(context.Background()))
	assert.Equal(t, []bool{true}, server.gated, "one peer, added behind the gate")
}

// gatedBeforePeers records for every peer whether the installed export policy
// had a statement for learned routes when the peer was added.
type gatedBeforePeers struct {
	*fakeBGPServer
	gated []bool
}

func (g *gatedBeforePeers) AddPeer(ctx context.Context, req *api.AddPeerRequest) error {
	g.mu.Lock()
	gated := false
	for _, set := range g.policies.GetDefinedSets() {
		gated = gated || strings.Contains(set.GetName(), "-installed") && len(set.GetPrefixes()) == 0
	}
	g.gated = append(g.gated, gated)
	g.mu.Unlock()
	return g.fakeBGPServer.AddPeer(ctx, req)
}
