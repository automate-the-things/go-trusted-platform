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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/rib"
)

// rib is enabled with any service that produces routes, before it, and with
// none that does not.
func TestEnabledServices_RibComesWithARouteProducer(t *testing.T) {
	tunnels := []TunnelConfig{{Name: "gre1"}}
	transit := &TransitServiceConfig{Enabled: true}
	for _, tc := range []struct {
		name string
		cfg  *GatewayConfig
		want []string
	}{
		{"tunnels", &GatewayConfig{Enabled: true, Tunnels: tunnels}, []string{ServiceRIB, ServiceTunnels}},
		{"transit", &GatewayConfig{Enabled: true, Transit: transit}, []string{ServiceRIB, ServiceTransit}},
		{"both", &GatewayConfig{Enabled: true, Tunnels: tunnels, Transit: transit}, []string{ServiceRIB, ServiceTunnels, ServiceTransit}},
		{"neither", &GatewayConfig{Enabled: true, NAT: &NATConfig{Enabled: true}}, []string{ServiceNAT}},
	} {
		assert.Equal(t, tc.want, tc.cfg.EnabledServices(), tc.name)
	}
}

// The route owner is reached only while the rib service runs, and knows the
// producers the configuration enables and no other.
func TestGateway_RouteOwnerFollowsTheRibService(t *testing.T) {
	cfg := baseGatewayConfig("rib-gw")
	cfg.Tunnels = []TunnelConfig{{Name: "gre1", Type: "gre", Local: "192.0.2.1", Remote: "198.51.100.1", TunnelIP: "203.0.113.1/30"}}
	cfg.Host = &HostRuntime{TunnelManager: &fakeTunnelManager{}}
	gw, err := NewGateway(cfg)
	require.NoError(t, err)
	var inactive *ErrServiceNotActive
	_, err = gw.RouteOwner()
	require.ErrorAs(t, err, &inactive)
	assert.Equal(t, ServiceRIB, inactive.Service)

	require.NoError(t, gw.Start(context.Background()))
	owner, err := gw.RouteOwner()
	require.NoError(t, err)
	require.NoError(t, owner.Register(rib.Tunnels))
	var unknown *rib.ErrUnknownProducer
	require.ErrorAs(t, owner.Register(rib.BGP), &unknown, "no BGP is configured")

	require.NoError(t, gw.Stop(context.Background()))
	_, err = gw.RouteOwner()
	require.ErrorAs(t, err, &inactive)
	require.ErrorIs(t, owner.Register(rib.Tunnels), rib.ErrNotStarted)
}
