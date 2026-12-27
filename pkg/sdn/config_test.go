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

package sdn_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn"
	ipsecconfig "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipsec/config"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/netplan"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/zone"
)

// minValidConfig returns the smallest valid enabled Config: environment 4,
// the built-in zones, no IPAM, no OVS. Callers layer fields on top.
func minValidConfig() *sdn.Config {
	return &sdn.Config{Enabled: true, Environment: &netplan.Environment{ID: 4}}
}

func TestValidate_NilConfig(t *testing.T) {
	var c *sdn.Config
	require.ErrorIs(t, c.Validate(), sdn.ErrInvalidConfig{})
}

func TestValidate_DisabledConfig_NoError(t *testing.T) {
	c := &sdn.Config{Enabled: false}
	require.NoError(t, c.Validate())
	assert.Nil(t, c.Plan(), "a disabled section derives no plan")
}

// TestValidate_EnvironmentRequired refuses an enabled section without an
// environment: nothing could be numbered.
func TestValidate_EnvironmentRequired(t *testing.T) {
	c := &sdn.Config{Enabled: true}
	err := c.Validate()
	require.ErrorIs(t, err, sdn.ErrEnvironmentRequired{})
	assert.Contains(t, err.Error(), "sdn.environment")
	assert.Nil(t, c.Plan())
	assert.Nil(t, c.ResolvedZones())
}

// TestValidate_DerivesPlan derives the reference plan and resolved zones.
func TestValidate_DerivesPlan(t *testing.T) {
	c := minValidConfig()
	require.NoError(t, c.Validate())
	plan := c.Plan()
	require.NotNil(t, plan)
	cp, ok := plan.Zone(zone.ZoneControlPlane)
	require.True(t, ok)
	assert.Equal(t, uint16(406), cp.VLAN)
	assert.Len(t, c.ResolvedZones(), 9)
	assert.Len(t, c.ZoneIndex(), 9)
}

// TestValidate_EnvironmentErrors surfaces netplan errors.
func TestValidate_EnvironmentErrors(t *testing.T) {
	c := &sdn.Config{Enabled: true, Environment: &netplan.Environment{ID: 41}}
	var envErr netplan.ErrEnvironmentID
	require.ErrorAs(t, c.Validate(), &envErr)

	c = minValidConfig()
	c.Environment.Overrides = []netplan.Override{{Zone: zone.ZoneBackup, VLAN: 401}}
	var dup netplan.ErrDuplicateVLAN
	require.ErrorAs(t, c.Validate(), &dup)
}

func TestValidate_OVS(t *testing.T) {
	c := minValidConfig()
	c.OVS = &sdn.OVSConfig{Bridge: "br-fabric"}
	require.ErrorIs(t, c.Validate(), sdn.ErrInvalidOVSSocket{})

	c = minValidConfig()
	c.OVS = &sdn.OVSConfig{Socket: "/var/run/openvswitch/db.sock"}
	require.ErrorIs(t, c.Validate(), sdn.ErrInvalidBridge{})

	c = minValidConfig()
	c.OVS = &sdn.OVSConfig{Socket: "/var/run/openvswitch/db.sock", Bridge: "br-fabric"}
	require.NoError(t, c.Validate())
}

// TestValidate_IPAM_Backend accepts the backends platformd builds and
// rejects any other name at validation, including the removed "dht".
func TestValidate_IPAM_Backend(t *testing.T) {
	for _, name := range []string{"", "memory", "quicbaas"} {
		c := minValidConfig()
		c.IPAM = &sdn.IPAMConfig{Backend: name}
		require.NoError(t, c.Validate(), "backend %q", name)
	}
	for _, name := range []string{"dht", "redis"} {
		c := minValidConfig()
		c.IPAM = &sdn.IPAMConfig{Backend: name}
		require.ErrorIs(t, c.Validate(), sdn.ErrIPAMBackendUnknown{Backend: name})
	}
}

// TestValidate_IPAM_BackendBeforeOVS reports a removed backend name even
// when the OVS section is also invalid: the backend error is not hidden
// behind an OVS error a caller defers as runtime unavailability (#3352).
func TestValidate_IPAM_BackendBeforeOVS(t *testing.T) {
	c := minValidConfig()
	c.OVS = &sdn.OVSConfig{} // no socket: ErrInvalidOVSSocket on its own
	require.ErrorIs(t, c.Validate(), sdn.ErrInvalidOVSSocket{})

	c.IPAM = &sdn.IPAMConfig{Backend: "dht"}
	require.ErrorIs(t, c.Validate(), sdn.ErrIPAMBackendUnknown{Backend: "dht"})
}

func TestValidate_ManagementVPN(t *testing.T) {
	c := minValidConfig()
	c.ManagementVPN = &sdn.ManagementVPNConfig{Enabled: true, AllowTo: []string{"management"}}
	require.NoError(t, c.Validate())

	c = minValidConfig()
	c.ManagementVPN = &sdn.ManagementVPNConfig{Enabled: true, AllowTo: []string{"trusted"}}
	var target sdn.ErrManagementVPNUnknownZone
	require.ErrorAs(t, c.Validate(), &target)
	assert.Equal(t, "trusted", target.Zone)
}

// TestValidate_OverlayIPsec checks that sdn.Config.Validate reaches the
// overlay.ipsec section: an overlay without one is valid, and a broken one
// fails the whole configuration.
func TestValidate_OverlayIPsec(t *testing.T) {
	c := minValidConfig()
	c.Overlay = &sdn.OverlayConfig{Enabled: true}
	require.NoError(t, c.Validate())

	c = minValidConfig()
	c.Overlay = &sdn.OverlayConfig{Enabled: true, IPsec: &ipsecconfig.Config{
		Enabled:         true,
		FabricInterface: "bond0",
		LocalAddress:    "192.0.2.11",
		Token:           ipsecconfig.TokenConfig{Handle: "01"},
	}}
	require.NoError(t, c.Validate())

	c.Overlay.IPsec.LocalAddress = ""
	var target *ipsecconfig.ConfigError
	require.ErrorAs(t, c.Validate(), &target)
	assert.Equal(t, "local-address", target.Field)
}

func TestResolvedZonesAndPlan_Nil(t *testing.T) {
	var c *sdn.Config
	assert.Nil(t, c.ResolvedZones())
	assert.Nil(t, c.Plan())
	assert.Empty(t, c.ZoneIndex())
	assert.Nil(t, (&sdn.Config{}).ResolvedZones())
}

func TestGatewayDatapathSocket_ReadsTheGatewaySection(t *testing.T) {
	cfg := &sdn.Config{Gateway: &sdn.GatewayConfig{Enabled: true, DatapathSocket: "/run/gatewayd/datapath.sock"}}
	assert.Equal(t, "/run/gatewayd/datapath.sock", cfg.GatewayDatapathSocket())
}

func TestGatewayDatapathSocket_UnsetIsEmpty(t *testing.T) {
	var nilConfig *sdn.Config
	for name, cfg := range map[string]*sdn.Config{
		"nil config":      nilConfig,
		"no gateway":      {},
		"no socket given": {Gateway: &sdn.GatewayConfig{Enabled: true}},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Empty(t, cfg.GatewayDatapathSocket())
		})
	}
}

func TestErrorStrings_Config(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{sdn.ErrInvalidConfig{}, "invalid configuration"},
		{sdn.ErrInvalidOVSSocket{}, "socket"},
		{sdn.ErrInvalidBridge{}, "bridge"},
		{sdn.ErrEnvironmentRequired{}, "sdn.environment"},
		{sdn.ErrIPAMBackendUnconfigured{Backend: "quicbaas"}, "quicbaas"},
		{sdn.ErrIPAMBackendUnknown{Backend: "x"}, `"x"`},
		{sdn.ErrManagementVPNUnknownZone{Zone: "z"}, `"z"`},
	}
	for _, tc := range cases {
		assert.Contains(t, tc.err.Error(), tc.want, "%T", tc.err)
		assert.True(t, strings.HasPrefix(tc.err.Error(), "sdn:"), "%T", tc.err)
		assert.False(t, errors.Is(tc.err, nil))
	}
}
