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
	"fmt"
	"strings"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	gwstate "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/state"
)

// sourceFor builds a desired-config source over a private viper tree, so
// the test never touches the daemon's global instance.
func sourceFor(t *testing.T, doc string) *viperDesiredConfigSource {
	t.Helper()
	v := viper.New()
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader(doc)))
	return &viperDesiredConfigSource{v: v}
}

func TestViperDesiredConfigSource_DecodesTheDesiredBlock(t *testing.T) {
	src := sourceFor(t, `
gateway:
  desired:
    version: rev-4
    load-balancer:
      vips:
        - address: 198.51.100.10
          port: 443
          protocol: tcp
          backends:
            - address: 192.0.2.11
              port: 8443
              weight: 2
    nat:
      snat-internal-cidr: 192.0.2.0/24
      dnat:
        - protocol: tcp
          external: 203.0.113.10:2222
          internal: 192.0.2.5:22
`)
	cfg, err := src.DesiredConfig("node-01-gateway")
	require.NoError(t, err)
	assert.Equal(t, "node-01-gateway", cfg.GatewayID)
	assert.Equal(t, "rev-4", cfg.Version)
	require.NotNil(t, cfg.LoadBalancer)
	require.Len(t, cfg.LoadBalancer.VIPs, 1)
	assert.Equal(t, uint16(2), cfg.LoadBalancer.VIPs[0].Backends[0].Weight)
	require.NotNil(t, cfg.NAT)
	assert.Equal(t, "tcp/203.0.113.10:2222", cfg.NAT.DNAT[0].Key())
}

func TestViperDesiredConfigSource_AbsentBlockIsEmpty(t *testing.T) {
	cfg, err := sourceFor(t, "sdn:\n  enabled: true\n").DesiredConfig("gw-1")
	require.NoError(t, err)
	assert.Equal(t, &gwstate.DesiredConfig{GatewayID: "gw-1"}, cfg)
}

// TestViperDesiredConfigSource_ProxyListenersOfTheAskingGateway: a gateway
// gets its own listeners, and its version follows them only.
func TestViperDesiredConfigSource_ProxyListenersOfTheAskingGateway(t *testing.T) {
	const doc = `
gateway:
  desired:
    version: rev-4
    proxy:
      link-rate-mbps: 25000
      listeners:
        - {gateway: gw-1, id: edge-a, tenant: tenant-a}
        - {gateway: gw-2, id: edge-b, tenant: %s}
`
	src := sourceFor(t, fmt.Sprintf(doc, "tenant-b"))
	one, err := src.DesiredConfig("gw-1")
	require.NoError(t, err)
	assert.Equal(t, &gwstate.DesiredProxy{LinkRateMbps: 25000, Listeners: []gwstate.DesiredListener{{Gateway: "gw-1", ID: "edge-a", Tenant: "tenant-a"}}}, one.Proxy)
	assert.True(t, strings.HasPrefix(one.Version, "rev-4+proxy.sha256:"), "version = %q", one.Version)

	two, err := src.DesiredConfig("gw-2")
	require.NoError(t, err)
	assert.Equal(t, []gwstate.DesiredListener{{Gateway: "gw-2", ID: "edge-b", Tenant: "tenant-b"}}, two.Proxy.Listeners)

	none, err := src.DesiredConfig("gw-3")
	require.NoError(t, err)
	assert.Equal(t, &gwstate.DesiredConfig{GatewayID: "gw-3", Version: "rev-4"}, none)

	changed := sourceFor(t, fmt.Sprintf(doc, "tenant-c"))
	oneAfter, err := changed.DesiredConfig("gw-1")
	require.NoError(t, err)
	assert.Equal(t, one.Version, oneAfter.Version)
	twoAfter, err := changed.DesiredConfig("gw-2")
	require.NoError(t, err)
	assert.NotEqual(t, two.Version, twoAfter.Version)
}

// TestViperDesiredConfigSource_ProxySectionCheckedWhole: an entry of another
// gateway that is not valid refuses the document of every gateway.
func TestViperDesiredConfigSource_ProxySectionCheckedWhole(t *testing.T) {
	_, err := sourceFor(t, "gateway:\n  desired:\n    proxy:\n      listeners:\n        - {gateway: gw-2, id: edge-b}\n").DesiredConfig("gw-1")
	require.True(t, gwstate.IsDesiredConfigRejection(err), "got %v", err)
}

func TestViperDesiredConfigSource_RefusesAnInvalidBlock(t *testing.T) {
	_, err := sourceFor(t, "gateway:\n  desired:\n    nat:\n      snat-internal-cidr: not-a-prefix\n").DesiredConfig("gw-1")
	require.True(t, gwstate.IsDesiredConfigRejection(err), "got %v", err)

	_, err = sourceFor(t, "gateway:\n  desired:\n    load-balancer:\n      vips: nope\n").DesiredConfig("gw-1")
	var decodeErr *ErrDesiredConfigDecode
	require.True(t, errors.As(err, &decodeErr), "got %v", err)
	assert.Contains(t, err.Error(), desiredConfigKey)
}

func TestViperDesiredConfigSource_NilTreeUsesTheGlobal(t *testing.T) {
	cfg, err := (&viperDesiredConfigSource{}).DesiredConfig("gw-1")
	require.NoError(t, err)
	assert.Equal(t, "gw-1", cfg.GatewayID)
}

// fixedVPNSource serves one vpn section, or fails with err.
type fixedVPNSource struct {
	section *gwstate.DesiredVPN
	err     error
	// askedFor is the gateway the last section was rendered for.
	askedFor string
}

func (f *fixedVPNSource) DesiredVPN(_ context.Context, gatewayID string) (*gwstate.DesiredVPN, error) {
	f.askedFor = gatewayID
	return f.section, f.err
}

// errVPNStoreDown is the failure a broken enrolment store reports.
type errVPNStoreDown struct{}

func (errVPNStoreDown) Error() string { return "vpn store down" }

func TestViperDesiredConfigSource_VPNSectionComesFromTheVPNSource(t *testing.T) {
	section := &gwstate.DesiredVPN{
		Peers: []gwstate.DesiredVPNPeer{{TenantID: "acme", DeviceID: "laptop-1", Zones: []string{"management"}}},
	}
	src := sourceFor(t, "sdn:\n  enabled: true\n")
	vpn := &fixedVPNSource{section: section}
	src.SetVPNSource(vpn)

	cfg, err := src.DesiredConfig("gw-1")
	require.NoError(t, err)
	assert.Equal(t, "gw-1", cfg.GatewayID)
	assert.Equal(t, "gw-1", vpn.askedFor, "the section carries the asking gateway's leases")
	assert.Equal(t, section, cfg.VPN)
	assert.Empty(t, cfg.Version, "without an operator version the gateway derives one from the content")
}

// TestViperDesiredConfigSource_OperatorVersionFollowsTheEnrolmentSet checks
// that an enrolment change reaches a gateway whose operator version did not
// change: the served version carries the content version.
func TestViperDesiredConfigSource_OperatorVersionFollowsTheEnrolmentSet(t *testing.T) {
	vpn := &fixedVPNSource{section: &gwstate.DesiredVPN{}}
	src := sourceFor(t, "gateway:\n  desired:\n    version: rev-4\n")
	src.SetVPNSource(vpn)

	before, err := src.DesiredConfig("gw-1")
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(before.Version, "rev-4+vpn.sha256:"), "version = %q", before.Version)

	vpn.section = &gwstate.DesiredVPN{
		Peers: []gwstate.DesiredVPNPeer{{TenantID: "acme", DeviceID: "laptop-1", Zones: []string{"management"}}},
	}
	after, err := src.DesiredConfig("gw-1")
	require.NoError(t, err)
	assert.NotEqual(t, before.Version, after.Version)
}

func TestViperDesiredConfigSource_RefusesAConfiguredVPNSection(t *testing.T) {
	src := sourceFor(t, "gateway:\n  desired:\n    vpn:\n      peers:\n        - tenant-id: acme\n          device-id: laptop-1\n")
	src.SetVPNSource(&fixedVPNSource{section: &gwstate.DesiredVPN{}})

	_, err := src.DesiredConfig("gw-1")
	var configured *ErrDesiredVPNConfigured
	require.True(t, errors.As(err, &configured), "got %v", err)
	assert.Equal(t, desiredVPNKey, configured.Key)
}

func TestViperDesiredConfigSource_VPNSourceFailureFailsTheDocument(t *testing.T) {
	src := sourceFor(t, "sdn:\n  enabled: true\n")
	src.SetVPNSource(&fixedVPNSource{err: errVPNStoreDown{}})

	cfg, err := src.DesiredConfig("gw-1")
	require.ErrorIs(t, err, errVPNStoreDown{})
	assert.Nil(t, cfg, "a document without its vpn section would revoke every peer")
}
