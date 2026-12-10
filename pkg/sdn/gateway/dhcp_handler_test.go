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
	"net"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/dhcp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
)

// fakeDHCPIPAM stands in for the control plane's IPAM: it lists and reads
// pools; every other verb is unreachable from the section's start.
type fakeDHCPIPAM struct {
	ipam.Allocator
	pools   []*ipam.Pool
	listErr error
}

func (f *fakeDHCPIPAM) ListPoolsByZone(_ context.Context, zone string) ([]*ipam.Pool, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	var out []*ipam.Pool
	for _, pool := range f.pools {
		if zone == "" || pool.Zone == zone {
			out = append(out, pool)
		}
	}
	return out, nil
}

func (f *fakeDHCPIPAM) GetPool(_ context.Context, poolID string) (*ipam.Pool, error) {
	for _, pool := range f.pools {
		if pool.ID == poolID {
			return pool, nil
		}
	}
	return nil, ipam.ErrPoolNotFound
}

// fakeDHCPServer records what the section built and how it drove it.
type fakeDHCPServer struct {
	dhcp.Server
	config    *dhcp.ServerConfig
	allocator ipam.Allocator
	running   bool
	starts    int
	stops     int
	startErr  error
	leases    []*dhcp.Lease
}

func (f *fakeDHCPServer) Start(context.Context) error {
	if f.startErr != nil {
		return f.startErr
	}
	f.starts++
	f.running = true
	return nil
}

func (f *fakeDHCPServer) Stop(context.Context) error {
	f.stops++
	f.running = false
	return nil
}

func (f *fakeDHCPServer) Running() bool { return f.running }

func (f *fakeDHCPServer) ListLeases() []*dhcp.Lease { return f.leases }

func provisioningPool() *ipam.Pool {
	return &ipam.Pool{
		ID:         "pool-405",
		Zone:       "provisioning",
		CIDR:       netip.MustParsePrefix("10.40.5.0/24"),
		Gateway:    netip.MustParseAddr("10.40.5.1"),
		RangeStart: netip.MustParseAddr("10.40.5.100"),
		RangeEnd:   netip.MustParseAddr("10.40.5.200"),
	}
}

// dhcpTestConfig enables the dhcp section on zone405 with the given IPAM and
// a factory that hands out server.
func dhcpTestConfig(id string, allocator ipam.Allocator, server *fakeDHCPServer) *GatewayConfig {
	cfg := baseGatewayConfig(id)
	cfg.DHCP = &DHCPServiceConfig{Enabled: true, Interface: "zone405", Zone: "provisioning"}
	cfg.Host = &HostRuntime{
		DHCPAllocator: allocator,
		DHCPServer: func(c *dhcp.ServerConfig, a ipam.Allocator) (dhcp.Server, error) {
			server.config = c
			server.allocator = a
			return server, nil
		},
		InterfaceAddress: func(name string) (netip.Prefix, error) {
			if name != "zone405" {
				return netip.Prefix{}, errors.New("no such interface")
			}
			return netip.MustParsePrefix("10.40.5.1/24"), nil
		},
	}
	return cfg
}

func startDHCPGateway(t *testing.T, cfg *GatewayConfig) (*Gateway, error) {
	t.Helper()
	gw, err := NewGateway(cfg)
	require.NoError(t, err)
	gw.SetNodeMetrics(validNodeMetrics())
	err = gw.Start(context.Background())
	if err == nil {
		t.Cleanup(func() { _ = gw.Stop(context.Background()) })
	}
	return gw, err
}

func TestBuildDHCP_StartsTheServerOnTheConfiguredInterface(t *testing.T) {
	allocator := &fakeDHCPIPAM{pools: []*ipam.Pool{provisioningPool()}}
	server := &fakeDHCPServer{}
	gw, err := startDHCPGateway(t, dhcpTestConfig("dhcp-start", allocator, server))
	require.NoError(t, err)

	assert.True(t, gw.HasService(ServiceDHCP))
	assert.Equal(t, 1, server.starts)
	require.NotNil(t, server.config)
	require.Len(t, server.config.Interfaces, 1, "the server binds the configured interface and nothing else")
	iface := server.config.Interfaces[0]
	assert.Equal(t, "zone405", iface.Name)
	assert.Equal(t, netip.MustParseAddr("10.40.5.1"), iface.Address)
	assert.Equal(t, "pool-405", iface.PoolID, "the zone's one pool")
	assert.Equal(t, net.CIDRMask(24, 32), iface.Options.SubnetMask)
	assert.Equal(t, netip.MustParseAddr("10.40.5.1"), iface.Options.Router)
	assert.Same(t, allocator, server.allocator, "the server leases from the control plane's IPAM")
	assert.Equal(t, serviceStatus(true), gw.Snapshot().DHCP.Status)

	require.NoError(t, gw.Stop(context.Background()))
	assert.Equal(t, 1, server.stops)
}

func TestBuildDHCP_WithoutAnAllocatorIsRuntimeMissing(t *testing.T) {
	server := &fakeDHCPServer{}
	cfg := dhcpTestConfig("dhcp-no-ipam", nil, server)
	cfg.Host.DHCPAllocator = nil
	gw, err := startDHCPGateway(t, cfg)
	var missing *ErrRuntimeMissing
	require.True(t, errors.As(err, &missing), "got %v", err)
	assert.Equal(t, ServiceDHCP, missing.Service)
	assert.Nil(t, server.config, "no server is built without the control plane's allocator")
	assert.False(t, gw.HasService(ServiceDHCP))
}

func TestBuildDHCP_AmbiguousZonePoolFailsStart(t *testing.T) {
	second := provisioningPool()
	second.ID = "pool-406"
	allocator := &fakeDHCPIPAM{pools: []*ipam.Pool{provisioningPool(), second}}
	server := &fakeDHCPServer{}
	gw, err := startDHCPGateway(t, dhcpTestConfig("dhcp-ambiguous", allocator, server))
	var ambiguous dhcp.ErrAmbiguousZonePool
	require.True(t, errors.As(err, &ambiguous), "got %v", err)
	assert.Nil(t, server.config)
	assert.Empty(t, gw.ActiveServices())
}

func TestBuildDHCP_PoolRangeSelectsThePool(t *testing.T) {
	other := provisioningPool()
	other.ID = "pool-other"
	other.RangeStart = netip.MustParseAddr("10.40.5.10")
	other.RangeEnd = netip.MustParseAddr("10.40.5.20")
	allocator := &fakeDHCPIPAM{pools: []*ipam.Pool{other, provisioningPool()}}

	server := &fakeDHCPServer{}
	cfg := dhcpTestConfig("dhcp-range", allocator, server)
	cfg.DHCP.PoolStart, cfg.DHCP.PoolEnd = "10.40.5.100", "10.40.5.200"
	_, err := startDHCPGateway(t, cfg)
	require.NoError(t, err, "the explicit range beats the ambiguous zone")
	assert.Equal(t, "pool-405", server.config.Interfaces[0].PoolID)

	server = &fakeDHCPServer{}
	cfg = dhcpTestConfig("dhcp-range-none", allocator, server)
	cfg.DHCP.PoolStart, cfg.DHCP.PoolEnd = "10.40.5.150", "10.40.5.200"
	_, err = startDHCPGateway(t, cfg)
	var noRange *ErrDHCPPoolRange
	require.True(t, errors.As(err, &noRange), "got %v", err)
	assert.Zero(t, noRange.Count)
	assert.Nil(t, server.config)
}

func TestBuildDHCP_InterfaceOutsideThePoolFailsStart(t *testing.T) {
	allocator := &fakeDHCPIPAM{pools: []*ipam.Pool{provisioningPool()}}
	server := &fakeDHCPServer{}
	cfg := dhcpTestConfig("dhcp-foreign-iface", allocator, server)
	cfg.Host.InterfaceAddress = func(string) (netip.Prefix, error) {
		return netip.MustParsePrefix("192.168.9.1/24"), nil
	}
	_, err := startDHCPGateway(t, cfg)
	var address *ErrDHCPServerAddress
	require.True(t, errors.As(err, &address), "got %v", err)
	assert.Equal(t, "zone405", address.Interface)
	assert.Nil(t, server.config, "a server never leases a subnet its interface is not on")
}

func TestDHCPBackend_ActiveFollowsTheServer(t *testing.T) {
	allocator := &fakeDHCPIPAM{pools: []*ipam.Pool{provisioningPool()}}
	server := &fakeDHCPServer{leases: []*dhcp.Lease{{}, {}}}
	gw, err := NewGateway(dhcpTestConfig("dhcp-active", allocator, server))
	require.NoError(t, err)
	built, err := buildDHCP(gw)
	require.NoError(t, err)
	backend := built.(*dhcpBackend)

	assert.False(t, backend.Active(), "never active before a server runs")
	assert.Zero(t, backend.ActiveLeases())
	require.NoError(t, backend.Start(context.Background()))
	assert.True(t, backend.Active())
	assert.True(t, backend.Healthy())
	assert.Equal(t, 2, backend.ActiveLeases())

	server.running = false
	assert.False(t, backend.Active(), "a server that stopped on its own is not active")
	assert.False(t, backend.Healthy())

	require.NoError(t, backend.Stop(context.Background()))
	assert.Zero(t, server.stops, "a server that is no longer running is not stopped twice")
	require.NoError(t, backend.Stop(context.Background()), "stopping a stopped section is a no-op")
}

func TestBuildDHCP_ServerStartErrorFailsStart(t *testing.T) {
	allocator := &fakeDHCPIPAM{pools: []*ipam.Pool{provisioningPool()}}
	server := &fakeDHCPServer{startErr: errors.New("bind: address in use")}
	gw, err := startDHCPGateway(t, dhcpTestConfig("dhcp-bind", allocator, server))
	var failed *ErrServiceStartFailed
	require.True(t, errors.As(err, &failed), "got %v", err)
	assert.Equal(t, ServiceDHCP, failed.Service)
	assert.Empty(t, gw.ActiveServices())
}
