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
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/proxysvc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/services/edge"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/services/hostfw"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// fakeDHCPIPAMClient is platformd's gateway IPAM API: it holds the
// allocations, keyed by address.
type fakeDHCPIPAMClient struct {
	pools    []*platformv1.IPAMPool
	held     map[string]*platformv1.IPAllocation
	next     string
	released []string
}

func newFakeDHCPIPAMClient() *fakeDHCPIPAMClient {
	return &fakeDHCPIPAMClient{
		pools: []*platformv1.IPAMPool{{
			Id: "pool-405", Name: "provisioning", Cidr: "192.0.2.0/24", Gateway: "192.0.2.1",
			Zone: "provisioning", RangeStart: "192.0.2.100", RangeEnd: "192.0.2.200",
			Reserved: []string{"192.0.2.1", "192.0.2.2/31"}, DefaultLeaseDurationNanos: int64(time.Hour),
		}},
		held: map[string]*platformv1.IPAllocation{},
		next: "192.0.2.100",
	}
}

func (f *fakeDHCPIPAMClient) ListIPAMPools(_ context.Context, zone string) ([]*platformv1.IPAMPool, error) {
	var out []*platformv1.IPAMPool
	for _, p := range f.pools {
		if zone == "" || p.GetZone() == zone {
			out = append(out, p)
		}
	}
	return out, nil
}

func (f *fakeDHCPIPAMClient) GetIPAMPool(_ context.Context, id string) (*platformv1.IPAMPool, error) {
	for _, p := range f.pools {
		if p.GetId() == id {
			return p, nil
		}
	}
	return nil, errors.New("rpc error: code = NotFound")
}

func (f *fakeDHCPIPAMClient) AllocateIP(_ context.Context, poolID, deviceID, hostname string) (*platformv1.IPAllocation, error) {
	allocation := &platformv1.IPAllocation{Ip: f.next, PoolId: poolID, DeviceId: deviceID, Hostname: hostname, Status: "active"}
	f.held[f.next] = allocation
	return allocation, nil
}

func (f *fakeDHCPIPAMClient) ReleaseIP(_ context.Context, ip string) error {
	f.released = append(f.released, ip)
	delete(f.held, ip)
	return nil
}

func (f *fakeDHCPIPAMClient) ListAllocations(_ context.Context, poolID string) ([]*platformv1.IPAllocation, error) {
	var out []*platformv1.IPAllocation
	for _, a := range f.held {
		if a.GetPoolId() == poolID {
			out = append(out, a)
		}
	}
	return out, nil
}

const clientMAC = "52:54:00:12:34:56"

func TestDHCPRuntimeAllocator_PoolsConvertFromThePlatform(t *testing.T) {
	alloc := newDHCPRuntimeAllocator(newFakeDHCPIPAMClient())
	pools, err := alloc.ListPoolsByZone(context.Background(), "provisioning")
	require.NoError(t, err)
	require.Len(t, pools, 1)
	pool := pools[0]
	assert.Equal(t, "pool-405", pool.ID)
	assert.Equal(t, netip.MustParsePrefix("192.0.2.0/24"), pool.CIDR)
	assert.Equal(t, netip.MustParseAddr("192.0.2.1"), pool.Gateway)
	assert.Equal(t, netip.MustParseAddr("192.0.2.100"), pool.RangeStart)
	assert.Equal(t, netip.MustParseAddr("192.0.2.200"), pool.RangeEnd)
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32"), netip.MustParsePrefix("192.0.2.2/31")}, pool.Reserved)
	assert.Equal(t, time.Hour, pool.DefaultLeaseDuration)

	byID, err := alloc.GetPool(context.Background(), "pool-405")
	require.NoError(t, err)
	assert.Equal(t, pool, byID)
	_, err = alloc.GetPoolByName(context.Background(), "nope")
	assert.ErrorIs(t, err, ipam.ErrPoolNotFound)
}

func TestDHCPRuntimeAllocator_BadPoolIsATypedError(t *testing.T) {
	client := newFakeDHCPIPAMClient()
	client.pools[0].RangeStart = "192.0.2.x"
	_, err := newDHCPRuntimeAllocator(client).ListPoolsByZone(context.Background(), "")
	var bad *ErrDHCPIPAMPool
	require.True(t, errors.As(err, &bad), "got %v", err)
	assert.Equal(t, "range_start", bad.Field)
}

func TestDHCPRuntimeAllocator_AllocateRenewRelease(t *testing.T) {
	ctx := context.Background()
	client := newFakeDHCPIPAMClient()
	alloc := newDHCPRuntimeAllocator(client)

	got, err := alloc.Allocate(ctx, &ipam.AllocationRequest{PoolID: "pool-405", DeviceID: clientMAC, Hostname: "node-7"})
	require.NoError(t, err)
	ip := netip.MustParseAddr("192.0.2.100")
	assert.Equal(t, ip, got.IP)
	assert.Equal(t, clientMAC, got.DeviceID)
	require.Contains(t, client.held, "192.0.2.100", "the control plane holds the allocation")

	require.NoError(t, alloc.Renew(ctx, ip), "an address the control plane still holds renews")
	held, err := alloc.GetAllocation(ctx, ip)
	require.NoError(t, err)
	assert.Equal(t, got, held)

	delete(client.held, "192.0.2.100")
	assert.ErrorIs(t, alloc.Renew(ctx, ip), ipam.ErrAllocationNotFound, "an address the control plane dropped does not renew")
	_, err = alloc.GetAllocation(ctx, ip)
	assert.ErrorIs(t, err, ipam.ErrAllocationNotFound)

	got, err = alloc.Allocate(ctx, &ipam.AllocationRequest{PoolID: "pool-405", DeviceID: clientMAC})
	require.NoError(t, err)
	require.NoError(t, alloc.Release(ctx, got.IP))
	assert.Equal(t, []string{"192.0.2.100"}, client.released)
	assert.NotContains(t, client.held, "192.0.2.100")
	assert.ErrorIs(t, alloc.Renew(ctx, got.IP), ipam.ErrAllocationNotFound)
}

func TestDHCPRuntimeAllocator_RenewOfAnUnknownAddressFails(t *testing.T) {
	alloc := newDHCPRuntimeAllocator(newFakeDHCPIPAMClient())
	assert.ErrorIs(t, alloc.Renew(context.Background(), netip.MustParseAddr("192.0.2.150")), ipam.ErrAllocationNotFound)
}

func TestDHCPRuntimeAllocator_AllocateSpecificOnlyGrantsTheDevicesOwnAddress(t *testing.T) {
	ctx := context.Background()
	client := newFakeDHCPIPAMClient()
	client.held["192.0.2.120"] = &platformv1.IPAllocation{Ip: "192.0.2.120", PoolId: "pool-405", DeviceId: clientMAC, Status: "active"}
	client.held["192.0.2.121"] = &platformv1.IPAllocation{Ip: "192.0.2.121", PoolId: "pool-405", DeviceId: "52:54:00:aa:bb:cc", Status: "active"}
	alloc := newDHCPRuntimeAllocator(client)

	request := func(ip string) (*ipam.Allocation, error) {
		return alloc.AllocateSpecific(ctx, &ipam.AllocationRequest{PoolID: "pool-405", DeviceID: clientMAC, RequestedIP: netip.MustParseAddr(ip)})
	}

	got, err := request("192.0.2.120")
	require.NoError(t, err, "a rebooting client keeps the address the control plane holds for it")
	assert.Equal(t, netip.MustParseAddr("192.0.2.120"), got.IP)
	require.NoError(t, alloc.Renew(ctx, got.IP))

	_, err = request("192.0.2.121")
	assert.ErrorIs(t, err, ipam.ErrIPAlreadyAllocated, "another device's address is never granted")

	_, err = request("192.0.2.150")
	var unsupported *ErrDHCPIPAMUnsupported
	assert.True(t, errors.As(err, &unsupported), "a free address is not taken by name; got %v", err)
}

func TestDHCPRuntimeAllocator_PoolAdministrationIsRefused(t *testing.T) {
	ctx := context.Background()
	alloc := newDHCPRuntimeAllocator(newFakeDHCPIPAMClient())
	var unsupported *ErrDHCPIPAMUnsupported
	assert.True(t, errors.As(alloc.CreatePool(ctx, &ipam.Pool{}), &unsupported))
	assert.True(t, errors.As(alloc.UpdatePool(ctx, &ipam.Pool{}), &unsupported))
	_, modifyErr := alloc.ModifyPool(ctx, "pool-1", func(*ipam.Pool) error { return nil })
	assert.True(t, errors.As(modifyErr, &unsupported))
	assert.True(t, errors.As(alloc.DeletePool(ctx, "pool-405"), &unsupported))
	_, err := alloc.ExpireInactive(ctx, "pool-405")
	assert.True(t, errors.As(err, &unsupported))
}

func TestDHCPListeners_OnlyInTheHostingProcess(t *testing.T) {
	cfg := &ServeConfig{Gateway: &gateway.GatewayConfig{
		DHCP: &gateway.DHCPServiceConfig{Enabled: true, Interface: "zone405", Zone: "provisioning"},
	}}
	assert.Equal(t, []hostfw.Listener{{Interface: "zone405", Protocol: hostfw.ProtocolUDP, Port: 67, Comment: "dhcp server"}},
		dhcpListeners(cfg))

	cfg.Gateway.HostedServices = []string{gateway.ServiceFirewall}
	assert.Empty(t, dhcpListeners(cfg), "a process hosting another service opens no dhcp port")
	host := &gateway.HostRuntime{}
	require.NoError(t, wireProvisioningRuntime(context.Background(), cfg, nil, host))
	assert.Nil(t, host.DHCPAllocator, "nor dials platformd for it")

	cfg.Gateway.HostedServices = nil
	cfg.Gateway.DHCP.Enabled = false
	assert.Empty(t, dhcpListeners(cfg))
}

func TestPXEListeners_OnlyInTheHostingProcess(t *testing.T) {
	cfg := &ServeConfig{Gateway: &gateway.GatewayConfig{
		PXE: &gateway.PXEServiceConfig{Enabled: true, Interface: "zone405", HTTPPort: 8069, TFTPPort: 6969},
	}}
	assert.Equal(t, []hostfw.Listener{
		{Interface: "zone405", Protocol: hostfw.ProtocolTCP, Port: 8069, Comment: "pxe http"},
		{Interface: "zone405", Protocol: hostfw.ProtocolUDP, Port: 6969, Comment: "pxe tftp"},
	}, pxeListeners(cfg))

	cfg.Gateway.PXE.TFTPPort = 0
	assert.Equal(t, uint16(69), pxeListeners(cfg)[1].Port, "an unset tftp port is 69")

	cfg.Gateway.HostedServices = []string{gateway.ServiceDHCP}
	assert.Empty(t, pxeListeners(cfg), "a process hosting another service opens no pxe port")

	cfg.Gateway.HostedServices = nil
	cfg.Gateway.PXE.Enabled = false
	assert.Empty(t, pxeListeners(cfg))
}

// fakeEdgeDeviceClient stands in for the SDK device client: it records the
// calls and answers with the response or error the test sets.
type fakeEdgeDeviceClient struct {
	challenge    *platformv1.IssueAttestationChallengeResponse
	challengeErr error
	verdict      *platformv1.AttestDeviceResponse
	attestErr    error

	attestedID       uint64
	attestedChalID   string
	attestedEvidence []byte
}

func (f *fakeEdgeDeviceClient) IssueAttestationChallenge(_ context.Context, _ uint64) (*platformv1.IssueAttestationChallengeResponse, error) {
	return f.challenge, f.challengeErr
}

func (f *fakeEdgeDeviceClient) AttestDeviceWithChallenge(_ context.Context, id uint64, challengeID string, evidence []byte) (*platformv1.AttestDeviceResponse, error) {
	f.attestedID, f.attestedChalID, f.attestedEvidence = id, challengeID, evidence
	return f.verdict, f.attestErr
}

func TestEdgeRuntimeVerifier_PassesTheControlPlanesChallengeAndVerdict(t *testing.T) {
	client := &fakeEdgeDeviceClient{
		challenge: &platformv1.IssueAttestationChallengeResponse{ChallengeId: "c-1", Nonce: []byte("nonce")},
		verdict:   &platformv1.AttestDeviceResponse{Verified: true, Message: "ok"},
	}
	v := newEdgeRuntimeVerifier(client)

	ch, err := v.Challenge(context.Background(), 7)
	require.NoError(t, err)
	assert.Equal(t, edge.Challenge{ID: "c-1", Nonce: []byte("nonce")}, ch)

	verdict, err := v.Attest(context.Background(), 7, "c-1", []byte("evidence"))
	require.NoError(t, err)
	assert.Equal(t, edge.Verdict{Verified: true, Message: "ok"}, verdict)
	assert.Equal(t, uint64(7), client.attestedID)
	assert.Equal(t, "c-1", client.attestedChalID)
	assert.Equal(t, []byte("evidence"), client.attestedEvidence)
}

func TestEdgeRuntimeVerifier_RefusesOnAnyError(t *testing.T) {
	boom := errors.New("platformd unreachable")
	challengeFails := map[string]*fakeEdgeDeviceClient{
		"challenge error":    {challengeErr: boom},
		"nil challenge":      {},
		"no challenge id":    {challenge: &platformv1.IssueAttestationChallengeResponse{Nonce: []byte("n")}},
		"no challenge nonce": {challenge: &platformv1.IssueAttestationChallengeResponse{ChallengeId: "c"}},
	}
	for name, client := range challengeFails {
		t.Run(name, func(t *testing.T) {
			_, err := newEdgeRuntimeVerifier(client).Challenge(context.Background(), 1)
			assert.Error(t, err)
		})
	}

	attestFails := map[string]*fakeEdgeDeviceClient{
		"attest error":     {attestErr: boom, verdict: &platformv1.AttestDeviceResponse{Verified: true}},
		"nil verdict":      {},
		"verdict not true": {verdict: &platformv1.AttestDeviceResponse{Message: "pcr mismatch"}},
	}
	for name, client := range attestFails {
		t.Run(name, func(t *testing.T) {
			verdict, err := newEdgeRuntimeVerifier(client).Attest(context.Background(), 1, "c", []byte("e"))
			assert.False(t, verdict.Verified, "a device is never admitted on an error or a missing verdict")
			if name != "verdict not true" {
				assert.Error(t, err)
			}
		})
	}
}

func TestEdgeListeners_OnlyInTheHostingProcess(t *testing.T) {
	cfg := &ServeConfig{Gateway: &gateway.GatewayConfig{
		Edge: &gateway.EdgeConfig{Enabled: true, Listen: "0.0.0.0:7443", MaxDevices: 4, MaxServices: 1},
	}}
	assert.Equal(t, []hostfw.Listener{
		{Protocol: hostfw.ProtocolTCP, Port: 7443, Comment: "edge onboarding"},
	}, edgeListeners(cfg))
	assert.True(t, runsEdge(cfg.Gateway))

	cfg.Gateway.HostedServices = []string{gateway.ServiceDHCP}
	assert.Empty(t, edgeListeners(cfg), "a process hosting another service opens no edge port")
	assert.False(t, runsEdge(cfg.Gateway))

	cfg.Gateway.HostedServices = []string{gateway.ServiceEdge}
	assert.Len(t, edgeListeners(cfg), 1)

	cfg.Gateway.HostedServices = nil
	cfg.Gateway.Edge.Enabled = false
	assert.Empty(t, edgeListeners(cfg))
}

func TestListeners_AnOutOfRangePortOpensNoListener(t *testing.T) {
	pxe := &ServeConfig{Gateway: &gateway.GatewayConfig{
		PXE: &gateway.PXEServiceConfig{Enabled: true, Interface: "zone405", HTTPPort: 65536, TFTPPort: -1},
	}}
	assert.Empty(t, pxeListeners(pxe), "ports outside 1..65535 open no pxe listener")

	pxe.Gateway.PXE.HTTPPort = 65535
	assert.Equal(t, []hostfw.Listener{
		{Interface: "zone405", Protocol: hostfw.ProtocolTCP, Port: 65535, Comment: "pxe http"},
	}, pxeListeners(pxe), "only the in-range port opens")

	for _, listen := range []string{"0.0.0.0:0", "0.0.0.0:65536", "0.0.0.0:-1"} {
		edge := &ServeConfig{Gateway: &gateway.GatewayConfig{
			Edge: &gateway.EdgeConfig{Enabled: true, Listen: listen, MaxDevices: 4, MaxServices: 1},
		}}
		assert.Empty(t, edgeListeners(edge), "listen %s opens no edge port", listen)
	}
}

// The platformd connection behind the dhcp allocator and the edge verifier is
// open while the gateway holds it and closed with the gateway.
func TestCloseGatewayRuntime_ClosesTheProvisioningPlatformConnection(t *testing.T) {
	socket := filepath.Join(shortSocketDir(t), "platformd.sock")
	listener, err := net.Listen("unix", socket)
	require.NoError(t, err)
	server := grpc.NewServer()
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	t.Cleanup(func() {
		server.Stop()
		assert.NoError(t, <-served)
	})

	host := &gateway.HostRuntime{}
	cfg := &ServeConfig{
		Gateway: &gateway.GatewayConfig{
			DHCP: &gateway.DHCPServiceConfig{Enabled: true, Interface: "zone405", Zone: "provisioning"},
			Edge: &gateway.EdgeConfig{Enabled: true, Listen: "0.0.0.0:7443", MaxDevices: 4, MaxServices: 1},
		},
		Proxy: &proxysvc.Config{Platformd: proxysvc.PlatformdConfig{Protocol: proxysvc.PlatformdProtocolUnix, Socket: socket}},
	}
	ctx := context.Background()
	require.NoError(t, wireProvisioningRuntime(ctx, cfg, nil, host))
	_, err = host.EdgeVerifier.Challenge(ctx, 7)
	require.ErrorContains(t, err, "unknown service", "the connection reaches platformd")

	gw, err := gateway.NewGateway(&gateway.GatewayConfig{Enabled: true, ID: "gw-test", Host: host})
	require.NoError(t, err)
	var logged bytes.Buffer
	closeGatewayRuntime(gw, slog.New(slog.NewTextHandler(&logged, nil)))
	closeGatewayRuntime(gw, slog.New(slog.NewTextHandler(&logged, nil)))

	assert.Empty(t, logged.String())
	_, err = host.EdgeVerifier.Challenge(ctx, 7)
	require.ErrorContains(t, err, "connection is closing")
	require.ErrorContains(t, host.DHCPAllocator.Ping(ctx), "connection is closing")
}

func TestWireProvisioningRuntime_NoSectionDialsNothing(t *testing.T) {
	host := &gateway.HostRuntime{}
	cfg := &ServeConfig{Gateway: &gateway.GatewayConfig{
		Edge:           &gateway.EdgeConfig{Enabled: true, Listen: "0.0.0.0:7443", MaxDevices: 4, MaxServices: 1},
		HostedServices: []string{gateway.ServicePXE},
	}}
	require.NoError(t, wireProvisioningRuntime(context.Background(), cfg, nil, host))
	assert.Nil(t, host.EdgeVerifier, "a process that does not host edge gets no verifier")
	assert.Nil(t, host.DHCPAllocator)
}
