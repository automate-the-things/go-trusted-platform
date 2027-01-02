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
	"math"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/services/edge"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/services/hostfw"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
	"github.com/jeremyhahn/go-trusted-platform/pkg/trust"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	sdkdevice "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/device"
	sdkgateway "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/gateway"
)

// dhcpServerPort is the DHCPv4 server port the dhcp section listens on.
const dhcpServerPort = 67

// runsDHCP reports whether this gatewayd runs the dhcp section.
func runsDHCP(gwCfg *gateway.GatewayConfig) bool {
	return runs(gwCfg, gwCfg.DHCP != nil && gwCfg.DHCP.Enabled, gateway.ServiceDHCP)
}

// dhcpListeners is the dhcp section's host-filter listener: UDP 67 on the
// configured interface, only in the gatewayd that runs the section.
func dhcpListeners(cfg *ServeConfig) []hostfw.Listener {
	if cfg == nil || cfg.Gateway == nil || !runsDHCP(cfg.Gateway) {
		return nil
	}
	return []hostfw.Listener{{
		Interface: cfg.Gateway.DHCP.Interface,
		Protocol:  hostfw.ProtocolUDP,
		Port:      dhcpServerPort,
		Comment:   "dhcp server",
	}}
}

// pxeTFTPDefaultPort is the TFTP port a pxe section with no tftp-port serves.
const pxeTFTPDefaultPort = 69

// runsPXE reports a pxe section this process hosts.
func runsPXE(gwCfg *gateway.GatewayConfig) bool {
	return runs(gwCfg, gwCfg.PXE != nil && gwCfg.PXE.Enabled, gateway.ServicePXE)
}

// pxeListeners is the pxe section's host-filter listeners: its HTTP port
// (TCP) and TFTP port (UDP) on its interface, only in the hosting process.
func pxeListeners(cfg *ServeConfig) []hostfw.Listener {
	if cfg == nil || cfg.Gateway == nil || !runsPXE(cfg.Gateway) {
		return nil
	}
	pxe := cfg.Gateway.PXE
	tftp := pxe.TFTPPort
	if tftp == 0 {
		tftp = pxeTFTPDefaultPort
	}
	// PXEServiceConfig.Validate bounds both ports to 1..65535; a port
	// outside that range opens no listener.
	var listeners []hostfw.Listener
	if httpPort := pxe.HTTPPort; httpPort >= 1 && httpPort <= math.MaxUint16 {
		listeners = append(listeners, hostfw.Listener{Interface: pxe.Interface, Protocol: hostfw.ProtocolTCP, Port: uint16(httpPort), Comment: "pxe http"})
	}
	if tftp >= 1 && tftp <= math.MaxUint16 {
		listeners = append(listeners, hostfw.Listener{Interface: pxe.Interface, Protocol: hostfw.ProtocolUDP, Port: uint16(tftp), Comment: "pxe tftp"})
	}
	return listeners
}

// runsEdge reports whether this process runs the edge section.
func runsEdge(gwCfg *gateway.GatewayConfig) bool {
	return runs(gwCfg, gwCfg.Edge != nil && gwCfg.Edge.Enabled, gateway.ServiceEdge)
}

// edgeListeners is the edge onboarding port the host filter opens, only in
// the process that runs edge. The listen address may name no interface, so
// the rule matches any interface.
func edgeListeners(cfg *ServeConfig) []hostfw.Listener {
	if cfg == nil || cfg.Gateway == nil || !runsEdge(cfg.Gateway) {
		return nil
	}
	_, portText, err := net.SplitHostPort(cfg.Gateway.Edge.Listen)
	if err != nil {
		return nil
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port < 1 || port > math.MaxUint16 {
		return nil
	}
	return []hostfw.Listener{{Protocol: hostfw.ProtocolTCP, Port: uint16(port), Comment: "edge onboarding"}}
}

// edgeDeviceClient is the part of the SDK device client the edge verifier
// uses.
type edgeDeviceClient interface {
	IssueAttestationChallenge(ctx context.Context, id uint64) (*platformv1.IssueAttestationChallengeResponse, error)
	AttestDeviceWithChallenge(ctx context.Context, id uint64, challengeID string, evidence []byte) (*platformv1.AttestDeviceResponse, error)
}

// ErrEdgeVerifier is a control-plane answer the edge verifier cannot use;
// the device is refused.
type ErrEdgeVerifier struct {
	DeviceID uint64
	Reason   string
}

func (e *ErrEdgeVerifier) Error() string {
	return fmt.Sprintf("edge verifier: device %d: %s", e.DeviceID, e.Reason)
}

// edgeRuntimeVerifier is gateway.HostRuntime.EdgeVerifier in gatewayd: it
// passes the challenge and the evidence to platformd's device service and
// returns its verdict. Any error or missing answer refuses the device.
type edgeRuntimeVerifier struct {
	client edgeDeviceClient
}

func newEdgeRuntimeVerifier(client edgeDeviceClient) *edgeRuntimeVerifier {
	return &edgeRuntimeVerifier{client: client}
}

// Challenge issues the control plane's single-use challenge for the device.
func (v *edgeRuntimeVerifier) Challenge(ctx context.Context, deviceID uint64) (edge.Challenge, error) {
	resp, err := v.client.IssueAttestationChallenge(ctx, deviceID)
	if err != nil {
		return edge.Challenge{}, err
	}
	if resp == nil || resp.GetChallengeId() == "" || len(resp.GetNonce()) == 0 {
		return edge.Challenge{}, &ErrEdgeVerifier{DeviceID: deviceID, Reason: "control plane issued no challenge"}
	}
	return edge.Challenge{ID: resp.GetChallengeId(), Nonce: resp.GetNonce()}, nil
}

// Attest submits the evidence against the challenge and returns the control
// plane's verdict; a verdict is Verified only when the control plane says so.
func (v *edgeRuntimeVerifier) Attest(ctx context.Context, deviceID uint64, challengeID string, evidence []byte) (edge.Verdict, error) {
	resp, err := v.client.AttestDeviceWithChallenge(ctx, deviceID, challengeID, evidence)
	if err != nil {
		return edge.Verdict{}, err
	}
	if resp == nil {
		return edge.Verdict{}, &ErrEdgeVerifier{DeviceID: deviceID, Reason: "control plane returned no verdict"}
	}
	return edge.Verdict{Verified: resp.GetVerified(), Message: resp.GetMessage()}, nil
}

// wireProvisioningRuntime points the dhcp section's allocator at platformd's
// IPAM and the edge section's verifier at its device service, only in the
// gatewayd that runs the section: a process that hosts another service dials
// nothing for it. The host runtime holds the connection and closes it.
func wireProvisioningRuntime(ctx context.Context, cfg *ServeConfig, anchor *trust.Anchor, host *gateway.HostRuntime) error {
	if host == nil || cfg == nil || cfg.Gateway == nil {
		return nil
	}
	dhcpHere, edgeHere := runsDHCP(cfg.Gateway), runsEdge(cfg.Gateway)
	if !dhcpHere && !edgeHere {
		return nil
	}
	client, err := dialPlatformd(ctx, overlayPlatformdConfig(cfg), anchor)
	if err != nil {
		return err
	}
	host.ProvisioningPlatform = client
	if dhcpHere {
		host.DHCPAllocator = newDHCPRuntimeAllocator(sdkgateway.NewClientFromGRPC(client.Gateway()))
	}
	if edgeHere {
		host.EdgeVerifier = newEdgeRuntimeVerifier(sdkdevice.NewClientFromGRPC(client.Device()))
	}
	return nil
}

// dhcpIPAMClient is the part of the platform gateway SDK client the dhcp
// section's allocator calls.
type dhcpIPAMClient interface {
	ListIPAMPools(ctx context.Context, zone string) ([]*platformv1.IPAMPool, error)
	GetIPAMPool(ctx context.Context, poolID string) (*platformv1.IPAMPool, error)
	AllocateIP(ctx context.Context, poolID, deviceID, hostname string) (*platformv1.IPAllocation, error)
	ReleaseIP(ctx context.Context, ip string) error
	ListAllocations(ctx context.Context, poolID string) ([]*platformv1.IPAllocation, error)
}

// ErrDHCPIPAMUnsupported reports an IPAM verb the control plane's gateway API
// does not offer to a gateway: pool administration, and allocating a free
// address by name.
type ErrDHCPIPAMUnsupported struct {
	Verb string
}

// Error implements the error interface.
func (e *ErrDHCPIPAMUnsupported) Error() string {
	return "gatewayd: dhcp: the control plane's IPAM does not offer " + e.Verb + " to a gateway"
}

// ErrDHCPIPAMPool reports a pool platformd listed that does not convert.
type ErrDHCPIPAMPool struct {
	ID     string
	Field  string
	Value  string
	Reason string
	Cause  error
}

// Error implements the error interface.
func (e *ErrDHCPIPAMPool) Error() string {
	return fmt.Sprintf("gatewayd: dhcp: IPAM pool %s: %s %q: %s: %v", e.ID, e.Field, e.Value, e.Reason, e.Cause)
}

// Unwrap returns the underlying parse error.
func (e *ErrDHCPIPAMPool) Unwrap() error { return e.Cause }

// dhcpRuntimeAllocator is the dhcp section's ipam.Allocator over platformd's
// gateway IPAM API. The control plane holds every allocation; the allocator
// only remembers the ones it took, so it can answer the DHCP server's renew
// and lookups without a store of its own.
type dhcpRuntimeAllocator struct {
	client dhcpIPAMClient

	mu    sync.Mutex
	taken map[netip.Addr]*ipam.Allocation
}

var _ ipam.Allocator = (*dhcpRuntimeAllocator)(nil)

func newDHCPRuntimeAllocator(client dhcpIPAMClient) *dhcpRuntimeAllocator {
	return &dhcpRuntimeAllocator{client: client, taken: make(map[netip.Addr]*ipam.Allocation)}
}

// GetPool reads one pool from the control plane.
func (a *dhcpRuntimeAllocator) GetPool(ctx context.Context, poolID string) (*ipam.Pool, error) {
	pool, err := a.client.GetIPAMPool(ctx, poolID)
	if err != nil {
		return nil, err
	}
	if pool == nil {
		return nil, ipam.ErrPoolNotFound
	}
	return dhcpIPAMPoolFromProto(pool)
}

// ListPoolsByZone lists the zone's pools; an empty zone lists every pool.
func (a *dhcpRuntimeAllocator) ListPoolsByZone(ctx context.Context, zone string) ([]*ipam.Pool, error) {
	listed, err := a.client.ListIPAMPools(ctx, zone)
	if err != nil {
		return nil, err
	}
	pools := make([]*ipam.Pool, 0, len(listed))
	for _, p := range listed {
		if p == nil {
			continue
		}
		pool, err := dhcpIPAMPoolFromProto(p)
		if err != nil {
			return nil, err
		}
		pools = append(pools, pool)
	}
	return pools, nil
}

// ListPools lists every pool.
func (a *dhcpRuntimeAllocator) ListPools(ctx context.Context) ([]*ipam.Pool, error) {
	return a.ListPoolsByZone(ctx, "")
}

// GetPoolByName finds a pool by name among every pool.
func (a *dhcpRuntimeAllocator) GetPoolByName(ctx context.Context, name string) (*ipam.Pool, error) {
	return a.findPool(ctx, func(p *ipam.Pool) bool { return p.Name == name })
}

// GetPoolByCIDR finds a pool by CIDR among every pool.
func (a *dhcpRuntimeAllocator) GetPoolByCIDR(ctx context.Context, cidr netip.Prefix) (*ipam.Pool, error) {
	return a.findPool(ctx, func(p *ipam.Pool) bool { return p.CIDR == cidr })
}

func (a *dhcpRuntimeAllocator) findPool(ctx context.Context, match func(*ipam.Pool) bool) (*ipam.Pool, error) {
	pools, err := a.ListPools(ctx)
	if err != nil {
		return nil, err
	}
	for _, pool := range pools {
		if match(pool) {
			return pool, nil
		}
	}
	return nil, ipam.ErrPoolNotFound
}

// Allocate takes the pool's next address for the device from the control
// plane.
func (a *dhcpRuntimeAllocator) Allocate(ctx context.Context, req *ipam.AllocationRequest) (*ipam.Allocation, error) {
	if req == nil || req.PoolID == "" {
		return nil, ipam.ErrPoolIDRequired
	}
	if req.DeviceID == "" {
		return nil, ipam.ErrDeviceIDRequired
	}
	allocated, err := a.client.AllocateIP(ctx, req.PoolID, req.DeviceID, req.Hostname)
	if err != nil {
		return nil, err
	}
	if allocated == nil {
		return nil, ipam.ErrAllocationNotFound
	}
	allocation, err := overlayIPAMAllocationFromProto(allocated, req.Zone)
	if err != nil {
		return nil, err
	}
	a.remember(allocation)
	return allocation, nil
}

// AllocateSpecific answers a client that asks for an address by name (a
// REQUEST in INIT-REBOOT, or after the gateway restarted). The gateway API
// cannot take a free address by name, so only an address the control plane
// already holds for the same device is granted; the DHCP server NAKs any
// other request and the client starts over with a DISCOVER.
func (a *dhcpRuntimeAllocator) AllocateSpecific(ctx context.Context, req *ipam.AllocationRequest) (*ipam.Allocation, error) {
	if req == nil || req.PoolID == "" {
		return nil, ipam.ErrPoolIDRequired
	}
	if req.DeviceID == "" {
		return nil, ipam.ErrDeviceIDRequired
	}
	held, err := a.heldInPool(ctx, req.PoolID, req.RequestedIP, req.Zone)
	if err != nil {
		return nil, err
	}
	switch {
	case held == nil:
		return nil, &ErrDHCPIPAMUnsupported{Verb: "allocating the free address " + req.RequestedIP.String() + " by name"}
	case held.DeviceID != req.DeviceID:
		return nil, ipam.ErrIPAlreadyAllocated
	}
	a.remember(held)
	return held, nil
}

// Renew confirms the control plane still holds an address this allocator
// took for the device.
func (a *dhcpRuntimeAllocator) Renew(ctx context.Context, ip netip.Addr) error {
	a.mu.Lock()
	taken, ok := a.taken[ip]
	a.mu.Unlock()
	if !ok {
		return ipam.ErrAllocationNotFound
	}
	held, err := a.heldInPool(ctx, taken.PoolID, ip, taken.Zone)
	if err != nil {
		return err
	}
	if held == nil || held.DeviceID != taken.DeviceID {
		a.forget(ip)
		return ipam.ErrAllocationNotFound
	}
	return nil
}

// Release returns the address to the control plane.
func (a *dhcpRuntimeAllocator) Release(ctx context.Context, ip netip.Addr) error {
	if err := a.client.ReleaseIP(ctx, ip.String()); err != nil {
		return err
	}
	a.forget(ip)
	return nil
}

// ReleaseByDeviceID releases every address this allocator took for the
// device.
func (a *dhcpRuntimeAllocator) ReleaseByDeviceID(ctx context.Context, deviceID string) (int, error) {
	allocations, _ := a.GetAllocationsByDevice(ctx, deviceID)
	released := 0
	for _, allocation := range allocations {
		if err := a.Release(ctx, allocation.IP); err != nil {
			return released, err
		}
		released++
	}
	return released, nil
}

// GetAllocation returns an allocation this allocator took.
func (a *dhcpRuntimeAllocator) GetAllocation(_ context.Context, ip netip.Addr) (*ipam.Allocation, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if taken, ok := a.taken[ip]; ok {
		return taken, nil
	}
	return nil, ipam.ErrAllocationNotFound
}

// GetAllocationsByDevice returns the allocations this allocator took for the
// device.
func (a *dhcpRuntimeAllocator) GetAllocationsByDevice(_ context.Context, deviceID string) ([]*ipam.Allocation, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []*ipam.Allocation
	for _, taken := range a.taken {
		if taken.DeviceID == deviceID {
			out = append(out, taken)
		}
	}
	return out, nil
}

// GetAllocationsByPool lists the pool's allocations from the control plane.
func (a *dhcpRuntimeAllocator) GetAllocationsByPool(ctx context.Context, poolID string) ([]*ipam.Allocation, error) {
	listed, err := a.client.ListAllocations(ctx, poolID)
	if err != nil {
		return nil, err
	}
	out := make([]*ipam.Allocation, 0, len(listed))
	for _, l := range listed {
		allocation, err := overlayIPAMAllocationFromProto(l, "")
		if err != nil {
			return nil, err
		}
		if allocation != nil {
			out = append(out, allocation)
		}
	}
	return out, nil
}

// Ping lists the pools, so an unreachable control plane fails it.
func (a *dhcpRuntimeAllocator) Ping(ctx context.Context) error {
	_, err := a.client.ListIPAMPools(ctx, "")
	return err
}

// Close drops what the allocator remembers; the allocations stay with the
// control plane.
func (a *dhcpRuntimeAllocator) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.taken = make(map[netip.Addr]*ipam.Allocation)
	return nil
}

// CreatePool is pool administration, which stays with the control plane.
func (a *dhcpRuntimeAllocator) CreatePool(context.Context, *ipam.Pool) error {
	return &ErrDHCPIPAMUnsupported{Verb: "CreatePool"}
}

// UpdatePool is pool administration, which stays with the control plane.
func (a *dhcpRuntimeAllocator) UpdatePool(context.Context, *ipam.Pool) error {
	return &ErrDHCPIPAMUnsupported{Verb: "UpdatePool"}
}

// ModifyPool is pool administration, which stays with the control plane.
func (a *dhcpRuntimeAllocator) ModifyPool(context.Context, string, func(*ipam.Pool) error) (*ipam.Pool, error) {
	return nil, &ErrDHCPIPAMUnsupported{Verb: "ModifyPool"}
}

// DeletePool is pool administration, which stays with the control plane.
func (a *dhcpRuntimeAllocator) DeletePool(context.Context, string) error {
	return &ErrDHCPIPAMUnsupported{Verb: "DeletePool"}
}

// GetPoolStats is not offered to a gateway.
func (a *dhcpRuntimeAllocator) GetPoolStats(context.Context, string) (*ipam.PoolStats, error) {
	return nil, &ErrDHCPIPAMUnsupported{Verb: "GetPoolStats"}
}

// ExpireInactive is the control plane's own sweep.
func (a *dhcpRuntimeAllocator) ExpireInactive(context.Context, string) ([]*ipam.Allocation, error) {
	return nil, &ErrDHCPIPAMUnsupported{Verb: "ExpireInactive"}
}

// heldInPool returns the control plane's allocation of ip in the pool, or
// nil when the address is free.
func (a *dhcpRuntimeAllocator) heldInPool(ctx context.Context, poolID string, ip netip.Addr, zone string) (*ipam.Allocation, error) {
	listed, err := a.client.ListAllocations(ctx, poolID)
	if err != nil {
		return nil, err
	}
	for _, l := range listed {
		if l == nil || l.GetIp() != ip.String() {
			continue
		}
		allocation, err := overlayIPAMAllocationFromProto(l, zone)
		if err != nil {
			return nil, err
		}
		if allocation.Status != ipam.AllocationStatusActive {
			continue
		}
		return allocation, nil
	}
	return nil, nil
}

func (a *dhcpRuntimeAllocator) remember(allocation *ipam.Allocation) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.taken[allocation.IP] = allocation
}

func (a *dhcpRuntimeAllocator) forget(ip netip.Addr) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.taken, ip)
}

// dhcpIPAMPoolFromProto converts a pool platformd listed.
func dhcpIPAMPoolFromProto(p *platformv1.IPAMPool) (*ipam.Pool, error) {
	cidr, err := netip.ParsePrefix(p.GetCidr())
	if err != nil {
		return nil, &ErrDHCPIPAMPool{ID: p.GetId(), Field: "cidr", Value: p.GetCidr(), Reason: "does not parse", Cause: err}
	}
	pool := &ipam.Pool{
		ID:                   p.GetId(),
		Name:                 p.GetName(),
		CIDR:                 cidr,
		Zone:                 p.GetZone(),
		Description:          p.GetDescription(),
		TotalIPs:             p.GetTotal(),
		AllocatedIPs:         p.GetAllocated(),
		AvailableIPs:         p.GetAvailable(),
		DefaultLeaseDuration: time.Duration(p.GetDefaultLeaseDurationNanos()),
		InactivityTimeout:    time.Duration(p.GetInactivityTimeoutNanos()),
	}
	for _, field := range []struct {
		name  string
		value string
		into  *netip.Addr
	}{
		{"gateway", p.GetGateway(), &pool.Gateway},
		{"range_start", p.GetRangeStart(), &pool.RangeStart},
		{"range_end", p.GetRangeEnd(), &pool.RangeEnd},
	} {
		if field.value == "" {
			continue
		}
		addr, err := netip.ParseAddr(field.value)
		if err != nil {
			return nil, &ErrDHCPIPAMPool{ID: p.GetId(), Field: field.name, Value: field.value, Reason: "does not parse", Cause: err}
		}
		*field.into = addr
	}
	for _, reserved := range p.GetReserved() {
		prefix, err := netip.ParsePrefix(reserved)
		if err != nil {
			addr, addrErr := netip.ParseAddr(reserved)
			if addrErr != nil {
				return nil, &ErrDHCPIPAMPool{ID: p.GetId(), Field: "reserved", Value: reserved, Reason: "does not parse", Cause: err}
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		pool.Reserved = append(pool.Reserved, prefix)
	}
	return pool, nil
}
