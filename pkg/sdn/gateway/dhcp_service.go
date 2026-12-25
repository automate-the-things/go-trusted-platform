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
	"fmt"
	"net"
	"net/netip"
	"sync"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/dhcp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
)

// DHCPServerFactory builds the DHCPv4 server the dhcp section runs, from the
// server configuration the section derives and the control plane's
// allocator. The production factory is dhcp.NewCoreDHCPServer.
type DHCPServerFactory func(cfg *dhcp.ServerConfig, allocator ipam.Allocator) (dhcp.Server, error)

// ErrDHCPPoolRange reports that the dhcp section's pool-start/pool-end range
// does not name exactly one control-plane pool.
type ErrDHCPPoolRange struct {
	Start, End string
	// Count is the number of pools whose dynamic range is Start-End.
	Count int
}

// Error implements the error interface.
func (e *ErrDHCPPoolRange) Error() string {
	if e.Count == 0 {
		return fmt.Sprintf("gateway: dhcp: no IPAM pool has the dynamic range %s-%s", e.Start, e.End)
	}
	return fmt.Sprintf("gateway: dhcp: %d IPAM pools have the dynamic range %s-%s; it must name exactly one",
		e.Count, e.Start, e.End)
}

// ErrDHCPServerAddress reports that the dhcp section cannot serve the pool it
// resolved from the configured interface.
type ErrDHCPServerAddress struct {
	Interface string
	Reason    string
	Cause     error
}

// Error implements the error interface.
func (e *ErrDHCPServerAddress) Error() string {
	if e.Cause != nil {
		return fmt.Sprintf("gateway: dhcp: interface %s: %s: %v", e.Interface, e.Reason, e.Cause)
	}
	return fmt.Sprintf("gateway: dhcp: interface %s: %s", e.Interface, e.Reason)
}

// Unwrap returns the underlying cause.
func (e *ErrDHCPServerAddress) Unwrap() error { return e.Cause }

// buildDHCP builds the dhcp section: a DHCPv4 server on the configured
// interface that leases from the control plane's IPAM. The allocator has no
// production default, so a gateway never keeps an address store of its own.
func buildDHCP(g *Gateway) (backedService, error) {
	host := g.config.hostRuntime()
	if host.DHCPAllocator == nil {
		return nil, &ErrRuntimeMissing{Service: ServiceDHCP}
	}
	factory := host.DHCPServer
	if factory == nil {
		factory = func(cfg *dhcp.ServerConfig, allocator ipam.Allocator) (dhcp.Server, error) {
			return dhcp.NewCoreDHCPServer(cfg, allocator)
		}
	}
	interfaceAddress := host.InterfaceAddress
	if interfaceAddress == nil {
		interfaceAddress = kernelInterfaceIPv4
	}
	return &dhcpBackend{
		config:           *g.config.DHCP,
		allocator:        host.DHCPAllocator,
		factory:          factory,
		interfaceAddress: interfaceAddress,
		pxe:              g.config.PXE,
	}, nil
}

// dhcpBackend runs the DHCPv4 server. The pool and the server address are
// resolved at every start, so a pool the control plane changed is picked up
// by a restart of the section.
type dhcpBackend struct {
	config           DHCPServiceConfig
	allocator        ipam.Allocator
	factory          DHCPServerFactory
	interfaceAddress func(name string) (netip.Prefix, error)
	// pxe is the gateway's pxe section; on the same interface the
	// server's offers point PXE clients at it.
	pxe *PXEServiceConfig

	mu     sync.Mutex
	server dhcp.Server
}

// Start resolves the pool, derives the server configuration and starts the
// server on the configured interface only.
func (b *dhcpBackend) Start(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	pool, err := resolveDHCPPool(ctx, b.allocator, &b.config)
	if err != nil {
		return err
	}
	if !pool.CIDR.IsValid() || !pool.CIDR.Addr().Is4() {
		return &ErrDHCPServerAddress{Interface: b.config.Interface,
			Reason: fmt.Sprintf("IPAM pool %s is not an IPv4 pool (%s)", pool.ID, pool.CIDR)}
	}
	local, err := b.interfaceAddress(b.config.Interface)
	if err != nil {
		return &ErrDHCPServerAddress{Interface: b.config.Interface, Reason: "no IPv4 address", Cause: err}
	}
	if !pool.CIDR.Contains(local.Addr()) {
		return &ErrDHCPServerAddress{Interface: b.config.Interface,
			Reason: fmt.Sprintf("address %s is outside IPAM pool %s (%s)", local.Addr(), pool.ID, pool.CIDR)}
	}

	options := dhcp.DHCPOptions{
		SubnetMask: net.CIDRMask(pool.CIDR.Bits(), 32),
		LeaseTime:  b.config.LeaseDuration,
	}
	if pool.Gateway.IsValid() {
		options.Router = pool.Gateway
	}
	serverConfig := &dhcp.ServerConfig{
		Interfaces: []dhcp.InterfaceConfig{{
			Name:    b.config.Interface,
			Address: local.Addr(),
			PoolID:  pool.ID,
			Options: options,
			PXE:     pxeOptionsFor(b.pxe, b.config.Interface, local.Addr()),
		}},
		DefaultLeaseDuration: b.config.LeaseDuration,
	}
	server, err := b.factory(serverConfig, b.allocator)
	if err != nil {
		return err
	}
	if err := server.Start(ctx); err != nil {
		return err
	}
	b.server = server
	return nil
}

// Stop stops the server; stopping a section that never started is a no-op.
func (b *dhcpBackend) Stop(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.server == nil {
		return nil
	}
	server := b.server
	b.server = nil
	if !server.Running() {
		return nil
	}
	return server.Stop(ctx)
}

// Active reports whether the server is running.
func (b *dhcpBackend) Active() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.server != nil && b.server.Running()
}

// Healthy reports whether the server is running.
func (b *dhcpBackend) Healthy() bool { return b.Active() }

// ActiveLeases returns the number of leases the server holds.
func (b *dhcpBackend) ActiveLeases() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.server == nil {
		return 0
	}
	return len(b.server.ListLeases())
}

// resolveDHCPPool selects the control-plane pool the section leases from.
// An explicit pool-start/pool-end range beats the zone: it must be the
// dynamic range of exactly one pool (of the zone, when one is set). Without
// a range the zone's single pool is used (dhcp.ResolvePoolForZone).
func resolveDHCPPool(ctx context.Context, allocator ipam.Allocator, cfg *DHCPServiceConfig) (*ipam.Pool, error) {
	if cfg.PoolStart != "" || cfg.PoolEnd != "" {
		start, err := netip.ParseAddr(cfg.PoolStart)
		if err != nil {
			return nil, &ErrDHCPPoolRange{Start: cfg.PoolStart, End: cfg.PoolEnd}
		}
		end, err := netip.ParseAddr(cfg.PoolEnd)
		if err != nil {
			return nil, &ErrDHCPPoolRange{Start: cfg.PoolStart, End: cfg.PoolEnd}
		}
		pools, err := allocator.ListPoolsByZone(ctx, cfg.Zone)
		if err != nil {
			return nil, err
		}
		var matches []*ipam.Pool
		for _, pool := range pools {
			if pool != nil && pool.RangeStart == start && pool.RangeEnd == end {
				matches = append(matches, pool)
			}
		}
		if len(matches) != 1 {
			return nil, &ErrDHCPPoolRange{Start: cfg.PoolStart, End: cfg.PoolEnd, Count: len(matches)}
		}
		return matches[0], nil
	}
	poolID, _, err := dhcp.ResolvePoolForZone(ctx, allocator, "", cfg.Zone)
	if err != nil {
		return nil, err
	}
	return allocator.GetPool(ctx, poolID)
}

// kernelInterfaceIPv4 returns the first IPv4 address of the named interface.
func kernelInterfaceIPv4(name string) (netip.Prefix, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return netip.Prefix{}, err
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return netip.Prefix{}, err
	}
	for _, addr := range addrs {
		ipNet, ok := addr.(*net.IPNet)
		if !ok {
			continue
		}
		v4 := ipNet.IP.To4()
		if v4 == nil {
			continue
		}
		ones, _ := ipNet.Mask.Size()
		ip, _ := netip.AddrFromSlice(v4)
		return netip.PrefixFrom(ip, ones), nil
	}
	return netip.Prefix{}, fmt.Errorf("interface %s has no IPv4 address", name)
}
