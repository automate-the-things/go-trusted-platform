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

package unit

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"

	"github.com/jeremyhahn/go-trusted-platform/sdk/go/services/kv"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/quicnet"
)

// SystemTenant is the id of the tenant platform units run in.
const SystemTenant = "system"

var unitName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// Grant is what a system-tenant plugin unit is allowed to hold.
type Grant struct {
	// Unit is the unit's name: lower-case letters, digits and hyphens.
	Unit string

	// Tenant is the tenant the unit runs in; it must be SystemTenant.
	Tenant string

	// Listen is the set of addresses the unit may listen on, each an IP
	// literal and a port ("203.0.113.10:443", "[2001:db8::10]:443"). An
	// anycast service address is listed like any other address.
	Listen []string

	// Store is the namespace of the unit's entities in the system tenant's
	// store. Empty means "units/<Unit>".
	Store string

	// RateLimit is the pre-authentication rate limit the unit's listeners
	// apply per client address and per aggregated prefix (see
	// quicnet.PreAuthLimit). Over-limit traffic is refused inside the
	// Host's wrappers, before the unit's code sees it: Listen closes an
	// over-limit TCP connection inside Accept; ListenPacket drops an
	// over-limit datagram inside ReadFrom, each datagram counting as one
	// attempt; ListenQUIC refuses an over-limit connection attempt before
	// the TLS handshake. Each listener keeps its own buckets. nil means no
	// limit.
	RateLimit *quicnet.PreAuthLimit
}

// Host binds a unit's listeners and reaches its state under its grant.
type Host struct {
	grant  Grant
	listen map[netip.AddrPort]struct{}
	state  *State
}

// New checks the grant and returns the host for its unit. store is the
// system tenant's key-value client the unit's state is kept in.
func New(g Grant, store kv.Client) (*Host, error) {
	if !unitName.MatchString(g.Unit) {
		return nil, fmt.Errorf("%w: unit name %q", ErrInvalidGrant, g.Unit)
	}
	if g.Tenant != SystemTenant {
		return nil, fmt.Errorf("%w: unit %q names tenant %q", ErrNotSystemTenant, g.Unit, g.Tenant)
	}
	if store == nil {
		return nil, ErrNoStore
	}
	allowed := make(map[netip.AddrPort]struct{}, len(g.Listen))
	for _, entry := range g.Listen {
		ap, err := parseAddrPort(entry)
		if err != nil {
			return nil, fmt.Errorf("%w: listen entry %q: %v", ErrInvalidGrant, entry, err)
		}
		allowed[ap] = struct{}{}
	}
	ns := g.Store
	if ns == "" {
		ns = "units/" + g.Unit
	}
	ns = strings.TrimSuffix(ns, "/")
	if ns == "" {
		return nil, fmt.Errorf("%w: empty store namespace", ErrInvalidGrant)
	}
	if g.RateLimit != nil {
		if err := g.RateLimit.Validate(); err != nil {
			return nil, fmt.Errorf("%w: rate limit: %v", ErrInvalidGrant, err)
		}
		rl := *g.RateLimit
		g.RateLimit = &rl
	}
	g.Store = ns
	g.Listen = append([]string(nil), g.Listen...)
	return &Host{grant: g, listen: allowed, state: &State{kv: store, ns: ns}}, nil
}

// Grant returns the unit's grant, with the store namespace filled in.
func (h *Host) Grant() Grant {
	g := h.grant
	g.Listen = append([]string(nil), g.Listen...)
	if g.RateLimit != nil {
		rl := *g.RateLimit
		g.RateLimit = &rl
	}
	return g
}

// Check returns nil when the grant names addr, and an *AddressError
// matching ErrAddressNotGranted otherwise.
func (h *Host) Check(addr string) error {
	ap, err := parseAddrPort(addr)
	if err == nil {
		if _, ok := h.listen[ap]; ok {
			return nil
		}
	}
	return &AddressError{Unit: h.grant.Unit, Addr: addr}
}

// Listen binds a stream listener ("tcp", "tcp4" or "tcp6") on a granted
// address.
func (h *Host) Listen(ctx context.Context, network, addr string) (net.Listener, error) {
	if err := h.Check(addr); err != nil {
		return nil, err
	}
	admit, err := h.admitter()
	if err != nil {
		return nil, err
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, network, addr)
	if err != nil || admit == nil {
		return ln, err
	}
	return &limitedListener{Listener: ln, admit: admit}, nil
}

// ListenPacket binds a datagram socket ("udp", "udp4" or "udp6") on a
// granted address.
func (h *Host) ListenPacket(ctx context.Context, network, addr string) (net.PacketConn, error) {
	if err := h.Check(addr); err != nil {
		return nil, err
	}
	admit, err := h.admitter()
	if err != nil {
		return nil, err
	}
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(ctx, network, addr)
	if err != nil || admit == nil {
		return pc, err
	}
	return &limitedPacketConn{PacketConn: pc, admit: admit}, nil
}

// ListenQUIC binds a QUIC listener (package quicnet) on a granted address.
// The grant's rate limit wins over cfg's: each limit the grant turns on
// replaces cfg's, so a unit cannot loosen its grant.
func (h *Host) ListenQUIC(addr string, cfg quicnet.Config) (*quicnet.Listener, error) {
	if err := h.Check(addr); err != nil {
		return nil, err
	}
	if rl := h.grant.RateLimit; rl != nil {
		if rl.PerSourceRate > 0 {
			cfg.PerSourceRate, cfg.PerSourceBurst = rl.PerSourceRate, rl.PerSourceBurst
		}
		if rl.PerPrefixRate > 0 {
			cfg.PerPrefixRate, cfg.PerPrefixBurst = rl.PerPrefixRate, rl.PerPrefixBurst
			cfg.PrefixBits4, cfg.PrefixBits6 = rl.PrefixBits4, rl.PrefixBits6
		}
	}
	return quicnet.Listen(addr, cfg)
}

// admitter returns a fresh Admitter for the grant's rate limit, or nil when
// the grant has none.
func (h *Host) admitter() (*quicnet.Admitter, error) {
	rl := h.grant.RateLimit
	if rl == nil || (rl.PerSourceRate == 0 && rl.PerPrefixRate == 0) {
		return nil, nil
	}
	return quicnet.NewAdmitter(*rl)
}

// limitedListener closes a connection over the grant's rate limit inside
// Accept, so the unit never sees it.
type limitedListener struct {
	net.Listener
	admit *quicnet.Admitter
}

func (l *limitedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if l.admit.Allow(c.RemoteAddr()) == nil {
			return c, nil
		}
		_ = c.Close()
	}
}

// limitedPacketConn drops a datagram over the grant's rate limit inside
// ReadFrom, so the unit never sees it.
type limitedPacketConn struct {
	net.PacketConn
	admit *quicnet.Admitter
}

func (c *limitedPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, from, err := c.PacketConn.ReadFrom(p)
		if err != nil || c.admit.Allow(from) == nil {
			return n, from, err
		}
	}
}

// State returns the unit's durable state in the system tenant's store.
func (h *Host) State() *State { return h.state }

// parseAddrPort accepts an IP literal and a non-zero port, and returns it in
// the form grants are compared in (an IPv4-mapped IPv6 address unmapped).
func parseAddrPort(s string) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return netip.AddrPort{}, err
	}
	if ap.Port() == 0 {
		return netip.AddrPort{}, fmt.Errorf("port 0")
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), nil
}
