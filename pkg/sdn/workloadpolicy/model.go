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

package workloadpolicy

import (
	"fmt"
	"net"
	"net/netip"
)

// PortRef names the port of one instance. It is comparable, so it can key a
// map of policies.
type PortRef struct {
	// Bridge is the OVS bridge the port is on.
	Bridge string

	// OFPort is the port's OpenFlow number on Bridge.
	OFPort uint32

	// MAC is the instance's Ethernet address.
	MAC [6]byte

	// IPv4 and IPv6 are the instance's addresses. The zero Addr is none: the
	// port then carries no traffic of that family.
	IPv4 netip.Addr
	IPv6 netip.Addr

	// TenantNetwork is the L3VNI of the tenant network the port is in
	// (netplan.Plan.TenantL3VNI).
	TenantNetwork uint32
}

// PortPolicy is the resolved policy of one port: what it may exchange, and
// with which addresses. What no rule allows is denied.
type PortPolicy struct {
	Port  PortRef
	Rules []Rule
}

// Direction is the side of the port a rule applies to.
type Direction uint8

const (
	// Ingress is traffic to the instance; a rule's peers are its sources.
	Ingress Direction = iota + 1

	// Egress is traffic from the instance; a rule's peers are its
	// destinations.
	Egress
)

// String returns the name of the direction.
func (d Direction) String() string {
	switch d {
	case Ingress:
		return "ingress"
	case Egress:
		return "egress"
	default:
		return fmt.Sprintf("direction(%d)", uint8(d))
	}
}

// Protocol is an IANA IP protocol number.
type Protocol uint8

const (
	// ProtocolAny allows every IP protocol.
	ProtocolAny Protocol = 0

	ProtocolICMP   Protocol = 1
	ProtocolTCP    Protocol = 6
	ProtocolUDP    Protocol = 17
	ProtocolICMPv6 Protocol = 58
	ProtocolSCTP   Protocol = 132
)

// hasPorts reports whether the protocol carries transport ports.
func (p Protocol) hasPorts() bool {
	return p == ProtocolTCP || p == ProtocolUDP || p == ProtocolSCTP
}

// PortRange is an inclusive range of destination ports. The zero value is
// every port.
type PortRange struct {
	First uint16
	Last  uint16
}

// Peer is one address, or one prefix, a rule allows.
type Peer struct {
	Prefix netip.Prefix
}

// Rule allows new connections of one direction. The reply of an allowed
// connection needs no rule.
type Rule struct {
	Direction Direction

	// Peers are the allowed remote addresses. An empty set allows nobody: it
	// is what a selector that matches no instance resolves to.
	Peers []Peer

	Protocol Protocol

	// Ports limits the destination port; only TCP, UDP and SCTP have one.
	Ports PortRange
}

// ErrInvalidPort is returned for a port that no flow can be bound to.
type ErrInvalidPort struct {
	Port   PortRef
	Reason string
}

// Error implements the error interface.
func (e ErrInvalidPort) Error() string {
	return fmt.Sprintf("workloadpolicy: invalid port %d on bridge %q: %s", e.Port.OFPort, e.Port.Bridge, e.Reason)
}

// ErrInvalidRule is returned for a rule that cannot be expressed exactly.
type ErrInvalidRule struct {
	// Index is the rule's position in PortPolicy.Rules.
	Index  int
	Reason string
}

// Error implements the error interface.
func (e ErrInvalidRule) Error() string {
	return fmt.Sprintf("workloadpolicy: invalid rule %d: %s", e.Index, e.Reason)
}

// maxOFPort is the last OpenFlow port number of a switch port
// (OFPP_MAX); the numbers above it are reserved.
const maxOFPort = 0xffffff00

// validate refuses a port whose flows would match nothing or too much.
func (p PortRef) validate() error {
	switch {
	case p.OFPort == 0 || p.OFPort > maxOFPort:
		return ErrInvalidPort{Port: p, Reason: "not an OpenFlow port number"}
	case p.MAC == [6]byte{}:
		return ErrInvalidPort{Port: p, Reason: "no MAC address"}
	case p.MAC[0]&1 != 0:
		return ErrInvalidPort{Port: p, Reason: "group MAC address " + p.mac()}
	case p.IPv4.IsValid() && (!p.IPv4.Is4() || !isHost(p.IPv4)):
		return ErrInvalidPort{Port: p, Reason: "not an IPv4 host address: " + p.IPv4.String()}
	case p.IPv6.IsValid() && (!p.IPv6.Is6() || p.IPv6.Is4In6() || p.IPv6.Zone() != "" || !isHost(p.IPv6)):
		return ErrInvalidPort{Port: p, Reason: "not an IPv6 host address: " + p.IPv6.String()}
	}
	return nil
}

// isHost reports whether a can be the address of one host.
func isHost(a netip.Addr) bool {
	return !a.IsUnspecified() && !a.IsMulticast()
}

// mac returns the port's MAC address in its usual form.
func (p PortRef) mac() string {
	return net.HardwareAddr(p.MAC[:]).String()
}

// validate returns why the rule cannot be compiled, or "".
func (r Rule) validate() string {
	if r.Direction != Ingress && r.Direction != Egress {
		return "unknown " + r.Direction.String()
	}
	if r.Ports != (PortRange{}) {
		if !r.Protocol.hasPorts() {
			return fmt.Sprintf("protocol %d has no ports", r.Protocol)
		}
		if r.Ports.First == 0 || r.Ports.First > r.Ports.Last {
			return fmt.Sprintf("port range %d-%d", r.Ports.First, r.Ports.Last)
		}
	}
	for _, peer := range r.Peers {
		if !peer.Prefix.IsValid() || peer.Prefix.Addr().Is4In6() {
			return fmt.Sprintf("peer %q is not an IPv4 or IPv6 prefix", peer.Prefix)
		}
	}
	return ""
}
