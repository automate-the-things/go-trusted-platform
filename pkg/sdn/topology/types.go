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

// Package topology answers how the networks of a host hang together: its
// bridges, their ports with what is behind them, and the links between them.
//
// Collect reads one host's switch, Build joins the links of the hosts it is
// given from both of their ends, and Filter cuts the result to what a tenant
// may see.
package topology

import (
	"net/netip"
	"time"
)

// Keys of a switch port's external_ids that say what is behind the port,
// written by whoever creates the port.
const (
	ExternalIDInstance     = "instance_id"
	ExternalIDInstanceKind = "instance_kind"
	ExternalIDTenant       = "tenant_id"
)

// HostState says whether a host answered.
type HostState string

// HostAnswering is the state of a host whose switch was read.
const HostAnswering HostState = "answering"

// State is the state of a port or a link.
type State string

const (
	// StateUnknown is a state the switch does not tell.
	StateUnknown State = ""
	// StateUp carries traffic.
	StateUp State = "up"
	// StateDown does not carry traffic; a link is down when one end is.
	StateDown State = "down"
	// StateOpen is a link with one known end. A port is never open.
	StateOpen State = "open"
)

// LinkKind is what makes a link.
type LinkKind string

const (
	// LinkPatch joins two bridges of one host by a pair of patch ports.
	LinkPatch LinkKind = "patch"
	// LinkTunnel is a tunnel port of the switch.
	LinkTunnel LinkKind = "tunnel"
	// LinkOverlay is a tunnel of the platform's overlay.
	LinkOverlay LinkKind = "overlay"
)

// Identity is the host a switch belongs to.
type Identity struct {
	ID   string
	Name string
}

// Topology is the network as it was built when its hosts were read.
type Topology struct {
	Hosts []Host
	Links []Link
}

// Host is one host's part of the network.
type Host struct {
	ID      string
	Name    string
	State   HostState
	ReadAt  time.Time
	Bridges []Bridge
	// Tunnels are the host's ends of its tunnels, which Build joins.
	Tunnels []Tunnel
}

// Bridge is a bridge with its ports. Counts is nil when the caller may not
// see it.
type Bridge struct {
	ID     string
	Name   string
	Ports  []Port
	Counts *Counts
}

// Counts are the numbers of ports and flows on a bridge.
type Counts struct {
	Ports int
	Flows int
}

// Port is a port of a bridge. Type is the Open vSwitch interface type, or
// "bond". InstanceID, InstanceKind and TenantID are empty for a port that
// does not say what is behind it.
type Port struct {
	ID           string
	Name         string
	Type         string
	State        State
	VLAN         uint32
	Peer         string // a patch port's peer
	InstanceID   string
	InstanceKind string
	TenantID     string
}

// Tunnel is one host's end of a tunnel. Bridge and Port are empty for an
// overlay tunnel no switch port carries.
type Tunnel struct {
	Kind     LinkKind
	Protocol string
	Bridge   string
	Port     string
	Local    netip.Addr
	Remote   netip.Addr
	Segment  uint32
	State    State
}

// Link joins two ends. The first end is always known. The second end of an
// open link holds only what the first says of it: the name of a patch port's
// peer, or the far address of a tunnel.
type Link struct {
	Kind    LinkKind
	Segment uint32
	State   State
	Ends    [2]End
}

// End is one end of a link. Address is a tunnel's end address.
type End struct {
	HostID  string
	Bridge  string
	Port    string
	Address netip.Addr
}
