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

const (
	// HostAnswering is the state of a host whose switch was read.
	HostAnswering HostState = "answering"
	// HostNotAnswering is the state of a cluster member whose record is
	// absent or too old. The host has what its last record had.
	HostNotAnswering HostState = "not_answering"
)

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

// Host is one host's part of the network. The JSON names are those of the
// record each host keeps in the cluster's store.
type Host struct {
	ID      string    `json:"id"`
	Name    string    `json:"name,omitempty"`
	State   HostState `json:"state,omitempty"`
	ReadAt  time.Time `json:"read_at"`
	Bridges []Bridge  `json:"bridges,omitempty"`
	// Tunnels are the host's ends of its tunnels, which Build joins.
	Tunnels []Tunnel `json:"tunnels,omitempty"`
}

// Bridge is a bridge with its ports. Counts is nil when the caller may not
// see it.
type Bridge struct {
	ID     string  `json:"id"`
	Name   string  `json:"name"`
	Ports  []Port  `json:"ports,omitempty"`
	Counts *Counts `json:"counts,omitempty"`
}

// Counts are the numbers of ports and flows on a bridge.
type Counts struct {
	Ports int `json:"ports"`
	Flows int `json:"flows"`
}

// Port is a port of a bridge. Type is the Open vSwitch interface type, or
// "bond". InstanceID, InstanceKind and TenantID are empty for a port that
// does not say what is behind it.
type Port struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Type         string `json:"type,omitempty"`
	State        State  `json:"state,omitempty"`
	VLAN         uint32 `json:"vlan,omitempty"`
	Peer         string `json:"peer,omitempty"` // a patch port's peer
	InstanceID   string `json:"instance_id,omitempty"`
	InstanceKind string `json:"instance_kind,omitempty"`
	TenantID     string `json:"tenant_id,omitempty"`
}

// Tunnel is one host's end of a tunnel. Bridge and Port are empty for an
// overlay tunnel no switch port carries.
type Tunnel struct {
	Kind     LinkKind   `json:"kind"`
	Protocol string     `json:"protocol"`
	Bridge   string     `json:"bridge,omitempty"`
	Port     string     `json:"port,omitempty"`
	Local    netip.Addr `json:"local"`
	Remote   netip.Addr `json:"remote"`
	Segment  uint32     `json:"segment,omitempty"`
	State    State      `json:"state,omitempty"`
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
