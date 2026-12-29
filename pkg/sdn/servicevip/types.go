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

// Package servicevip gives a service a stable address in its tenant's VRF,
// balanced over the service's ready instances by OpenFlow on every node.
//
// Rules is the flow builder: it turns one service into the flows and select
// groups of the node datapath and touches no switch.
package servicevip

import "net/netip"

// Key identifies a service.
type Key struct {
	Tenant    string
	Namespace string
	Name      string
}

// Kind is how a service is exposed.
type Kind string

const (
	// KindCluster is a service with one address, balanced over its ready
	// instances.
	KindCluster Kind = "cluster"

	// KindHeadless is a service with no address and no flows; only its
	// name exists.
	KindHeadless Kind = "headless"
)

// Protocol is the transport protocol of a service port.
type Protocol string

// The protocols a service port can have.
const (
	ProtocolTCP Protocol = "tcp"
	ProtocolUDP Protocol = "udp"
)

// Port is one port of a service.
type Port struct {
	Name     string
	Protocol Protocol

	// Port is the port on the service address.
	Port uint16

	// TargetPort is the port the instances listen on.
	TargetPort uint16
}

// Endpoint is one ready instance of a service.
type Endpoint struct {
	Instance string
	Node     string
	Address  netip.Addr
}

// Service is the desired state of one service. Endpoints holds the ready
// instances only.
type Service struct {
	Key       Key
	Kind      Kind
	Address   netip.Addr
	Ports     []Port
	Endpoints []Endpoint
}

// VRF is a tenant's VRF on the node.
type VRF struct {
	// Number is the VRF number Config.VRFMatch takes.
	Number uint32

	// Zone is the conntrack zone of the VRF's services. It is one zone for
	// all of them: an endpoint's reply says which endpoint sent it, not
	// which service it is for, and only a lookup in the zone that holds
	// the connections of every service can tell.
	Zone uint16

	// HairpinZone is a second zone, for the connections of endpoints to
	// themselves. It is not zero and not Zone.
	HairpinZone uint16
}

// Tables are the OpenFlow tables the flows live in. A packet moves forward
// through them, so Dispatch < Hairpin < Next and Reply < Next.
type Tables struct {
	// Dispatch receives every packet of the tenant's VRF, already marked
	// with it.
	Dispatch uint8

	// Hairpin receives a request after it was translated to an endpoint.
	Hairpin uint8

	// Reply receives a packet from an endpoint after it was translated
	// back to the service address.
	Reply uint8

	// Next is the table of the node pipeline that forwards what the
	// service flows are done with.
	Next uint8
}

// Config is what the flow builder needs to know of the node pipeline.
type Config struct {
	// Bridge is the OVS bridge the flows are for.
	Bridge string

	// Tables are the tables the flows live in.
	Tables Tables

	// VRFMatch returns the OpenFlow match of a packet marked with a VRF
	// number ("reg5=7"). An empty match refuses the VRF.
	VRFMatch func(vrf uint32) string
}
