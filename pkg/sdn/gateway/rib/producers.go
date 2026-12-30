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

package rib

// Producer names a source of routes.
type Producer string

const (
	// Tunnels hands over the routes and rules of the uplinks and tunnels.
	Tunnels Producer = "tunnels"
	// BGP hands over the routes learned from BGP peers.
	BGP Producer = "bgp"
)

// The protocol numbers of the producers' routes and rules. The kernel
// headers (linux/rtnetlink.h) assign neither, so a route of another routing
// program is never adopted or deleted.
const (
	protocolTunnels = 240
	protocolBGP     = 241
)

// The administrative distances. The distance is the route's metric.
const (
	distanceTunnels     = 1
	distanceBGPExternal = 20
	distanceBGPInternal = 200
)

// producers is every producer rib knows, in protocol order.
var producers = []Producer{Tunnels, BGP}

// protocol is the producer's protocol number; 0 for one rib does not know.
func (p Producer) protocol() int {
	switch p {
	case Tunnels:
		return protocolTunnels
	case BGP:
		return protocolBGP
	default:
		return 0
	}
}

// distance is the administrative distance of a route of this producer.
func (p Producer) distance(internal bool) int {
	switch {
	case p == Tunnels:
		return distanceTunnels
	case internal:
		return distanceBGPInternal
	default:
		return distanceBGPExternal
	}
}

// internalOf is the reverse of distance: whether a route of this producer
// with that metric is one of an internal peer. ok is false for a metric the
// producer never writes.
func (p Producer) internalOf(metric int) (internal, ok bool) {
	switch {
	case metric == p.distance(false):
		return false, true
	case metric == p.distance(true):
		return true, true
	default:
		return false, false
	}
}

// producerOf is the producer whose protocol number it is.
func producerOf(protocol int) (Producer, bool) {
	for _, p := range producers {
		if p.protocol() == protocol {
			return p, true
		}
	}
	return "", false
}
