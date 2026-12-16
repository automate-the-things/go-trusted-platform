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

// Package metering holds the per-tenant traffic counters the platform
// keeps at its metering points: each gateway listener that names a tenant
// and each unit port on a node (SPEC row tenant-traffic-metering).
//
// A counter set belongs to one tenant at one metering point. Its byte
// counters are the bytes the metering point read from and wrote to the
// tenant's connections, TLS records included, so the traffic of a recorded
// tenant session equals the counters within ByteTolerancePerConnection per
// connection and direction once the session's connections are closed.
// Traffic of one tenant is never counted in another tenant's counters: a
// connection is charged to the one tenant its metering point names, or it
// is not accepted.
package metering

// ByteTolerancePerConnection is the stated tolerance, in bytes per
// connection and direction, between the traffic a peer recorded of a
// closed tenant session and its counters. The counters count every byte
// the metering point reads and writes; the one difference is the closing
// TLS alert (close_notify, 24 to 31 bytes) one side writes after the other
// has already closed, which the metering point counts and the closed peer
// never reads. Plaintext connections match exactly. Bytes of a connection
// that is still open count once the metering point has read or written
// them; bytes still in the kernel's socket buffers do not count yet.
const ByteTolerancePerConnection uint64 = 64

// Within reports whether counted bytes equal recorded bytes of a session
// of conns connections within ByteTolerancePerConnection.
func Within(counted, recorded, conns uint64) bool {
	diff := counted - recorded
	if recorded > counted {
		diff = recorded - counted
	}
	return diff <= conns*ByteTolerancePerConnection
}

// PointKind names the kind of metering point.
type PointKind string

const (
	// PointGateway is a gateway listener that names a tenant.
	PointGateway PointKind = "gateway"
	// PointUnitPort is a port a unit listens on, on a node.
	PointUnitPort PointKind = "unit-port"
)

// Point identifies one metering point.
type Point struct {
	// Kind is the kind of metering point.
	Kind PointKind `json:"kind"`
	// Node is the node the point runs on; empty for a gateway listener
	// that does not name its node.
	Node string `json:"node,omitempty"`
	// ID is the gateway listener ID or the unit port name.
	ID string `json:"id"`
}

// TrafficCounters is one tenant's traffic at one metering point.
type TrafficCounters struct {
	// TenantID is the tenant the traffic is charged to.
	TenantID string `json:"tenant_id"`
	// Point is where the traffic was metered.
	Point Point `json:"point"`
	// BytesIn is the bytes received from the tenant's peers (ingress).
	BytesIn uint64 `json:"bytes_in"`
	// BytesOut is the bytes sent to the tenant's peers (egress).
	BytesOut uint64 `json:"bytes_out"`
	// ConnectionsOpened is the connections accepted since the point started.
	ConnectionsOpened uint64 `json:"connections_opened"`
	// ConnectionsActive is the accepted connections not yet closed.
	ConnectionsActive uint64 `json:"connections_active"`
}

// Total sums counter sets of one tenant across metering points. The
// result's Point is empty. Counter sets of another tenant are left out, so
// a total never carries another tenant's traffic.
func Total(tenantID string, sets []TrafficCounters) TrafficCounters {
	total := TrafficCounters{TenantID: tenantID}
	for _, c := range sets {
		if c.TenantID != tenantID {
			continue
		}
		total.BytesIn += c.BytesIn
		total.BytesOut += c.BytesOut
		total.ConnectionsOpened += c.ConnectionsOpened
		total.ConnectionsActive += c.ConnectionsActive
	}
	return total
}
