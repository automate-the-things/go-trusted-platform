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

package zoneflows

import "fmt"

// The bits of the packet mark (Open vSwitch pkt_mark, the kernel's
// skb->mark) on a gateway bridge. The VLAN tag that names a packet's zone
// ends at the internal port the kernel routes from; the mark is a second
// place for the name. Only MarkZoneMask is written today.
const (
	// MarkZoneMask covers the VLAN ID of the zone the packet entered from.
	// Zero is a packet of the gateway itself.
	MarkZoneMask uint32 = 0xfff

	// MarkReply is reserved for a packet of a connection that was admitted.
	MarkReply uint32 = 1 << 16

	// MarkNoZone is reserved for a packet that entered by an interface of
	// no zone.
	MarkNoZone uint32 = 1 << 17
)

const (
	// tableIngress and tableServiceGate mirror TableIngress and
	// TableVXLANDecap of pkg/sdn/gateway/modes, as the conntrack tables do.
	tableIngress     = 0
	tableServiceGate = 10

	// prioZoneMark is above the gateway pipeline's table 0 miss, which goes
	// to the same table, and below every other flow of table 0: a drop
	// there keeps its verdict.
	prioZoneMark = 1
)

// zoneMarkRule returns the table 0 flow that writes the mark of the zone on
// vlan and goes on to the service gates, where the pipeline's own miss sends
// the packet. It loads the whole field, so nothing of a mark the packet came
// with is left.
func zoneMarkRule(vlan uint16) FlowRule {
	return FlowRule{
		Table:    tableIngress,
		Priority: prioZoneMark,
		Match:    fmt.Sprintf("dl_vlan=%d", vlan),
		Actions: fmt.Sprintf("load:0x%x->NXM_NX_PKT_MARK[],goto_table:%d",
			uint32(vlan)&MarkZoneMask, tableServiceGate),
	}
}
