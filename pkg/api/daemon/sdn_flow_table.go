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

package daemon

import (
	"context"
	"fmt"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/openflow"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// flowTableToOVS maps a FlowTable to its OpenFlow table number. The enum
// reserves 0 for "unspecified", so its numbers are not table numbers:
// FLOW_TABLE_0 is enum number 1. A flow with no table set goes to table 0.
var flowTableToOVS = map[platformv1.FlowTable]int{
	platformv1.FlowTable_FLOW_TABLE_UNSPECIFIED: 0,
	platformv1.FlowTable_FLOW_TABLE_0:           0,
	platformv1.FlowTable_FLOW_TABLE_1:           1,
	platformv1.FlowTable_FLOW_TABLE_2:           2,
	platformv1.FlowTable_FLOW_TABLE_3:           3,
	platformv1.FlowTable_FLOW_TABLE_DROP:        255,
}

// ovsToFlowTable is the inverse of flowTableToOVS; table 0 is FLOW_TABLE_0.
var ovsToFlowTable = map[int]platformv1.FlowTable{
	0:   platformv1.FlowTable_FLOW_TABLE_0,
	1:   platformv1.FlowTable_FLOW_TABLE_1,
	2:   platformv1.FlowTable_FLOW_TABLE_2,
	3:   platformv1.FlowTable_FLOW_TABLE_3,
	255: platformv1.FlowTable_FLOW_TABLE_DROP,
}

// flowTableNumber returns the OpenFlow table number of table. A number the
// enum does not define is refused: it names no table.
func flowTableNumber(table platformv1.FlowTable) (int, error) {
	number, ok := flowTableToOVS[table]
	if !ok {
		return 0, ErrUnencodableFlow{Field: "table", Reason: fmt.Sprintf("%d is not a FlowTable", int32(table))}
	}
	return number, nil
}

// flowTableFromNumber returns the FlowTable of an OpenFlow table number. A
// table the enum has no value for (4 to 254) is FLOW_TABLE_UNSPECIFIED, so a
// flow there is never listed under a table it is not in.
func flowTableFromNumber(number int) platformv1.FlowTable {
	return ovsToFlowTable[number]
}

// flushFlowTable deletes the flows of one table and returns how many of
// flows, the flows listed on the bridge, are in it. Table 255 is OFPTT_ALL
// (OpenFlow 1.3 §7.2.2): no flow can be in it, and a delete that names it
// empties every table, so flushing it sends nothing.
func flushFlowTable(ctx context.Context, client ovs.ClientInterface, bridgeName string, table int, flows []*ovs.Flow) (uint32, error) {
	if table == int(openflow.OFPTTAll) {
		return 0, nil
	}
	if err := client.DeleteFlow(ctx, bridgeName, fmt.Sprintf("table=%d", table)); err != nil {
		return 0, err
	}
	var count uint32
	for _, flow := range flows {
		if flow.Table == table {
			count++
		}
	}
	return count, nil
}
