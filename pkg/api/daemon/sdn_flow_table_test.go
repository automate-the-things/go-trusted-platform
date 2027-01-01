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
	"errors"
	"fmt"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// flowTableNumbers states the OpenFlow table of every enum value that names
// one, written out so that the test does not repeat the code's own mapping.
var flowTableNumbers = map[platformv1.FlowTable]int{
	platformv1.FlowTable_FLOW_TABLE_0:    0,
	platformv1.FlowTable_FLOW_TABLE_1:    1,
	platformv1.FlowTable_FLOW_TABLE_2:    2,
	platformv1.FlowTable_FLOW_TABLE_3:    3,
	platformv1.FlowTable_FLOW_TABLE_DROP: 255,
}

// newFlowTableBridge returns a service whose bridge br0 holds one flow per
// given table. Deletes change the flows the bridge lists, with OpenFlow's
// reading of table 255: a delete that names it names every table.
func newFlowTableBridge(t *testing.T, tables ...int) (*SDNService, *ConfigurableMockOVSClient, func() []int) {
	t.Helper()
	svc, m := newPolicyFlowsService(t)
	installed := append([]int(nil), tables...)
	m.OnAddFlow(func(_ context.Context, _ string, mod *ovs.FlowMod) error {
		installed = append(installed, mod.Table)
		return nil
	})
	m.OnListFlows(func(context.Context, string) ([]*ovs.Flow, error) {
		flows := make([]*ovs.Flow, 0, len(installed))
		for i, table := range installed {
			flows = append(flows, &ovs.Flow{Table: table, Cookie: fmt.Sprintf("0x%x", i+1)})
		}
		return flows, nil
	})
	m.OnDeleteAllFlows(func(context.Context, string) error {
		installed = nil
		return nil
	})
	m.OnDeleteFlow(func(_ context.Context, _ string, match string) error {
		var target int
		if _, err := fmt.Sscanf(match, "table=%d", &target); err != nil {
			return err
		}
		var kept []int
		for _, table := range installed {
			if target != 255 && table != target {
				kept = append(kept, table)
			}
		}
		installed = kept
		return nil
	})
	return svc, m, func() []int { return installed }
}

func TestSDNService_AddFlow_InstallsInTheNamedTable(t *testing.T) {
	for table, number := range flowTableNumbers {
		t.Run(table.String(), func(t *testing.T) {
			svc, _, installed := newFlowTableBridge(t)
			_, err := svc.AddFlow(context.Background(), &platformv1.AddFlowRequest{
				Config: &platformv1.FlowConfig{BridgeId: "br0", Table: table},
			})
			require.NoError(t, err)
			assert.Equal(t, []int{number}, installed())
		})
	}

	t.Run("no table set is table 0", func(t *testing.T) {
		svc, _, installed := newFlowTableBridge(t)
		_, err := svc.AddFlow(context.Background(), &platformv1.AddFlowRequest{
			Config: &platformv1.FlowConfig{BridgeId: "br0"},
		})
		require.NoError(t, err)
		assert.Equal(t, []int{0}, installed())
	})
}

func TestSDNService_AddFlow_RefusesAnUnknownTable(t *testing.T) {
	for _, table := range []platformv1.FlowTable{-1, 5, 254, 256} {
		svc, m, _ := newFlowTableBridge(t)
		resp, err := svc.AddFlow(context.Background(), &platformv1.AddFlowRequest{
			Config: &platformv1.FlowConfig{BridgeId: "br0", Table: table},
		})
		assert.Nil(t, resp)
		assert.Equal(t, codes.InvalidArgument, status.Code(err), "table %d", table)
		assert.ErrorContains(t, err, "table")
		assert.Zero(t, m.GetCallCount("AddFlow"))
	}
}

func TestSDNService_ListFlows_NamesTheTableOfEachFlow(t *testing.T) {
	svc, _, _ := newFlowTableBridge(t, 0, 1, 2, 3, 4, 254, 255)
	resp, err := svc.ListFlows(context.Background(), &platformv1.ListFlowsRequest{BridgeId: "br0"})
	require.NoError(t, err)

	var listed []platformv1.FlowTable
	for _, flow := range resp.GetFlows() {
		listed = append(listed, flow.GetConfig().GetTable())
	}
	assert.Equal(t, []platformv1.FlowTable{
		platformv1.FlowTable_FLOW_TABLE_0,
		platformv1.FlowTable_FLOW_TABLE_1,
		platformv1.FlowTable_FLOW_TABLE_2,
		platformv1.FlowTable_FLOW_TABLE_3,
		platformv1.FlowTable_FLOW_TABLE_UNSPECIFIED,
		platformv1.FlowTable_FLOW_TABLE_UNSPECIFIED,
		platformv1.FlowTable_FLOW_TABLE_DROP,
	}, listed)
}

func TestPbToOvsFlowMod_GotoTableComparesTableNumbers(t *testing.T) {
	gotoFrom := func(table platformv1.FlowTable, target uint32) error {
		_, err := (&SDNService{}).pbToOvsFlowMod(&platformv1.FlowConfig{
			Table:   table,
			Actions: []*platformv1.FlowAction{{Type: platformv1.FlowActionType_FLOW_ACTION_GOTO_TABLE, TableId: target}},
		})
		return err
	}

	assert.NoError(t, gotoFrom(platformv1.FlowTable_FLOW_TABLE_0, 1))
	assert.NoError(t, gotoFrom(platformv1.FlowTable_FLOW_TABLE_1, 2))

	for table, target := range map[platformv1.FlowTable]uint32{
		platformv1.FlowTable_FLOW_TABLE_0: 0,
		platformv1.FlowTable_FLOW_TABLE_1: 1,
	} {
		var unencodable ErrUnencodableFlow
		require.True(t, errors.As(gotoFrom(table, target), &unencodable), "%s to table %d", table, target)
		assert.Equal(t, "actions.table_id", unencodable.Field)
	}
}
