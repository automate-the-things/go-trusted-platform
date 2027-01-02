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
	"net"
	"sync"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	sdksdn "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/sdn"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/embedded"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

// flowTableNumbers states the OpenFlow table of every enum value that a flow
// can be in, written out so that the test does not repeat the code's own
// mapping.
var flowTableNumbers = map[platformv1.FlowTable]int{
	platformv1.FlowTable_FLOW_TABLE_0: 0,
	platformv1.FlowTable_FLOW_TABLE_1: 1,
	platformv1.FlowTable_FLOW_TABLE_2: 2,
	platformv1.FlowTable_FLOW_TABLE_3: 3,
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

// Table 254 is the last table a flow can be in: 255 is OFPTT_ALL, every table.
func TestSDNService_AddFlow_RefusesTheDropTable(t *testing.T) {
	svc, m, installed := newFlowTableBridge(t, 0)
	resp, err := svc.AddFlow(context.Background(), &platformv1.AddFlowRequest{
		Config: &platformv1.FlowConfig{BridgeId: "br0", Table: platformv1.FlowTable_FLOW_TABLE_DROP},
	})
	assert.Nil(t, resp)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	assert.ErrorContains(t, err, "table")
	assert.Equal(t, []int{0}, installed())
	assert.Zero(t, m.GetCallCount("AddFlow"))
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

func TestSDNService_FlushFlows_FlushesOnlyTheNamedTable(t *testing.T) {
	tests := []struct {
		table   platformv1.FlowTable
		deleted uint32
		left    []int
	}{
		{platformv1.FlowTable_FLOW_TABLE_0, 2, []int{1, 1, 1, 7}},
		{platformv1.FlowTable_FLOW_TABLE_1, 3, []int{0, 0, 7}},
		{platformv1.FlowTable_FLOW_TABLE_2, 0, []int{0, 0, 1, 1, 1, 7}},
		{platformv1.FlowTable_FLOW_TABLE_DROP, 0, []int{0, 0, 1, 1, 1, 7}},
	}
	for _, tt := range tests {
		t.Run(tt.table.String(), func(t *testing.T) {
			svc, m, installed := newFlowTableBridge(t, 0, 0, 1, 1, 1, 7)
			resp, err := svc.FlushFlows(context.Background(), &platformv1.FlushFlowsRequest{BridgeId: "br0", Table: tt.table})
			require.NoError(t, err)
			assert.True(t, resp.GetStatus().GetSuccess())
			assert.Equal(t, tt.deleted, resp.GetDeletedCount())
			assert.Equal(t, tt.left, installed())
			assert.Zero(t, m.GetCallCount("DeleteAllFlows"))
		})
	}
}

// Nothing can be in the drop table, so its flush answers without the switch.
func TestSDNService_FlushFlows_DropTableAsksTheSwitchNothing(t *testing.T) {
	svc, m, installed := newFlowTableBridge(t, 0, 1, 7)
	m.OnListFlows(func(context.Context, string) ([]*ovs.Flow, error) { return nil, errors.New("switch is down") })
	resp, err := svc.FlushFlows(context.Background(), &platformv1.FlushFlowsRequest{
		BridgeId: "br0", Table: platformv1.FlowTable_FLOW_TABLE_DROP,
	})
	require.NoError(t, err)
	assert.True(t, resp.GetStatus().GetSuccess())
	assert.Zero(t, resp.GetDeletedCount())
	assert.Equal(t, []int{0, 1, 7}, installed())
	for _, method := range []string{"ListFlows", "DeleteFlow", "DeleteAllFlows"} {
		assert.Zero(t, m.GetCallCount(method), method)
	}

	_, err = svc.FlushFlows(context.Background(), &platformv1.FlushFlowsRequest{
		BridgeId: "br9", Table: platformv1.FlowTable_FLOW_TABLE_DROP,
	})
	assert.Equal(t, codes.NotFound, status.Code(err))
}

func TestSDNService_FlushFlows_NoTableEmptiesTheBridge(t *testing.T) {
	svc, m, installed := newFlowTableBridge(t, 0, 1, 7)
	resp, err := svc.FlushFlows(context.Background(), &platformv1.FlushFlowsRequest{BridgeId: "br0"})
	require.NoError(t, err)
	assert.Equal(t, uint32(3), resp.GetDeletedCount())
	assert.Empty(t, installed())
	assert.Equal(t, 1, m.GetCallCount("DeleteAllFlows"))
}

// deleted_count is taken before the delete, so two flushes that both list the
// flows before either deletes them both count every flow.
func TestSDNService_FlushFlows_OverlappingFlushesCountTheSameFlows(t *testing.T) {
	for _, table := range []platformv1.FlowTable{
		platformv1.FlowTable_FLOW_TABLE_UNSPECIFIED, platformv1.FlowTable_FLOW_TABLE_1,
	} {
		t.Run(table.String(), func(t *testing.T) {
			svc, m := newPolicyFlowsService(t)
			var listed sync.WaitGroup
			listed.Add(2)
			m.OnListFlows(func(context.Context, string) ([]*ovs.Flow, error) {
				listed.Done()
				listed.Wait()
				return []*ovs.Flow{{Table: 1, Cookie: "0x1"}, {Table: 1, Cookie: "0x2"}}, nil
			})
			m.OnDeleteAllFlows(func(context.Context, string) error { return nil })
			m.OnDeleteFlow(func(context.Context, string, string) error { return nil })

			counts := make([]uint32, 2)
			errs := make([]error, 2)
			var flushes sync.WaitGroup
			for i := range counts {
				flushes.Go(func() {
					resp, err := svc.FlushFlows(context.Background(), &platformv1.FlushFlowsRequest{BridgeId: "br0", Table: table})
					counts[i], errs[i] = resp.GetDeletedCount(), err
				})
			}
			flushes.Wait()
			assert.Equal(t, []error{nil, nil}, errs)
			assert.Equal(t, []uint32{2, 2}, counts)
		})
	}
}

func TestSDNService_FlushFlows_RefusesAnUnknownTable(t *testing.T) {
	svc, m, installed := newFlowTableBridge(t, 0, 5)
	resp, err := svc.FlushFlows(context.Background(), &platformv1.FlushFlowsRequest{BridgeId: "br0", Table: 5})
	assert.Nil(t, resp)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	assert.ErrorContains(t, err, "table")
	assert.Equal(t, []int{0, 5}, installed())
	assert.Zero(t, m.GetCallCount("DeleteFlow"))
	assert.Zero(t, m.GetCallCount("DeleteAllFlows"))
}

func TestSDNService_FlushFlows_ReportsAFailedTableDelete(t *testing.T) {
	svc, m, _ := newFlowTableBridge(t, 0, 1)
	m.OnDeleteFlow(func(context.Context, string, string) error { return errors.New("delete failed") })
	resp, err := svc.FlushFlows(context.Background(), &platformv1.FlushFlowsRequest{
		BridgeId: "br0", Table: platformv1.FlowTable_FLOW_TABLE_1,
	})
	assert.Nil(t, resp)
	assert.Equal(t, codes.Internal, status.Code(err))
	assert.ErrorContains(t, err, "failed to flush flows")
}

// flowTransports connect the SDK to a service over each transport that
// carries a table to the daemon's AddFlow and FlushFlows. A unix socket
// carries the same gRPC server as TCP.
var flowTransports = map[string]func(*testing.T, *SDNService) grpc.ClientConnInterface{
	"gRPC": func(t *testing.T, svc *SDNService) grpc.ClientConnInterface {
		serverTLS, clientTLS := testGRPCTLSCredentials(t)
		listener := bufconn.Listen(1 << 20)
		server := grpc.NewServer(grpc.Creds(serverTLS))
		platformv1.RegisterSDNServiceServer(server, svc)
		go func() { _ = server.Serve(listener) }()
		t.Cleanup(server.Stop)
		conn, err := grpc.NewClient("passthrough:///flow-tables",
			grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return listener.DialContext(ctx) }),
			grpc.WithTransportCredentials(clientTLS))
		require.NoError(t, err)
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	},
	"Embedded": func(t *testing.T, svc *SDNService) grpc.ClientConnInterface {
		adapter, err := embedded.New(&embedded.ServiceRegistry{SDN: svc})
		require.NoError(t, err)
		return adapter.Connection()
	},
}

// TestSDNFlowTable_AnUnknownTableReachesNoSwitch: an unknown table is refused
// from the SDK's entry point, and by the daemon for a caller that converts the
// table itself. The switch is asked nothing and keeps its flows.
func TestSDNFlowTable_AnUnknownTableReachesNoSwitch(t *testing.T) {
	ctx := context.Background()
	calls := map[string]func(*sdksdn.Client, sdksdn.FlowTable) error{
		"FlushFlowsDomain": func(c *sdksdn.Client, table sdksdn.FlowTable) error {
			_, err := c.FlushFlowsDomain(ctx, "br0", table)
			return err
		},
		"AddFlowDomain": func(c *sdksdn.Client, table sdksdn.FlowTable) error {
			_, err := c.AddFlowDomain(ctx, &sdksdn.FlowConfig{BridgeID: "br0", Table: table})
			return err
		},
		"FlushFlows": func(c *sdksdn.Client, table sdksdn.FlowTable) error {
			_, err := c.FlushFlows(ctx, "br0", sdksdn.FlowTableToProto(table))
			return err
		},
		"AddFlow": func(c *sdksdn.Client, table sdksdn.FlowTable) error {
			_, err := c.AddFlow(ctx, sdksdn.FlowConfigToProto(&sdksdn.FlowConfig{BridgeID: "br0", Table: table}))
			return err
		},
	}
	for transport, connect := range flowTransports {
		t.Run(transport, func(t *testing.T) {
			svc, m, installed := newFlowTableBridge(t, 0, 1, 7)
			client := sdksdn.NewClientFromGRPC(platformv1.NewSDNServiceClient(connect(t, svc)))
			for name, call := range calls {
				for _, table := range []sdksdn.FlowTable{-2, 4, 7, 254, 256} {
					assert.Error(t, call(client, table), "%s table %d", name, table)
				}
			}
			assert.Equal(t, []int{0, 1, 7}, installed())
			for _, method := range []string{"AddFlow", "ListFlows", "DeleteFlow", "DeleteAllFlows"} {
				assert.Zero(t, m.GetCallCount(method), method)
			}

			deleted, err := client.FlushFlowsDomain(ctx, "br0", sdksdn.FlowTableUnspecified)
			require.NoError(t, err)
			assert.Equal(t, uint32(3), deleted)
			assert.Empty(t, installed())
		})
	}
}
