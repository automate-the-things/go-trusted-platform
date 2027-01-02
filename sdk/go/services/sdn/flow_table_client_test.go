// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package sdn

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"google.golang.org/grpc"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// flowTableRecorder records the table of every flow request that is sent.
type flowTableRecorder struct {
	platformv1.SDNServiceClient
	sent []platformv1.FlowTable
}

func (r *flowTableRecorder) AddFlow(_ context.Context, req *platformv1.AddFlowRequest, _ ...grpc.CallOption) (*platformv1.AddFlowResponse, error) {
	r.sent = append(r.sent, req.GetConfig().GetTable())
	return &platformv1.AddFlowResponse{}, nil
}

func (r *flowTableRecorder) ListFlows(_ context.Context, req *platformv1.ListFlowsRequest, _ ...grpc.CallOption) (*platformv1.ListFlowsResponse, error) {
	r.sent = append(r.sent, req.GetTable())
	return &platformv1.ListFlowsResponse{}, nil
}

func (r *flowTableRecorder) FlushFlows(_ context.Context, req *platformv1.FlushFlowsRequest, _ ...grpc.CallOption) (*platformv1.FlushFlowsResponse, error) {
	r.sent = append(r.sent, req.GetTable())
	return &platformv1.FlushFlowsResponse{}, nil
}

// flowTableCalls are the client calls that convert a domain table.
var flowTableCalls = map[string]func(*Client, FlowTable) error{
	"AddFlowDomain": func(c *Client, table FlowTable) error {
		_, err := c.AddFlowDomain(context.Background(), &FlowConfig{BridgeID: "br0", Table: table})
		return err
	},
	"ListFlowsDomain": func(c *Client, table FlowTable) error {
		_, _, err := c.ListFlowsDomain(context.Background(), "br0", table, 0)
		return err
	},
	"FlushFlowsDomain": func(c *Client, table FlowTable) error {
		_, err := c.FlushFlowsDomain(context.Background(), "br0", table)
		return err
	},
}

// TestFlowTableCalls_RefuseAnUnknownTable: a table that is not a FlowTable is
// refused before a request is sent.
func TestFlowTableCalls_RefuseAnUnknownTable(t *testing.T) {
	for name, call := range flowTableCalls {
		for _, table := range []FlowTable{-2, 4, 7, 254, 256} {
			t.Run(fmt.Sprintf("%s/%d", name, int(table)), func(t *testing.T) {
				recorder := &flowTableRecorder{}
				err := call(NewClientFromGRPC(recorder), table)
				var unknown *ErrUnknownWireValue
				if !errors.As(err, &unknown) {
					t.Errorf("table %d: err = %v, want ErrUnknownWireValue", int(table), err)
				}
				if len(recorder.sent) != 0 {
					t.Errorf("table %d: sent as %v, want no request", int(table), recorder.sent)
				}
			})
		}
	}
}

// TestFlowTableCalls_SendTheNamedTable: a defined table is sent as itself, and
// only FlowTableUnspecified is sent as the unset table.
func TestFlowTableCalls_SendTheNamedTable(t *testing.T) {
	tables := map[FlowTable]platformv1.FlowTable{
		FlowTableUnspecified: platformv1.FlowTable_FLOW_TABLE_UNSPECIFIED,
		FlowTable0:           platformv1.FlowTable_FLOW_TABLE_0,
		FlowTable1:           platformv1.FlowTable_FLOW_TABLE_1,
		FlowTable2:           platformv1.FlowTable_FLOW_TABLE_2,
		FlowTable3:           platformv1.FlowTable_FLOW_TABLE_3,
		FlowTableDrop:        platformv1.FlowTable_FLOW_TABLE_DROP,
	}
	for name, call := range flowTableCalls {
		for table, want := range tables {
			t.Run(name+"/"+want.String(), func(t *testing.T) {
				recorder := &flowTableRecorder{}
				if err := call(NewClientFromGRPC(recorder), table); err != nil {
					t.Fatalf("table %d: %v", int(table), err)
				}
				if len(recorder.sent) != 1 || recorder.sent[0] != want {
					t.Errorf("table %d: sent %v, want one %v", int(table), recorder.sent, want)
				}
			})
		}
	}
}

// TestFlowTableConverters_KeepAnUnknownTableUnknown: a caller that converts a
// table itself sends a value no FlowTable has, never the unset table.
func TestFlowTableConverters_KeepAnUnknownTableUnknown(t *testing.T) {
	for _, table := range []FlowTable{-2, 4, 7, 254, 256} {
		got := map[string]platformv1.FlowTable{
			"FlowTableToProto":  FlowTableToProto(table),
			"FlowConfigToProto": FlowConfigToProto(&FlowConfig{Table: table}).GetTable(),
		}
		for name, value := range got {
			if _, defined := platformv1.FlowTable_name[int32(value)]; defined {
				t.Errorf("%s(%d) = %v, want an undefined value", name, int(table), value)
			}
		}
	}
}
