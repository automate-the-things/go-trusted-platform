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

package main

import (
	"errors"
	"fmt"
	"testing"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	sdnsvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/sdn"
)

// flowTableBinding returns an SDN binding over a fake server, and the calls
// of the binding that take a table number.
func flowTableBinding(t *testing.T) (*cov964SDNServer, map[string]func(int32) error) {
	t.Helper()
	fake := &cov964SDNServer{}
	reg := cov964Registry()
	reg.SDN = fake
	b := cov964NewSet(cov964Connected(t, reg)).sdn
	return fake, map[string]func(int32) error{
		"AddFlow":    func(table int32) error { return cov964Err(b.AddFlow("br0", table, 100)) },
		"ListFlows":  func(table int32) error { return cov964Err(b.ListFlows("br0", table)) },
		"FlushFlows": func(table int32) error { return cov964Err(b.FlushFlows("br0", table)) },
	}
}

// sentFlowTable returns the table of the request the fake server received.
func sentFlowTable(t *testing.T, fake *cov964SDNServer) platformv1.FlowTable {
	t.Helper()
	switch req := fake.got.(type) {
	case *platformv1.AddFlowRequest:
		return req.GetConfig().GetTable()
	case *platformv1.ListFlowsRequest:
		return req.GetTable()
	case *platformv1.FlushFlowsRequest:
		return req.GetTable()
	default:
		t.Fatalf("request = %T, want a flow request with a table", fake.got)
		return platformv1.FlowTable_FLOW_TABLE_UNSPECIFIED
	}
}

// TestSDNBinding_TableIsTheSwitchTableNumber: the table argument names the
// switch's table, and never the protobuf enum's own number.
func TestSDNBinding_TableIsTheSwitchTableNumber(t *testing.T) {
	tables := map[int32]platformv1.FlowTable{
		0:   platformv1.FlowTable_FLOW_TABLE_0,
		1:   platformv1.FlowTable_FLOW_TABLE_1,
		2:   platformv1.FlowTable_FLOW_TABLE_2,
		3:   platformv1.FlowTable_FLOW_TABLE_3,
		255: platformv1.FlowTable_FLOW_TABLE_DROP,
	}
	fake, calls := flowTableBinding(t)
	for name, call := range calls {
		for table, want := range tables {
			t.Run(fmt.Sprintf("%s/%d", name, table), func(t *testing.T) {
				fake.got = nil
				if err := call(table); err != nil {
					t.Fatalf("err = %v", err)
				}
				if got := sentFlowTable(t, fake); got != want {
					t.Errorf("sent %v, want %v", got, want)
				}
			})
		}
	}
}

// TestSDNBinding_MinusOneIsNoTable: -1 is the whole bridge in a flush and
// every table in a list.
func TestSDNBinding_MinusOneIsNoTable(t *testing.T) {
	fake, calls := flowTableBinding(t)
	for _, name := range []string{"ListFlows", "FlushFlows"} {
		t.Run(name, func(t *testing.T) {
			fake.got = nil
			if err := calls[name](-1); err != nil {
				t.Fatalf("err = %v", err)
			}
			if got := sentFlowTable(t, fake); got != platformv1.FlowTable_FLOW_TABLE_UNSPECIFIED {
				t.Errorf("sent %v, want the unset table", got)
			}
		})
	}
}

// TestSDNBinding_RefusesAnUnknownTable: a number that names no table is
// refused and nothing is sent; an add needs a table, so it refuses -1 too.
func TestSDNBinding_RefusesAnUnknownTable(t *testing.T) {
	refused := map[string][]int32{
		"AddFlow":    {-2, -1, 4, 5, 7, 254, 256},
		"ListFlows":  {-2, 4, 5, 7, 254, 256},
		"FlushFlows": {-2, 4, 5, 7, 254, 256},
	}
	fake, calls := flowTableBinding(t)
	for name, tables := range refused {
		for _, table := range tables {
			t.Run(fmt.Sprintf("%s/%d", name, table), func(t *testing.T) {
				fake.got = nil
				err := calls[name](table)
				var unknown *sdnsvc.ErrUnknownWireValue
				if !errors.As(err, &unknown) {
					t.Fatalf("err = %v, want ErrUnknownWireValue", err)
				}
				if want := fmt.Sprint(table); unknown.Value != want {
					t.Errorf("the error names %q, want %q", unknown.Value, want)
				}
				if fake.got != nil {
					t.Errorf("sent %v, want no request", fake.got)
				}
			})
		}
	}
}
