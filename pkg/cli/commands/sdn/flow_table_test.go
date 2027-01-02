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
	"fmt"
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// runFlowCommand runs `platformctl sdn flow` with args against flags.
func runFlowCommand(t *testing.T, flags *cli.CommonFlags, args ...string) error {
	t.Helper()
	cmd := NewFlowCommand(func() *cli.CommonFlags { return flags })
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs(args)
	_, err := captureStdout(t, cmd.Execute)
	return err
}

// flowTableArgs are the flow commands that take --table, with the other
// flags they require, and the tables their refusal names as valid.
var flowTableArgs = map[string]struct {
	args  []string
	valid string
}{
	"AddFlow": {
		args:  []string{"add", "--bridge", "br0", "--id", "f1", "--priority", "1", "--action", "drop"},
		valid: "0, 1, 2, 3",
	},
	"ListFlows": {
		args:  []string{"list", "--bridge", "br0"},
		valid: "0, 1, 2, 3, 255",
	},
}

// TestFlowCommands_RefuseAnUnknownTable: a --table number that is no flow
// table is refused with an error that names it and the valid ones, and no
// request is sent.
func TestFlowCommands_RefuseAnUnknownTable(t *testing.T) {
	refused := map[string][]int{
		"AddFlow":   {-2, -1, 4, 7, 99, 254, 256},
		"ListFlows": {-2, 4, 7, 99, 254, 256},
	}
	for method, tables := range refused {
		for _, table := range tables {
			t.Run(fmt.Sprintf("%s/%d", method, table), func(t *testing.T) {
				rec, flags := startSDNServer(t, cli.OutputFormatJSON)
				command := flowTableArgs[method]
				args := append([]string{}, command.args...)
				err := runFlowCommand(t, flags, append(args, fmt.Sprintf("--table=%d", table))...)

				require.Error(t, err)
				assert.Contains(t, err.Error(), fmt.Sprintf("invalid flow table: %d ", table))
				assert.Contains(t, err.Error(), "valid: "+command.valid)
				assert.Empty(t, rec.requests, "a request was sent")
			})
		}
	}
}

// TestFlowCommands_SendTheNamedTable: --table N is sent as switch table N.
func TestFlowCommands_SendTheNamedTable(t *testing.T) {
	tables := map[int]platformv1.FlowTable{
		0: platformv1.FlowTable_FLOW_TABLE_0,
		1: platformv1.FlowTable_FLOW_TABLE_1,
		2: platformv1.FlowTable_FLOW_TABLE_2,
		3: platformv1.FlowTable_FLOW_TABLE_3,
	}
	for table, want := range tables {
		t.Run(fmt.Sprint(table), func(t *testing.T) {
			rec, flags := startSDNServer(t, cli.OutputFormatJSON)
			for _, command := range flowTableArgs {
				args := append([]string{}, command.args...)
				require.NoError(t, runFlowCommand(t, flags, append(args, fmt.Sprintf("--table=%d", table))...))
			}
			assert.Equal(t, want, rec.request(t, "AddFlow").(*platformv1.AddFlowRequest).GetConfig().GetTable())
			assert.Equal(t, want, rec.request(t, "ListFlows").(*platformv1.ListFlowsRequest).GetTable())
		})
	}
}

// TestFlowListCommand_TablesOutsideTheSwitchRange: a list names the drop
// table with 255, and every table with -1 or no --table.
func TestFlowListCommand_TablesOutsideTheSwitchRange(t *testing.T) {
	tests := map[string]struct {
		args []string
		want platformv1.FlowTable
	}{
		"the drop table": {[]string{"--table=255"}, platformv1.FlowTable_FLOW_TABLE_DROP},
		"minus one":      {[]string{"--table=-1"}, platformv1.FlowTable_FLOW_TABLE_UNSPECIFIED},
		"no table flag":  {nil, platformv1.FlowTable_FLOW_TABLE_UNSPECIFIED},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			rec, flags := startSDNServer(t, cli.OutputFormatJSON)
			require.NoError(t, runFlowCommand(t, flags, append([]string{"list", "--bridge", "br0"}, tt.args...)...))
			assert.Equal(t, tt.want, rec.request(t, "ListFlows").(*platformv1.ListFlowsRequest).GetTable())
		})
	}
}
