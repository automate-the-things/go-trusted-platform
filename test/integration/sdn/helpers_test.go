//go:build integration

package sdn

import (
	"context"
	"encoding/json"
	"net/netip"
	"testing"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	sdnsvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/sdn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDefaultBridgeOptions_NamesTheBridgeByItsID guards the cross-transport
// matrix: the server names a bridge from Name, and the tests read and delete
// it by BridgeID, so the two must be the same unique string.
func TestDefaultBridgeOptions_NamesTheBridgeByItsID(t *testing.T) {
	opts := DefaultBridgeOptions("mx-br")

	assert.Equal(t, opts.BridgeID, opts.Name)
	assert.Contains(t, opts.Name, "mx-br-")
}

// TestDefaultBridgeOptions_EachCallIsUnique ensures two transports running
// the same test never ask for the same bridge name.
func TestDefaultBridgeOptions_EachCallIsUnique(t *testing.T) {
	first := DefaultBridgeOptions("mx-get")
	second := DefaultBridgeOptions("mx-get")

	assert.NotEqual(t, first.Name, second.Name)
}

// cliFlowTable returns the table the CLI adapter reads from the JSON of a flow
// config, which platformctl prints from the SDK's own type.
func cliFlowTable(t *testing.T, table sdnsvc.FlowTable) int32 {
	t.Helper()
	out, err := json.Marshal(sdnsvc.FlowConfig{Table: table})
	require.NoError(t, err)

	var config struct {
		Table any `json:"table"`
	}
	require.NoError(t, json.Unmarshal(out, &config))
	return parseFlowTableFromJSON(config.Table)
}

// TestFlowTableFromAnswer_KeepsAnUnknownTableUnknown proves that an answer
// whose flow has no known table never reads as a flow in table 0.
func TestFlowTableFromAnswer_KeepsAnUnknownTableUnknown(t *testing.T) {
	known := map[platformv1.FlowTable]int32{
		platformv1.FlowTable_FLOW_TABLE_0:    0,
		platformv1.FlowTable_FLOW_TABLE_1:    1,
		platformv1.FlowTable_FLOW_TABLE_2:    2,
		platformv1.FlowTable_FLOW_TABLE_3:    3,
		platformv1.FlowTable_FLOW_TABLE_DROP: 255,
	}
	for table, want := range known {
		assert.Equal(t, want, flowTableFromProto(table), "%s", table)
		assert.Equal(t, want, cliFlowTable(t, sdnsvc.FlowTable(want)), "table %d from the CLI", want)
	}

	for _, table := range []platformv1.FlowTable{platformv1.FlowTable_FLOW_TABLE_UNSPECIFIED, 7, -1} {
		assert.Equal(t, unknownFlowTable, flowTableFromProto(table), "%s", table)
	}
	for _, table := range []sdnsvc.FlowTable{sdnsvc.FlowTableUnspecified, 7} {
		assert.Equal(t, unknownFlowTable, cliFlowTable(t, table), "table %d from the CLI", table)
	}
	for _, v := range []any{nil, "FLOW_TABLE_0", 0.5} {
		assert.Equal(t, unknownFlowTable, parseFlowTableFromJSON(v), "%v", v)
	}

	flows := []FlowSummary{
		flowToSummary(&platformv1.Flow{Config: &platformv1.FlowConfig{Table: platformv1.FlowTable_FLOW_TABLE_0}}),
		flowToSummary(&platformv1.Flow{Config: &platformv1.FlowConfig{Table: 7}}),
	}
	assert.Equal(t, int32(0), flows[0].Table)
	assert.Equal(t, unknownFlowTable, flows[1].Table)
}

// TestFlowTableToProto_RefusesAnUnknownNumber proves that only the numbers of
// a FlowTable are sent.
func TestFlowTableToProto_RefusesAnUnknownNumber(t *testing.T) {
	for _, number := range []int32{0, 1, 2, 3, 255} {
		table, err := flowTableToProto(number)
		require.NoError(t, err, "table %d", number)
		assert.Equal(t, number, flowTableFromProto(table))
	}

	for _, number := range []int32{-1, 4, 7, 254, 256} {
		_, err := flowTableToProto(number)
		assert.ErrorIs(t, err, ErrUnknownFlowTable{Table: number})
	}
}

// TestFlowAdapters_RefuseAnUnknownTable proves that every adapter refuses an
// unknown number itself. None of them has a connection, so a call that went
// out would fail in another way.
func TestFlowAdapters_RefuseAnUnknownTable(t *testing.T) {
	type flowAdapter interface {
		FlowAdd(context.Context, FlowAddOptions) (*FlowAddResult, error)
		FlowList(context.Context, string, FlowListOptions) (*FlowListResult, error)
	}
	adapters := map[string]flowAdapter{
		"cli":  &CLIAdapter{},
		"grpc": &GRPCAdapter{},
		"mcp":  &MCPAdapter{},
		"quic": &QUICAdapter{},
		"rest": &RESTAdapter{},
		"unix": &UnixAdapter{},
	}

	for name, adapter := range adapters {
		t.Run(name, func(t *testing.T) {
			want := ErrUnknownFlowTable{Table: 7}

			_, err := adapter.FlowAdd(t.Context(), FlowAddOptions{BridgeID: "br", Table: 7})
			assert.ErrorIs(t, err, want, "add")

			_, err = adapter.FlowList(t.Context(), "br", FlowListOptions{Table: 7})
			assert.ErrorIs(t, err, want, "list")
		})
	}
}

// TestNextTestPoolCIDR_StaysInTheBenchmarkRange proves every pool the overlay
// IPAM tests can create is a /24 of 198.18.0.0/15 (RFC 2544). The address
// guard in pkg/arch reads dotted literals only, so it cannot see an address
// built from bytes (#3600).
func TestNextTestPoolCIDR_StaysInTheBenchmarkRange(t *testing.T) {
	benchmark := netip.MustParsePrefix("198.18.0.0/15")
	pools := []netip.Prefix{nextTestPoolCIDR()}
	for n := range uint32(256) {
		pools = append(pools, testPoolCIDR(n))
	}

	for _, pool := range pools {
		assert.Equal(t, 24, pool.Bits(), "pool %s", pool)
		assert.True(t, benchmark.Contains(pool.Addr()), "pool %s is outside %s", pool, benchmark)
	}
}
