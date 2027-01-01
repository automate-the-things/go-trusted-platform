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
	"testing"
	"testing/synctest"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// TestStreamFlowLogs_BridgeKnownToSwitchOnly checks that the flow log of a
// bridge the service did not create itself is served, and that its flow IDs are
// those of ListFlows.
func TestStreamFlowLogs_BridgeKnownToSwitchOnly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := NewConfigurableMockOVSClient()
		client.OnListBridges(func(context.Context) ([]*ovs.Bridge, error) {
			return []*ovs.Bridge{{UUID: "uuid-ext", Name: "br-ext"}}, nil
		})
		client.OnListFlows(func(_ context.Context, bridge string) ([]*ovs.Flow, error) {
			assert.Equal(t, "br-ext", bridge)
			return []*ovs.Flow{{Cookie: "0x2a", Actions: "drop"}}, nil
		})
		svc := newTestSDNService(client)
		stream := newMockFlowLogsServer()

		require.NoError(t, svc.StreamFlowLogs(&platformv1.StreamFlowLogsRequest{BridgeId: "uuid-ext"}, stream))

		listed, err := svc.ListFlows(context.Background(), &platformv1.ListFlowsRequest{BridgeId: "uuid-ext"})
		require.NoError(t, err)
		require.Len(t, listed.GetFlows(), 1)
		require.NotEmpty(t, stream.entries)
		assert.Equal(t, listed.GetFlows()[0].GetId(), stream.entries[0].GetFlowId())
	})
}

// TestStreamFlowLogs_FlowIDIsListFlowsID checks that an entry names its flow
// as ListFlows does.
func TestStreamFlowLogs_FlowIDIsListFlowsID(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := NewConfigurableMockOVSClient()
		client.OnListFlows(func(context.Context, string) ([]*ovs.Flow, error) {
			return []*ovs.Flow{{Cookie: "0x2a", Actions: "drop"}}, nil
		})
		svc := newTestSDNService(client)
		svc.bridges["br0"] = &bridgeResource{id: "uuid-br0", name: "br0"}
		stream := newMockFlowLogsServer()

		require.NoError(t, svc.StreamFlowLogs(&platformv1.StreamFlowLogsRequest{BridgeId: "br0"}, stream))

		listed, err := svc.ListFlows(context.Background(), &platformv1.ListFlowsRequest{BridgeId: "br0"})
		require.NoError(t, err)
		require.Len(t, listed.GetFlows(), 1)
		require.NotEmpty(t, stream.entries)
		assert.Equal(t, listed.GetFlows()[0].GetId(), stream.entries[0].GetFlowId())
	})
}

// TestStreamFlowLogs_SwitchErrorEndsStream checks that the stream ends with
// the error when the bridges or the flows cannot be read, and without one when
// the caller goes away.
func TestStreamFlowLogs_SwitchErrorEndsStream(t *testing.T) {
	cases := map[string]struct {
		bridge  string
		bridges error
		flows   error
		leave   bool
		want    codes.Code
	}{
		"bridge lookup": {bridge: "br-ext", bridges: ovs.ErrConnectionFailed, want: codes.Unavailable},
		"list flows":    {bridge: "br0", flows: errors.New("switch gives no answer"), want: codes.Internal},
		"switch gone":   {bridge: "br0", flows: ovs.ErrConnectionClosed, want: codes.Unavailable},
		"caller left":   {bridge: "br0", flows: context.Canceled, leave: true, want: codes.OK},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				stream := newMockFlowLogsServer()
				defer stream.cancel()
				polls := 0
				client := NewConfigurableMockOVSClient()
				client.OnListBridges(func(context.Context) ([]*ovs.Bridge, error) { return nil, tc.bridges })
				client.OnListFlows(func(context.Context, string) ([]*ovs.Flow, error) {
					// A stream that goes on after the error is stopped here.
					if polls++; tc.leave || polls > 3 {
						stream.cancel()
					}
					return nil, tc.flows
				})
				svc := newTestSDNService(client)
				svc.bridges["br0"] = &bridgeResource{id: "uuid-br0", name: "br0"}

				err := svc.StreamFlowLogs(&platformv1.StreamFlowLogsRequest{BridgeId: tc.bridge}, stream)

				assert.Equal(t, tc.want, status.Code(err))
			})
		})
	}
}
