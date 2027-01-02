//go:build integration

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

package sdn

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/services/perf"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
)

const (
	perfExpiryBridge = "tp-perfexpiry"
	perfExpiryCount  = 20

	// perfExpirySeconds is the lifetime the documentation states. It is
	// written out here so a changed constant fails the test.
	perfExpirySeconds = 60
)

// deleteSkippingClient is the real OVS client without the teardown: the
// flows of a run stay on the switch, as they do when the daemon dies
// between the install and the delete.
type deleteSkippingClient struct {
	*ovs.Client
}

// DeleteFlowsByCookie leaves the flows in place.
func (c *deleteSkippingClient) DeleteFlowsByCookie(context.Context, string, uint64, uint64) error {
	return nil
}

// TestPerfFlowsExpireOnTheSwitch runs the measurement on a real bridge
// without its delete and reads the flows back: the switch itself holds the
// hard timeout that removes them.
func TestPerfFlowsExpireOnTheSwitch(t *testing.T) {
	requireOVSForTest(t)

	bridge := setupTestBridge(t, perfExpiryBridge)
	client := newOVSDBClient(t)

	svc, err := perf.New(perf.Deps{OVS: &deleteSkippingClient{Client: client}})
	require.NoError(t, err, "create perf service")

	for _, tc := range []struct {
		name  string
		batch bool
	}{
		{name: "batched", batch: true},
		{name: "one by one", batch: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			require.NoError(t, client.DeleteFlowsByCookie(ctx, bridge.name, perf.FlowCookie, ^uint64(0)),
				"clear the flows of an earlier run")

			_, err := svc.Flows(ctx, bridge.name, perfExpiryCount, tc.batch)
			require.NoError(t, err, "flow measurement")

			flows, err := client.ListFlows(ctx, bridge.name)
			require.NoError(t, err, "read the flows back")

			cookie := fmt.Sprintf("0x%x", perf.FlowCookie)
			left := 0
			for _, flow := range flows {
				if flow.Cookie != cookie {
					continue
				}
				left++
				// ListFlows reports the configured timeouts of the flow
				// entry in HardAge and IdleAge.
				require.Equal(t, perf.FlowTable, flow.Table, "table of a perf flow")
				require.Equal(t, perfExpirySeconds, flow.HardAge, "hard timeout on the switch")
				require.Zero(t, flow.IdleAge, "idle timeout on the switch")
			}
			require.Equal(t, perfExpiryCount, left, "every flow of the run is still on the switch")
		})
	}
}
